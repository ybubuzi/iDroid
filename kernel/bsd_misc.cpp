// SPDX-License-Identifier: GPL-3.0-or-later

// Policy, accounting and diagnostics calls: jetsam (memorystatus), coalitions, personas,
// I/O policy, work intervals, ledgers, audit sessions, stackshots... They configure
// kernel subsystems that do not exist here; each answers what a system with the feature
// idle would answer.
#include <unistd.h>
#include <cerrno>
#include <cstdio>
#include <sys/syscall.h>
#include <fcntl.h>

#include <atomic>
#include <cstring>

#include "darwin.h"
#include "identity.h"
#include "ipc.h"
#include "log.h"
#include "proc.h"
#include "shm.h"
#include "trap.h"
#include "gen/trap_names.inc"

namespace idroid::trap {
namespace {

using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }

std::atomic<uint64_t> g_next_coalition{100};

// Personas (usermanagerd registers them; others look them up). Kept in the shared arena so
// every process sees the same set; no process is ever in a persona (PIDINFO/GET: ESRCH).
struct PersonaTable {
  shm::Lock lock;
  uint32_t next_id;
  int n;
  uint8_t info[64][348];  // struct kpersona_info
};
PersonaTable* g_personas;
using proc::kSystemPersona;

void persona_fill(uint8_t* info, uint32_t id, int32_t type, uint32_t uid, const char* name) {
  memset(info, 0, 348);
  uint32_t v = 2;  // PERSONA_INFO_V2
  memcpy(info, &v, 4);
  memcpy(info + 4, &id, 4);
  memcpy(info + 8, &type, 4);
  memcpy(info + 12, &uid, 4);   // gid
  memcpy(info + 84, &uid, 4);   // gmuid
  snprintf(reinterpret_cast<char*>(info + 88), 256, "%s", name);
  memcpy(info + 344, &uid, 4);  // uid
}

PersonaTable* personas() {
  if (!g_personas) {
    g_personas = static_cast<PersonaTable*>(proc::shared_slot("personas", sizeof(PersonaTable)));
    // What a set-up device has before anything asks: the mobile user's personal persona
    // (every process runs in it here) and the system proxy persona launchd looks up.
    shm::Hold h(g_personas->lock);
    if (g_personas->n == 0) {
      persona_fill(g_personas->info[0], 1000, 5 /*PERSONA_DEFAULT*/, 501, "mobile");
      persona_fill(g_personas->info[1], 1001, 6 /*PERSONA_SYSTEM_PROXY*/, 0, "systemproxy");
      g_personas->n = 2;
      g_personas->next_id = 2;
      // A watch's launchd spawns nothing into a persona, and its daemons still ask for the
      // caller's (containermanagerd refuses a client without one): there every process is
      // in the kernel's system persona unless it was put in another.
      if (!identity::phone()) {
        persona_fill(g_personas->info[2], kSystemPersona, 4 /*PERSONA_SYSTEM*/, 0, "system");
        g_personas->n = 3;
      }
    }
  }
  return g_personas;
}

// Fileports: a descriptor sent in a Mach message (xpc_fd_create). The sender keeps a
// duplicate at a high descriptor; another process takes it over with pidfd_getfd (or, if
// that is refused, reopens it through /proc, which works for files).
struct Fileport { int32_t host_pid; int32_t fd; };
struct FileportTable {
  shm::Lock lock;
  uint32_t n;
  Fileport f[4096];
};
FileportTable* fileports() {
  static FileportTable* t;
  if (!t) t = static_cast<FileportTable*>(proc::shared_slot("fileports", sizeof(FileportTable)));
  return t;
}

Sys fileport_makeport(int fd, uint64_t name_out) {
  FileportTable* t = fileports();
  if (!t) return Sys::fail(d::ENOMEM_);
  int keep = fcntl(fd, F_DUPFD_CLOEXEC, 2000);
  if (keep < 0) return Sys::fail(d::err(errno));
  uint32_t idx;
  {
    shm::Hold h(t->lock);
    idx = t->n++ % 4096;
    t->f[idx] = {static_cast<int32_t>(getpid()), keep};
  }
  uint32_t name = ipc::kobject_port(mig::Kobj::kFileport, idx);
  memcpy(gp<uint8_t>(name_out), &name, 4);
  return Sys::ok(0);
}

Sys fileport_makefd(uint32_t name) {
  uint64_t idx = 0;
  if (ipc::kobject_of(name, &idx) != mig::Kobj::kFileport) return Sys::fail(d::EINVAL_);
  FileportTable* t = fileports();
  Fileport fp;
  {
    shm::Hold h(t->lock);
    fp = t->f[idx % 4096];
  }
  int fd = -1;
  if (fp.host_pid == getpid()) {
    fd = fcntl(fp.fd, F_DUPFD, 0);
  } else {
    int pfd = static_cast<int>(syscall(SYS_pidfd_open, fp.host_pid, 0));
    if (pfd >= 0) {
      fd = static_cast<int>(syscall(SYS_pidfd_getfd, pfd, fp.fd, 0));
      close(pfd);
    }
    if (fd < 0) {
      char p[64];
      snprintf(p, sizeof p, "/proc/%d/fd/%d", fp.host_pid, fp.fd);
      fd = open(p, O_RDWR);
      if (fd < 0) fd = open(p, O_RDONLY);
    }
  }
  if (fd < 0) {
    ILOG(kMissing, "fileport_makefd: pid %d fd %d: %s", fp.host_pid, fp.fd, strerror(errno));
    return Sys::fail(d::err(errno));
  }
  return Sys::ok(static_cast<uint64_t>(fd));
}

Sys persona_call(const uint64_t* a) {
  // persona(operation, flags, kpersona_info* info, uid_t* id, size_t* idlen, char* path)
  uint32_t op = static_cast<uint32_t>(a[0]);
  PersonaTable* t = personas();
  if (!t) return Sys::fail(d::ENOMEM_);
  // The process an operation is about: the caller, a pid (PIDINFO) or an audit token's.
  int32_t about = proc::self_pid();
  if (op == 6 && a[3]) memcpy(&about, gp<uint8_t>(a[3]), 4);
  if (op == 10 && a[3]) memcpy(&about, gp<uint8_t>(a[3]) + 20, 4);
  uint32_t current = proc::persona_of_pid(about);
  shm::Hold h(t->lock);
  auto id_of = [&](int i) { uint32_t v; memcpy(&v, t->info[i] + 4, 4); return v; };
  auto type_of = [&](int i) { int32_t v; memcpy(&v, t->info[i] + 8, 4); return v; };
  switch (op) {
    case 1: case 2: {  // ALLOC, PALLOC
      if (!a[2] || t->n >= 64) return Sys::fail(d::EINVAL_);
      uint8_t info[348];
      memcpy(info, gp<uint8_t>(a[2]), sizeof info);
      uint32_t id;
      memcpy(&id, info + 4, 4);
      if (id == 0 || id == 0xffffffffu) id = 1000 + t->next_id++;  // PERSONA_ID_NONE: kernel picks
      memcpy(info + 4, &id, 4);
      memcpy(t->info[t->n++], info, sizeof info);
      if (a[3]) memcpy(gp<uint8_t>(a[3]), &id, 4);
      ILOG(kLoad, "persona alloc id %u type %d", id, type_of(t->n - 1));
      return Sys::ok(0);
    }
    case 3: {  // DEALLOC (id*)
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { memmove(t->info[i], t->info[i + 1], 348 * (t->n - i - 1)); --t->n; return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 4: case 6: case 10: {  // GET (own id), PIDINFO (pid*), PIDINFO by audit token
      for (int i = 0; i < t->n; ++i) {
        if (id_of(i) != current) continue;
        if (op == 4 && a[3]) memcpy(gp<uint8_t>(a[3]), &current, 4);
        if (op != 4 && a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348);
        return Sys::ok(0);
      }
      return Sys::fail(d::ESRCH_);  // no persona, or it is gone
    }
    case 5: {  // INFO (id*, 0: the caller's) -> info
      uint32_t id = 0;
      if (a[3]) memcpy(&id, gp<uint8_t>(a[3]), 4);
      if (!id) id = current;
      for (int i = 0; i < t->n; ++i)
        if (id_of(i) == id) { if (a[2]) memcpy(gp<uint8_t>(a[2]), t->info[i], 348); return Sys::ok(0); }
      return Sys::fail(d::ESRCH_);
    }
    case 7: case 9: {  // FIND (by name/uid in info), FIND_BY_TYPE (info->persona_type)
      int32_t want_type = -1;
      if (op == 9 && a[2]) memcpy(&want_type, gp<uint8_t>(a[2]) + 8, 4);
      uint64_t cap = 0;
      if (a[4]) memcpy(&cap, gp<uint8_t>(a[4]), 8);
      uint64_t found = 0;
      for (int i = 0; i < t->n; ++i) {
        if (op == 9 && type_of(i) != want_type) continue;
        if (a[3] && found < cap) { uint32_t id = id_of(i); memcpy(gp<uint8_t>(a[3]) + 4 * found, &id, 4); }
        ++found;
      }
      if (a[4]) memcpy(gp<uint8_t>(a[4]), &found, 8);
      return Sys::ok(0);
    }
    default:
      ILOG(kMissing, "persona op %u", op);
      return Sys::fail(d::ENOTSUP_);
  }
}



}  // namespace

bool misc_call(Ctx& c, int n, const uint64_t* a, Sys* out) {
  switch (n) {
    case B_memorystatus_control: {
      // (command, pid, flags, buffer, buffersize)
      uint32_t cmd = static_cast<uint32_t>(a[0]);
      switch (cmd) {
        case 1:   // GET_PRIORITY_LIST: no entries
        case 3:   // GET_SNAPSHOT
          *out = Sys::ok(0);
          return true;
        case 2:   // SET_PRIORITY_PROPERTIES
        default:
          ILOG(kTrap, "  memorystatus_control cmd %u pid %d", cmd, static_cast<int>(a[1]));
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_memorystatus_get_level:
      if (a[0]) { int32_t lvl = proc::memorystatus_level(); memcpy(gp<uint8_t>(a[0]), &lvl, 4); }
      *out = Sys::ok();
      return true;
    case B_proc_rlimit_control:
    case B_process_policy:
    case B_proc_uuid_policy:
    case B_usrctl:
    case B_ledger:
    case B_vfs_purge:
    case B_sfi_ctl:
    case B_sfi_pidctl:
    case B_system_override:
    case B_telemetry:
    case B_log_data:
    case B_debug_syscall_reject:
    case B_debug_syscall_reject_config:
    case B_coalition_ledger:
    case B_objc_bp_assist_cfg_np:
    case B_pid_shutdown_sockets:
    case B_auditon:
    case B_setaudit_addr:
    case B_audit_session_join:
      *out = Sys::ok(0);
      return true;
    case B_work_interval_ctl: {
      // (operation, id, arg, len). Work intervals tell the scheduler about deadlines;
      // nothing is scheduled by them here. They exist as objects: a joinable one is a
      // port (libdispatch's workgroups are made of it and refuse a null one) that
      // remembers the flags it was created with.
      const uint32_t op = static_cast<uint32_t>(a[0]);
      struct CreateParams { uint64_t id; uint32_t port, flags; };
      switch (op) {
        case 4: {  // CREATE2: struct work_interval_create_params, in/out
          if (!a[2] || a[3] < sizeof(CreateParams)) { *out = Sys::fail(d::EINVAL_); return true; }
          CreateParams p;
          memcpy(&p, gp<uint8_t>(a[2]), sizeof p);
          static std::atomic<uint32_t> next{1};
          p.id = static_cast<uint64_t>(getpid()) << 32 | next.fetch_add(1);
          p.port = (p.flags & 0x1 /*JOINABLE*/) ? ipc::kobject_port(mig::Kobj::kWorkInterval, p.flags) : 0;
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 9: {  // GET_FLAGS: id is the port's name
          uint64_t flags = 0;
          if (!a[2] || a[3] < sizeof(CreateParams) ||
              ipc::kobject_of(static_cast<uint32_t>(a[1]), &flags) != mig::Kobj::kWorkInterval) {
            *out = Sys::fail(d::EINVAL_);
            return true;
          }
          CreateParams p{0, static_cast<uint32_t>(a[1]), static_cast<uint32_t>(flags)};
          memcpy(gp<uint8_t>(a[2]), &p, sizeof p);
          *out = Sys::ok(0);
          return true;
        }
        case 1: *out = Sys::fail(d::ENOTSUP_); return true;  // CREATE: removed from XNU
        default:  // DESTROY, NOTIFY, JOIN, SET_NAME, SET_WORKLOAD_ID (its parameters stay as given)
          *out = Sys::ok(0);
          return true;
      }
    }
    case B_iopolicysys: {
      // (cmd, struct _iopol_param_t* {iop_scope, iop_iotype, iop_policy}):
      // IOPOL_CMD_GET 1, IOPOL_CMD_SET 2.
      // Scope: IOPOL_SCOPE_PROCESS 0, IOPOL_SCOPE_THREAD 1, IOPOL_SCOPE_DARWIN_BG 2.
      static std::atomic<int32_t> g_iopol[3][32]{};
      thread_local int32_t t_iopol[32]{};
      if (!a[1]) { *out = Sys::fail(d::EFAULT_); return true; }
      int32_t p[3];
      memcpy(p, gp<uint8_t>(a[1]), sizeof p);
      int32_t scope = p[0], type = p[1], policy = p[2];
      if (scope < 0 || scope > 2 || type < 0 || type >= 32) { *out = Sys::fail(d::EINVAL_); return true; }
      if (a[0] == 2) {
        if (scope == 1) t_iopol[type] = policy;
        else g_iopol[scope][type].store(policy, std::memory_order_relaxed);
      } else if (a[0] == 1) {
        int32_t v = scope == 1 ? t_iopol[type] : g_iopol[scope][type].load(std::memory_order_relaxed);
        memcpy(gp<uint8_t>(a[1]) + 8, &v, 4);
      } else {
        *out = Sys::fail(d::EINVAL_);
        return true;
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition: {
      // (operation, uint64_t* cid, flags): CREATE 1 returns a new id
      if (a[0] == 1 && a[1]) {
        uint64_t id = g_next_coalition.fetch_add(1);
        memcpy(gp<uint8_t>(a[1]), &id, 8);
      }
      *out = Sys::ok(0);
      return true;
    }
    case B_coalition_info:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_persona:
      *out = persona_call(a);
      return true;
    case B_fileport_makeport:
      *out = fileport_makeport(static_cast<int>(a[0]), a[1]);
      return true;
    case B_fileport_makefd:
      *out = fileport_makefd(static_cast<uint32_t>(a[0]));
      return true;
    case B_csrctl:
      *out = Sys::fail(d::EPERM_);    // all protections on
      return true;
    case B_audit_session_self:
      *out = Sys::ok(0);              // MACH_PORT_NULL: no audit sessions
      return true;
    case B_getaudit_addr:
      if (a[0] && a[1]) memset(gp<uint8_t>(a[0]), 0, a[1]);
      *out = Sys::ok();
      return true;
    case B_kas_info:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_stack_snapshot_with_config:
    case B_microstackshot:
    case B_grab_pgo_data:
      *out = Sys::fail(d::ENOTSUP_);
      return true;
    case B_thread_selfusage:
      *out = Sys::ok(0);
      return true;
    case B_thread_selfcounts:
      if (a[1] && a[2]) memset(gp<uint8_t>(a[1]), 0, a[2]);
      *out = Sys::ok();
      return true;
    case B_os_fault_with_payload:
      logf("ikernel: os_fault_with_payload ns %llu code %#llx: %s", (unsigned long long)a[0],
           (unsigned long long)a[1], a[4] ? reinterpret_cast<const char*>(a[4]) : "");
      *out = Sys::ok();
      return true;
    case B_gethostuuid: {
      // (uuid_t, timespec*): the platform UUID (IOPlatformUUID)
      static const uint8_t kUuid[16] = {0x6B, 0x0E, 0x3C, 0x9A, 0x1D, 0x27, 0x4F, 0x2A,
                                        0x9C, 0x11, 0xD2, 0x7A, 0x00, 0x00, 0x00, 0x01};
      memcpy(gp<uint8_t>(a[0]), kUuid, 16);
      *out = Sys::ok();
      return true;
    }
    case B_getrusage:
      if (a[1]) memset(gp<uint8_t>(a[1]), 0, 144);
      *out = Sys::ok();
      return true;
    case B_setrlimit:
      *out = Sys::ok();
      return true;
    case B_sigpending:
      if (a[0]) memset(gp<uint8_t>(a[0]), 0, 4);
      *out = Sys::ok();
      return true;
    case B_task_read_for_pid:
    case B_task_inspect_for_pid:
      *out = Sys::fail(d::EPERM_);
      return true;
    default:
      return false;
  }
}

}  // namespace idroid::trap
