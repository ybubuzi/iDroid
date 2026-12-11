// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl: the values an iPhone 14 (iPhone14,7, D27AP, A15) on iOS 27.2.1 (24B156) reports,
// with host counts for CPUs and memory, and the device and system of the root (identity.h).
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <asm/hwcap.h>
#include <sys/auxv.h>
#include <sys/sysinfo.h>
#include "cpu_topo.h"
#include <sys/uio.h>
#include <unistd.h>

#include <algorithm>
#include <cstring>
#include <ctime>
#include <vector>

#include "commpage.h"
#include "darwin.h"
#include "identity.h"
#include "log.h"
#include "memobj.h"
#include "proc.h"
#include "trap.h"
#include "vm.h"
#include "wifi.h"

namespace idroid::trap {
Sys resolve4(const uint64_t* a);
namespace {

namespace d = idroid::darwin;

enum class T { kStr, kI32, kI64, kOpaque };

struct Value {
  T type;
  const char* s = nullptr;
  int64_t i = 0;
  const void* p = nullptr;
  size_t len = 0;
};

using Getter = Value (*)();

struct Entry {
  const char* name;
  int oid[4];  // CTL_* numbers for the classic MIBs; {0} -> synthetic OID from the index
  Getter get;
};

int ncpu() { return static_cast<int>(sysconf(_SC_NPROCESSORS_CONF)); }
int hwcap(unsigned long bit) { return (getauxval(AT_HWCAP) & bit) != 0 ? 1 : 0; }
int hwcap2(unsigned long bit) { return (getauxval(AT_HWCAP2) & bit) != 0 ? 1 : 0; }
int64_t memsize() {
  struct sysinfo si;
  sysinfo(&si);
  return static_cast<int64_t>(si.totalram) * si.mem_unit;
}

Value str(const char* s) { return {T::kStr, s}; }
Value i32(int64_t v) { return {T::kI32, nullptr, v}; }
Value i64(int64_t v) { return {T::kI64, nullptr, v}; }

struct timeval32x { int64_t sec; int32_t usec; int32_t pad; };
timeval32x g_boottime;
const timeval32x kZeroTimeval{};

const Entry kEntries[] = {
    {"kern.ostype", {1, 1}, [] { return str("Darwin"); }},
    {"kern.osrelease", {1, 2}, [] { return str("27.2.0"); }},
    {"kern.osrevision", {1, 3}, [] { return i32(199506); }},
    {"kern.version", {1, 4}, [] { return str(identity::get().kern_version); }},
    {"kern.maxvnodes", {1, 5}, [] { return i32(150000); }},
    {"kern.maxproc", {1, 6}, [] { return i32(2000); }},
    {"kern.maxfiles", {1, 7}, [] { return i32(150000); }},
    {"kern.argmax", {1, 8}, [] { return i32(1048576); }},
    {"kern.securelevel", {1, 9}, [] { return i32(0); }},
    {"kern.hostname", {1, 10}, [] { return str(identity::get().hostname); }},
    {"kern.boottime", {1, 21}, [] { return Value{T::kOpaque, nullptr, 0, &g_boottime, 16}; }},
    {"kern.waketime", {0}, [] { return Value{T::kOpaque, nullptr, 0, &kZeroTimeval, 16}; }},
    {"kern.maxfilesperproc", {1, 29}, [] { return i32(10240); }},
    {"kern.maxprocperuid", {1, 30}, [] { return i32(1000); }},
    {"kern.usrstack64", {1, 59}, [] { return i64(0x170000000); }},
    {"kern.osversion", {1, 65}, [] { return str(identity::get().os_build); }},
    {"kern.osproductversion", {0}, [] { return str(identity::get().os_version); }},
    {"kern.osproductversioncompat", {0}, [] { return str(identity::get().os_version); }},
    {"kern.osreleasetype", {0}, [] { return str("User"); }},
    {"kern.secure_kernel", {0}, [] { return i32(1); }},
    {"kern.hv_vmm_present", {0}, [] { return i32(0); }},
    {"kern.willshutdown", {0}, [] { return i32(0); }},
    {"kern.development", {0}, [] { return i32(0); }},
    {"kern.num_tasks", {0}, [] { return i32(4096); }},
    {"kern.num_threads", {0}, [] { return i32(20480); }},
    {"kern.uuid", {0}, [] { return str("2E2AB47B-9C29-3D5B-9F11-2F6E6C2C1A27"); }},
    {"kern.bootsessionuuid", {0}, [] { return str("6F1B2B7C-34A4-4E0C-9B0A-1D4D8E2A9C10"); }},
    {"kern.osvariant_status", {0}, [] { return i64(0); }},
    {"kern.dyld_system_flags", {0}, [] { return i64(0); }},
    {"kern.monotonicclock", {0}, [] { return i32(1); }},
    // The RTC's clock, as CoreTime reads it: microseconds, and its resolution.
    {"kern.monotonicclock_usecs", {0}, [] {
       struct timespec ts;
       clock_gettime(CLOCK_REALTIME, &ts);
       return i64(int64_t{ts.tv_sec} * 1000000 + ts.tv_nsec / 1000);
     }},
    {"kern.monotonicclock_rate_usecs", {0}, [] { return i32(1); }},
    {"kern.tcsm_available", {0}, [] { return i32(0); }},
    {"kern.exclaves_status", {0}, [] { return i32(0xFF); }},  // EXCLAVES_STATUS_NOT_SUPPORTED
    {"kern.exclaves_relaxed_requirements", {0}, [] { return i32(1); }},
    {"kern.initproc_spawned", {0}, [] { return i32(1); }},
    {"kern.minimalboot", {0}, [] { return i32(0); }},
    {"kern.bootargs", {0}, [] { return str(""); }},
    {"kern.osbuildconfig", {0}, [] { return str("user"); }},
    {"kern.dyld_flags", {0}, [] { return i64(0); }},
    {"hw.osenvironment", {0}, [] { return str(""); }},
    {"hw.target", {0}, [] { return str(identity::get().board); }},
    {"hw.jetsam_properties_product_type", {0}, [] { return str(identity::get().target_type); }},
    {"hw.ephemeral_storage", {0}, [] { return i32(0); }},
    {"hw.features.allows_security_research", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state_public", {0}, [] { return i32(0); }},
    {"kern.prng.user_reseed_count", {0}, [] { return i64(0); }},
    {"vm.ecc.enabled", {0}, [] { return i32(0); }},
    {"kern.bootobjectspath", {0}, [] { return str(""); }},
    {"kern.memorystatus_level", {0}, [] { return i32(proc::memorystatus_level()); }},
    {"hw.machine", {6, 1}, [] { return str(identity::get().machine); }},
    {"hw.model", {6, 2}, [] { return str(identity::get().board); }},
    {"hw.ncpu", {6, 3}, [] { return i32(ncpu()); }},
    {"hw.byteorder", {6, 4}, [] { return i32(1234); }},
    {"hw.physmem", {6, 5}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.usermem", {6, 6}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.pagesize", {6, 7}, [] { return i64(16384); }},
    {"hw.memsize", {6, 24}, [] { return i64(memsize()); }},
    {"hw.availcpu", {6, 25}, [] { return i32(ncpu()); }},
    {"hw.activecpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.cputype", {0}, [] { return i32(0x0100000C); }},
    {"hw.cpusubtype", {0}, [] { return i32(2); }},
    {"hw.cpu64bit_capable", {0}, [] { return i32(1); }},
    {"hw.cpufamily", {0}, [] { return i32(static_cast<int32_t>(0xda33d83du)); }},
    {"hw.cpusubfamily", {0}, [] { return i32(2); }},
    {"hw.cachelinesize", {0}, [] { return i64(128); }},
    {"hw.l1icachesize", {0}, [] { return i64(131072); }},
    {"hw.l1dcachesize", {0}, [] { return i64(65536); }},
    {"hw.l2cachesize", {0}, [] { return i64(4194304); }},
    {"hw.tbfrequency", {0}, [] { return i64(commpage::kFrequency); }},
    {"hw.pagesize32", {0}, [] { return i64(16384); }},
    {"hw.targettype", {0}, [] { return str(identity::get().target_type); }},
    {"hw.product", {0}, [] { return str(identity::get().machine); }},
    {"hw.nperflevels", {0}, [] { return i32(cpu_topo::info().heterogeneous ? 2 : 1); }},
    {"hw.perflevel0.name", {0}, [] { return str("Performance"); }},
    {"hw.perflevel0.physicalcpu", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.logicalcpu", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.physicalcpu_max", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel0.logicalcpu_max", {0}, [] { return i32(cpu_topo::info().p_cpus); }},
    {"hw.perflevel1.name", {0}, [] { return str("Efficiency"); }},
    {"hw.perflevel1.physicalcpu", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.logicalcpu", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.physicalcpu_max", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.perflevel1.logicalcpu_max", {0}, [] { return i32(cpu_topo::info().e_cpus); }},
    {"hw.optional.arm64", {0}, [] { return i32(1); }},
    {"hw.optional.neon", {0}, [] { return i32(1); }},
    {"hw.optional.floatingpoint", {0}, [] { return i32(1); }},
    {"hw.optional.armv8_crc32", {0}, [] { return i32(hwcap(HWCAP_CRC32)); }},
    {"hw.optional.armv8_1_atomics", {0}, [] { return i32(hwcap(HWCAP_ATOMICS)); }},
    {"hw.optional.armv8_2_fhm", {0}, [] { return i32(hwcap(HWCAP_ASIMDFHM)); }},
    {"hw.optional.armv8_2_sha3", {0}, [] { return i32(hwcap(HWCAP_SHA3)); }},
    {"hw.optional.armv8_2_sha512", {0}, [] { return i32(hwcap(HWCAP_SHA512)); }},
    {"hw.optional.armv8_3_compnum", {0}, [] { return i32(hwcap(HWCAP_FCMA)); }},
    {"hw.optional.arm.FEAT_LSE", {0}, [] { return i32(hwcap(HWCAP_ATOMICS)); }},
    {"hw.optional.arm.FEAT_LSE2", {0}, [] { return i32(hwcap(HWCAP_USCAT)); }},
    {"hw.optional.arm.FEAT_FP16", {0}, [] { return i32(hwcap(HWCAP_FPHP)); }},
    {"hw.optional.arm.FEAT_FHM", {0}, [] { return i32(hwcap(HWCAP_ASIMDFHM)); }},
    {"hw.optional.arm.FEAT_DotProd", {0}, [] { return i32(hwcap(HWCAP_ASIMDDP)); }},
    {"hw.optional.arm.FEAT_FCMA", {0}, [] { return i32(hwcap(HWCAP_FCMA)); }},
    {"hw.optional.arm.FEAT_JSCVT", {0}, [] { return i32(hwcap(HWCAP_JSCVT)); }},
    {"hw.optional.arm.FEAT_LRCPC", {0}, [] { return i32(hwcap(HWCAP_LRCPC)); }},
    {"hw.optional.arm.FEAT_LRCPC2", {0}, [] { return i32(hwcap(HWCAP_ILRCPC)); }},
    {"hw.optional.arm.FEAT_SHA3", {0}, [] { return i32(hwcap(HWCAP_SHA3)); }},
    {"hw.optional.arm.FEAT_SHA512", {0}, [] { return i32(hwcap(HWCAP_SHA512)); }},
    {"hw.optional.arm.FEAT_FlagM", {0}, [] { return i32(hwcap(HWCAP_FLAGM)); }},
    {"hw.optional.arm.FEAT_FlagM2", {0}, [] { return i32(hwcap2(HWCAP2_FLAGM2)); }},
    {"hw.optional.arm.FEAT_FRINTTS", {0}, [] { return i32(hwcap2(HWCAP2_FRINT)); }},
    {"hw.optional.arm.FEAT_I8MM", {0}, [] { return i32(hwcap2(HWCAP2_I8MM)); }},
    {"hw.optional.arm.FEAT_BF16", {0}, [] { return i32(hwcap2(HWCAP2_BF16)); }},
    {"hw.optional.arm.FEAT_DIT", {0}, [] { return i32(hwcap(HWCAP_DIT)); }},
    {"hw.optional.arm.FEAT_DPB", {0}, [] { return i32(hwcap(HWCAP_DCPOP)); }},
    {"hw.optional.arm.FEAT_DPB2", {0}, [] { return i32(hwcap2(HWCAP2_DCPODP)); }},
    {"hw.optional.arm.FEAT_SB", {0}, [] { return i32(hwcap(HWCAP_SB)); }},
    {"hw.optional.arm.FEAT_BTI", {0}, [] { return i32(hwcap2(HWCAP2_BTI)); }},
    {"hw.optional.arm.FEAT_SME", {0}, [] { return i32(0); }},
    {"hw.optional.arm.FEAT_SME2", {0}, [] { return i32(0); }},
    {"hw.optional.arm.FEAT_PAuth", {0}, [] { return i32(hwcap(HWCAP_PACA)); }},
    {"hw.optional.amx_version", {0}, [] { return i32(0); }},
    {"vm.memory_pressure", {0}, [] { return i32(proc::memory_pressure()); }},
    {"vm.page_free_count", {0}, [] { return i32(100000); }},
    {"vm.vm_page_free_target", {0}, [] { return i32(4000); }},
    {"vm.shared_region_pager_reclaimed", {0}, [] { return i32(0); }},
    {"vm.malloc_ranges", {0}, [] { return str("0x400000000:0x500000000 0x780000000:0xfc0000000"); }},
    {"machdep.wake_abstime", {0}, [] { return i64(0); }},
    {"machdep.wake_conttime", {0}, [] { return i64(0); }},
    {"security.mac.amfi.developer_mode_status", {0}, [] { return i32(1); }},
    {"security.mac.sandbox.sentinel", {0}, [] { return str(".sb-00000000"); }},
    {"net.link.generic.system.ifcount", {0}, [] { return i32(4); }},
};
constexpr int kCount = sizeof kEntries / sizeof kEntries[0];
constexpr int kSyntheticBase = 0x1000;  // OIDs {kSyntheticBase + index}

const Entry* by_name(const char* n, size_t len) {
  for (const auto& e : kEntries)
    if (strlen(e.name) == len && memcmp(e.name, n, len) == 0) return &e;
  return nullptr;
}

const Entry* by_oid(const int* oid, unsigned n) {
  if (n == 1 && oid[0] >= kSyntheticBase && oid[0] < kSyntheticBase + kCount)
    return &kEntries[oid[0] - kSyntheticBase];
  if (n != 2) return nullptr;
  for (const auto& e : kEntries)
    if (e.oid[0] == oid[0] && e.oid[1] == oid[1]) return &e;
  return nullptr;
}

Sys read_value(const Entry& e, uint64_t oldp, uint64_t oldlenp) {
  Value v = e.get();
  int32_t i32v = static_cast<int32_t>(v.i);
  const void* src;
  size_t len;
  switch (v.type) {
    case T::kStr: src = v.s; len = strlen(v.s) + 1; break;
    case T::kI32: src = &i32v; len = 4; break;
    case T::kI64: src = &v.i; len = 8; break;
    default: src = v.p; len = v.len; break;
  }
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  memcpy(&cap, reinterpret_cast<void*>(oldlenp), 8);
  // XNU's sysctl_io_number: a 64-bit number read into an int when it fits in one
  // (getpagesize reads hw.pagesize that way).
  if (v.type == T::kI64 && oldp && cap == 4 && v.i == static_cast<int64_t>(i32v)) {
    src = &i32v;
    len = 4;
  }
  if (oldp) {
    if (cap < len && v.type != T::kStr) return Sys::fail(d::ENOMEM_);
    size_t n = cap < len ? cap : len;
    memcpy(reinterpret_cast<void*>(oldp), src, n);
    if (cap < len) {
      memcpy(reinterpret_cast<void*>(oldlenp), &n, 8);
      return Sys::fail(d::ENOMEM_);
    }
  }
  uint64_t l = len;
  memcpy(reinterpret_cast<void*>(oldlenp), &l, 8);
  return Sys::ok();
}

// Values the guest sets for names this table does not know (hw.mempath, ...): kept so
// that a later read returns them.
struct Dyn { char name[96]; uint8_t val[256]; uint32_t len; bool set; };
constexpr int kDynBase = 0x2000;  // OIDs {kDynBase + index} for these
constexpr int kResolve4Oid = 0x1fff;  // net.idroid.resolve4 (bypassing g_dyn)
constexpr char kResolve4Name[] = "net.idroid.resolve4";
Dyn g_dyn[64];
int g_ndyn;

Dyn* dyn_find(const char* n, size_t len) {
  for (int i = 0; i < g_ndyn; ++i)
    if (strlen(g_dyn[i].name) == len && memcmp(g_dyn[i].name, n, len) == 0) return &g_dyn[i];
  return nullptr;
}

Sys dyn_read(const Dyn& dv, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  memcpy(&cap, reinterpret_cast<void*>(oldlenp), 8);
  if (oldp) {
    if (cap < dv.len) return Sys::fail(d::ENOMEM_);
    memcpy(reinterpret_cast<void*>(oldp), dv.val, dv.len);
  }
  uint64_t l = dv.len;
  memcpy(reinterpret_cast<void*>(oldlenp), &l, 8);
  return Sys::ok();
}

}  // namespace

// The guest's memory as XNU's copyin/copyout reach it: an address not mapped (writable, for
// a write) is EFAULT for the caller, not a fault in ikernel. A copy-on-write snapshot is
// write-protected until written (memobj::prepare_write).
// Only the guest's range counts: ikernel's own memory is mapped in the same process.
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!vm::range_in_guest(src, n)) return false;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  auto write = [&] { return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n); };
  return write() || (memobj::prepare_write(dst, n) && write());
}

namespace {

// KERN_PROC_PID: struct kinfo_proc (LP64, 648 bytes on arm64).
// Layout: XNU bsd/sys/sysctl.h (kinfo_proc, eproc) and bsd/sys/proc.h (extern_proc),
// as used by the Darwin 27.2 (xnu-13432.42.3) guest. Fill the fields programs read:
// the pid, the name (powerlogd runs only if its parent's is launchd's), the parent, the ids.
// A pid not in the table reads as no process: length 0.
Sys kern_proc_pid(int32_t pid, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  constexpr size_t kSize = 648;
  proc::Info info;
  uint64_t len = proc::info_of_pid(pid, &info) ? kSize : 0;
  if (oldp && len) {
    uint64_t cap;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < kSize) {
      len = 0;
      if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
    uint8_t b[kSize] = {};
    auto put = [&](size_t off, uint32_t v) { memcpy(b + off, &v, 4); };
    put(32, 0x4);                   // p_flag: P_LP64
    b[36] = info.exited ? 5 : 2;    // p_stat: SZOMB until its parent reaps it, else SRUN
    put(40, static_cast<uint32_t>(pid));
    memcpy(b + 243, info.comm, sizeof info.comm);  // p_comm
    const proc::Cred& cr = info.cred;
    put(392, cr.ruid);  // e_pcred
    put(396, cr.svuid);
    put(400, cr.rgid);
    put(404, cr.svgid);
    put(420, cr.euid);  // e_ucred.cr_uid
    const uint16_t group_count = 1;
    memcpy(b + 424, &group_count, sizeof group_count);  // e_ucred.cr_ngroups
    put(428, cr.egid);  // e_ucred.cr_groups[0]
    put(560, static_cast<uint32_t>(info.ppid));  // e_ppid
    put(564, proc::kProcessGroup);              // e_pgid
    if (!copy_out(oldp, b, kSize)) return Sys::fail(d::EFAULT_);
  }
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys net_rt_iflist(int af, int op, int idx_filter, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  wifi::Report wr{};
  wifi::current(&wr);
  const bool en0_up = wr.powered != 0;
  const bool en0_active = wr.powered != 0 && wr.associated != 0 && wr.ipv4_addr != 0;
  const uint32_t en0_mask = wr.ipv4_mask ? wr.ipv4_mask : htonl(0xffffff00u);

  std::vector<uint8_t> out;
  out.reserve(512);
  auto append_if = [&](uint16_t index, const char* ifname, uint8_t iftype, int32_t flags,
                       uint32_t mtu, const uint8_t* mac, uint8_t mac_len, bool has_ipv4,
                       uint32_t ip_be, uint32_t mask_be, bool has_brd) {
    if (idx_filter && idx_filter != index) return;
    const bool v2 = (op == 6);
    const size_t hdr_len = v2 ? 160 : 112;
    const size_t sdl_len = 24;
    const size_t msg_len = hdr_len + sdl_len;
    size_t base = out.size();
    out.resize(base + msg_len, 0);
    uint8_t* m = out.data() + base;
    uint16_t msglen16 = static_cast<uint16_t>(msg_len);
    memcpy(m + 0, &msglen16, 2);
    m[2] = 5;                       // RTM_VERSION
    m[3] = v2 ? 0x12 : 0x0e;        // RTM_IFINFO2 / RTM_IFINFO
    int32_t addrs = 0x10;           // RTA_IFP
    memcpy(m + 4, &addrs, 4);
    memcpy(m + 8, &flags, 4);
    memcpy(m + 12, &index, 2);
    uint8_t* id = m + (v2 ? 32 : 16);
    id[0] = iftype;                 // ifi_type
    id[3] = mac_len;                // ifi_addrlen
    id[4] = mac_len ? 14 : 0;       // ifi_hdrlen
    memcpy(id + 8, &mtu, 4);        // ifi_mtu
    uint64_t baud64 = mac_len ? static_cast<uint64_t>(wr.link_speed ? wr.link_speed : 866) * 1000000ull : 0ull;
    if (v2) {
      memcpy(id + 16, &baud64, 8);
    } else {
      uint32_t baud32 = static_cast<uint32_t>(std::min<uint64_t>(baud64, 0xffffffffu));
      memcpy(id + 16, &baud32, 4);
    }
    uint8_t* sdl = m + hdr_len;
    size_t nlen = strlen(ifname);
    sdl[0] = static_cast<uint8_t>(sdl_len);
    sdl[1] = 18;  // AF_LINK
    memcpy(sdl + 2, &index, 2);
    sdl[4] = iftype;
    sdl[5] = static_cast<uint8_t>(nlen);
    sdl[6] = mac_len;
    sdl[7] = 0;
    memcpy(sdl + 8, ifname, nlen);
    if (mac && mac_len) memcpy(sdl + 8 + nlen, mac, mac_len);

    if (has_ipv4 && (af == 0 || af == 2)) {  // AF_UNSPEC or AF_INET
      const size_t amsg_len = 20 + 48;
      size_t abase = out.size();
      out.resize(abase + amsg_len, 0);
      uint8_t* a = out.data() + abase;
      uint16_t alen16 = static_cast<uint16_t>(amsg_len);
      memcpy(a + 0, &alen16, 2);
      a[2] = 5;     // RTM_VERSION
      a[3] = 0x0c;  // RTM_NEWADDR
      int32_t aaddrs = 0x04 | 0x20 | 0x80;  // RTA_NETMASK | RTA_IFA | RTA_BRD
      memcpy(a + 4, &aaddrs, 4);
      int32_t aflags = 0;
      memcpy(a + 8, &aflags, 4);
      memcpy(a + 12, &index, 2);
      auto put_sin = [](uint8_t* dst, uint32_t ip) {
        dst[0] = 16;  // sin_len
        dst[1] = 2;   // AF_INET
        memcpy(dst + 4, &ip, 4);
      };
      put_sin(a + 20, mask_be);
      put_sin(a + 36, ip_be);
      put_sin(a + 52, has_brd ? (ip_be | ~mask_be) : ip_be);
    }
  };

  append_if(1, "lo0", 0x18 /* IFT_LOOP */, 0x8049, 16384, nullptr, 0, true,
            htonl(0x7f000001u), htonl(0xff000000u), false);
  append_if(4, "en0", 0x06 /* IFT_ETHER */, en0_up ? 0x8863 : 0x8822, 1500, wifi::kEn0Mac, 6,
            en0_active, wr.ipv4_addr, en0_mask, true);

  uint64_t len = out.size();
  if (oldp) {
    uint64_t cap = 0;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < len) {
      if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
    if (!copy_out(oldp, out.data(), len)) return Sys::fail(d::EFAULT_);
  }
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys net_rt_dump(int af, int op, int flags_arg, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  wifi::Report wr{};
  wifi::current(&wr);
  const bool en0_active = wr.powered != 0 && wr.associated != 0 && wr.ipv4_addr != 0;
  std::vector<uint8_t> out;
  const bool has_gw = (wr.ipv4_gw != 0);
  const int32_t route_flags = 0x1 | (has_gw ? 0x2 : 0) | 0x40 | 0x800;  // RTF_UP [| RTF_GATEWAY] | RTF_DONE | RTF_STATIC
  const bool want_flags = (op != 2 && op != 10) || (route_flags & flags_arg) != 0;
  if (want_flags && en0_active && (af == 0 || af == 2)) {
    const bool v2 = (op == 7);
    constexpr size_t kHdrLen = 92;
    const size_t gw_len = has_gw ? 16 : 24;
    const size_t msg_len = kHdrLen + 16 + gw_len + 16;  // DST + GATEWAY + NETMASK
    out.resize(msg_len, 0);
    uint8_t* m = out.data();
    uint16_t msglen16 = static_cast<uint16_t>(msg_len);
    memcpy(m + 0, &msglen16, 2);
    m[2] = 5;                             // RTM_VERSION
    m[3] = v2 ? 0x14 : 0x04;              // RTM_GET2 / RTM_GET
    uint16_t idx = 4;                     // en0
    memcpy(m + 4, &idx, 2);
    memcpy(m + 8, &route_flags, 4);
    int32_t addrs = 0x1 | 0x2 | 0x4;      // RTA_DST | RTA_GATEWAY | RTA_NETMASK
    memcpy(m + 12, &addrs, 4);
    if (v2) {
      int32_t refcnt = 1;
      memcpy(m + 16, &refcnt, 4);
    }
    auto put_sin = [](uint8_t* dst, uint32_t ip) {
      dst[0] = 16;  // sin_len
      dst[1] = 2;   // AF_INET
      memcpy(dst + 4, &ip, 4);
    };
    put_sin(m + kHdrLen + 0, 0);          // DST: 0.0.0.0
    if (has_gw) {
      put_sin(m + kHdrLen + 16, wr.ipv4_gw);
    } else {
      uint8_t* sdl = m + kHdrLen + 16;
      sdl[0] = 24;
      sdl[1] = 18;  // AF_LINK
      memcpy(sdl + 2, &idx, 2);
      sdl[4] = 0x06;
      sdl[5] = 3;
      sdl[6] = 6;
      memcpy(sdl + 8, "en0", 3);
      memcpy(sdl + 11, wifi::kEn0Mac, 6);
    }
    put_sin(m + kHdrLen + 16 + gw_len, 0);  // NETMASK: 0.0.0.0
  }
  uint64_t len = out.size();
  if (oldp) {
    uint64_t cap = 0;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < len) {
      if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
    if (len && !copy_out(oldp, out.data(), len)) return Sys::fail(d::EFAULT_);
  }
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys net_if_mib(const int* name, unsigned n, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  if (n < 5 || name[2] != 0) return Sys::fail(d::ENOENT_);
  auto write_blob = [&](const void* src, uint64_t len) -> Sys {
    if (oldp) {
      uint64_t cap = 0;
      if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
      if (cap < len) {
        if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
        return Sys::fail(d::ENOMEM_);
      }
      if (!copy_out(oldp, src, len)) return Sys::fail(d::EFAULT_);
    }
    if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  };
  if (n == 5 && name[3] == 1 && name[4] == 1) {  // IFMIB_SYSTEM, IFMIB_IFCOUNT
    int32_t ifcount = 4;
    return write_blob(&ifcount, sizeof ifcount);
  }
  wifi::Report wr{};
  wifi::current(&wr);
  const bool en0_up = wr.powered != 0;
  auto append_mib = [&](std::vector<uint8_t>& dst, int idx) {
    constexpr size_t kSize = 180;
    size_t base = dst.size();
    dst.resize(base + kSize, 0);
    uint8_t* p = dst.data() + base;
    const char* ifn = (idx == 1) ? "lo0" : "en0";
    memcpy(p, ifn, strlen(ifn));
    uint32_t flags = (idx == 1) ? 0x8049u : (en0_up ? 0x8863u : 0x8822u);
    memcpy(p + 20, &flags, 4);
    uint8_t* d = p + 52;
    d[0] = (idx == 1) ? 0x18 : 0x06;  // ifi_type (IFT_LOOP / IFT_ETHER)
    d[3] = (idx == 1) ? 0 : 6;        // ifi_addrlen
    d[4] = (idx == 1) ? 0 : 14;       // ifi_hdrlen
    uint32_t mtu = (idx == 1) ? 16384u : 1500u;
    memcpy(d + 8, &mtu, 4);
    uint64_t baud = (idx == 1) ? 0ull : static_cast<uint64_t>(wr.link_speed ? wr.link_speed : 866) * 1000000ull;
    memcpy(d + 16, &baud, 8);
  };
  if (n == 6 && name[3] == 2 && name[5] == 1) {  // IFMIB_IFDATA, idx, IFDATA_GENERAL
    if (name[4] != 1 && name[4] != 4) return Sys::fail(d::ENOENT_);
    std::vector<uint8_t> out;
    append_mib(out, name[4]);
    return write_blob(out.data(), out.size());
  }
  if (name[3] == 3 && ((n == 5 && name[4] == 1) || (n == 6 && name[5] == 1))) {  // IFMIB_IFALLDATA
    std::vector<uint8_t> out;
    append_mib(out, 1);
    append_mib(out, 4);
    return write_blob(out.data(), out.size());
  }
  return Sys::fail(d::ENOENT_);
}

}  // namespace

// sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctl(Ctx&, const uint64_t* a) {
  if (!g_boottime.sec) g_boottime.sec = time(nullptr) - 60;
  const int* name = reinterpret_cast<const int*>(a[0]);
  unsigned n = static_cast<unsigned>(a[1]);
  if (n >= 2 && name[0] == 0 && name[1] == 3) {
    // sysctl.name2oid: newp = name, oldp = int[]
    const char* nm = reinterpret_cast<const char*>(a[4]);
    size_t nl = a[5];
    while (nl && nm[nl - 1] == 0) --nl;
    if (nl == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, nl)) {
      int oid = kResolve4Oid;
      memcpy(reinterpret_cast<void*>(a[2]), &oid, 4);
      uint64_t l = 4;
      memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
      return Sys::ok();
    }
    const Entry* e = by_name(nm, nl);
    ILOG(kTrap, "  name2oid %.*s", static_cast<int>(nl), nm);
    if (!e && nl < sizeof g_dyn[0].name) {
      // Unknown: an OID that reads ENOENT until the guest writes a value.
      Dyn* dv = dyn_find(nm, nl);
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, nl);
        dv->name[nl] = 0;
      }
      if (dv) {
        int oid = kDynBase + static_cast<int>(dv - g_dyn);
        memcpy(reinterpret_cast<void*>(a[2]), &oid, 4);
        uint64_t l = 4;
        memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
        ILOG(kMissing, "sysctl name2oid %.*s (unknown: settable)", static_cast<int>(nl), nm);
        return Sys::ok();
      }
    }
    if (!e) {
      ILOG(kMissing, "sysctl name2oid %.*s", static_cast<int>(nl), nm);
      return Sys::fail(d::ENOENT_);
    }
    int oid[2];
    unsigned on = e->oid[0] ? 2 : 1;
    if (e->oid[0]) { oid[0] = e->oid[0]; oid[1] = e->oid[1]; }
    else oid[0] = kSyntheticBase + static_cast<int>(e - kEntries);
    memcpy(reinterpret_cast<void*>(a[2]), oid, on * 4);
    uint64_t l = on * 4;
    memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
    return Sys::ok();
  }
  if (n == 1 && name[0] == kResolve4Oid) return resolve4(a);
  if (n == 1 && name[0] >= kDynBase && name[0] < kDynBase + g_ndyn) {
    Dyn& dv = g_dyn[name[0] - kDynBase];
    if (a[4]) {
      dv.len = static_cast<uint32_t>(a[5] < sizeof dv.val ? a[5] : sizeof dv.val);
      memcpy(dv.val, reinterpret_cast<void*>(a[4]), dv.len);
      dv.set = true;
      return Sys::ok();
    }
    if (!dv.set) return Sys::fail(d::ENOENT_);
    return dyn_read(dv, a[2], a[3]);
  }
  const Entry* e = by_oid(name, n);
  if (!e) {
    if (n == 6 && name[0] == 4 && name[1] == 17 && (name[4] == 3 || name[4] == 6))
      return net_rt_iflist(name[3], name[4], name[5], a[2], a[3]);
    if (n == 6 && name[0] == 4 && name[1] == 17 && (name[4] == 1 || name[4] == 2 || name[4] == 7 || name[4] == 10))
      return net_rt_dump(name[3], name[4], name[5], a[2], a[3]);
    if (n >= 5 && name[0] == 4 && name[1] == 18)
      return net_if_mib(name, n, a[2], a[3]);
    if (n == 4 && name[0] == 1 && name[1] == 14 && name[2] == 1)  // KERN_PROC, KERN_PROC_PID
      return kern_proc_pid(name[3], a[2], a[3]);
    if (n >= 2 && name[0] == 1 && name[1] == 14) {  // KERN_PROC: no process list yet
      ILOG(kMissing, "sysctl kern.proc %d", n > 2 ? name[2] : -1);
      if (a[3]) { uint64_t z = 0; memcpy(reinterpret_cast<void*>(a[3]), &z, 8); }
      return Sys::ok();
    }
    ILOG(kMissing, "sysctl oid %d.%d (%u)", n > 0 ? name[0] : -1, n > 1 ? name[1] : -1, n);
    return Sys::fail(d::ENOENT_);
  }
  if (a[4]) return Sys::ok();  // writes are accepted and ignored
  return read_value(*e, a[2], a[3]);
}

// sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctlbyname(Ctx&, const uint64_t* a) {
  if (!g_boottime.sec) g_boottime.sec = time(nullptr) - 60;
  const char* nm = reinterpret_cast<const char*>(a[0]);
  if (a[1] == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, a[1])) return resolve4(a);
  const Entry* e = by_name(nm, a[1]);
  if (!e) {
    Dyn* dv = dyn_find(nm, a[1]);
    if (a[4] && a[1] < sizeof g_dyn[0].name) {  // a write: remember it
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, a[1]);
        dv->name[a[1]] = 0;
      }
      if (dv) {
        dv->len = static_cast<uint32_t>(a[5] < sizeof dv->val ? a[5] : sizeof dv->val);
        memcpy(dv->val, reinterpret_cast<void*>(a[4]), dv->len);
        dv->set = true;
      }
      ILOG(kMissing, "sysctlbyname %.*s set (kept)", static_cast<int>(a[1]), nm);
      return Sys::ok();
    }
    if (dv && dv->set) return dyn_read(*dv, a[2], a[3]);
    ILOG(kMissing, "sysctlbyname %.*s", static_cast<int>(a[1]), nm);
    return Sys::fail(d::ENOENT_);
  }
  if (a[4]) return Sys::ok();
  return read_value(*e, a[2], a[3]);
}

}  // namespace idroid::trap
