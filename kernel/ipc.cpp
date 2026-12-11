// SPDX-License-Identifier: GPL-3.0-or-later

#include "signals.h"
#include "ipc.h"

#include <cstdlib>
#include <pthread.h>
#include <unistd.h>

#include <atomic>
#include <climits>
#include <cstddef>
#include <cstdio>
#include <cstring>
#include <vector>
#include <ctime>

#include "commpage.h"
#include "gpu.h"
#include "iosurface.h"
#include "lock.h"
#include "log.h"
#include "memobj.h"
#include "proc.h"
#include "shm.h"
#include "vm.h"

namespace idroid::ipc {
namespace {

// ---- shared tables ---------------------------------------------------------------------

enum class Kind : uint8_t { kNormal, kSet, kTimer, kKobj };

enum : uint8_t {  // right types carried by messages (as the receiver sees them)
  R_NONE = 0, R_RECEIVE = 16, R_SEND = 17, R_SEND_ONCE = 18,
};

constexpr uint32_t kDead = UINT32_MAX;

struct Desc {
  uint8_t type;      // 0 port, 1 OOL, 2 OOL ports, 3 OOL volatile, 4 guarded port
  uint8_t right;
  uint8_t copy, dealloc;
  uint32_t port;     // port id (0: null, kDead: dead)
  uint32_t count;
  uint64_t size;
  uint8_t* data;     // OOL bytes (shared arena)
  uint32_t* ports;   // OOL ports (shared arena)
  uint8_t* rights;
  uint64_t guard_ctx;
  uint16_t guard_flags;
};

struct Msg {
  Msg* next;
  uint32_t bits;
  uint32_t id;
  uint32_t dest_right;
  uint32_t reply_port;
  uint8_t reply_right;
  uint64_t io_notifier;  // the weak notifier reference carried by an IOKit callback
  bool starts_io_interest;  // the first descriptor owns the registration right
  uint32_t ndesc;
  Desc* descs;
  uint8_t* body;
  uint32_t body_len;
  int32_t sender_pid;
  uint32_t sender_uid, sender_gid;  // effective, at send time
};

struct NotifyRef {
  uint32_t port;
  uint32_t gen;
  explicit operator bool() const { return port != 0; }
};

struct SoDnRef {
  uint32_t task;
  uint32_t idx;
};

struct Port {
  // Preserved atomically across port slot reuse: a thread waking from shm::wait(&seq)
  // may still touch seq/waiters after this slot is recycled; gen distinguishes slot reuse.
  std::atomic<uint32_t> seq;      // bumped on every arrival (shared futex)
  std::atomic<uint32_t> waiters;  // receivers and semaphore waiters on &seq
  uint32_t gen;                   // bumped on every alloc_port(); distinguishes recycled slots
  bool used;
  bool alive;
  Kind kind;
  mig::Kobj kobj;
  uint64_t kobj_data;
  uint32_t interest_service;  // retained provider port for kIoInterest
  bool interest_active;       // the registration reply has been received
  Msg* interest_pending;      // latest change waiting for that reply
  bool interest_queued;       // a callback waits unread at the wake port: it says it all
  int32_t recv_task;    // task holding the receive right (-1: none, in transit or kernel)
  Msg* head;
  Msg* tail;
  uint32_t count;
  uint32_t seqno;
  // Port sets. A port can be a member of several (CFRunLoop puts its wake-up port into
  // the set of every mode): `sets` lists them, and a set lists its `members`. Both lists
  // live in the shared arena and grow as needed.
  uint32_t* sets;
  uint32_t nsets, cap_sets;
  uint32_t* members;
  uint32_t nmembers, cap_members;
  // Send-once names (not in rev(t)[id]) that have an armed dn_notify on this port.
  SoDnRef* so_dn;
  uint32_t nso_dn, cap_so_dn;
  int32_t srights;
  uint32_t mscount;
  NotifyRef ns_notify;
  uint64_t context;
  int32_t hook_task;          // task whose kevent watches this port (-1: none)
  uint64_t hook_cookie;
  bool hook_posted;           // it is in that task's ring, not yet taken out by the watcher
  uint64_t deadline;
  bool armed;
  // An eventlink's end (kobj_data: its count): the other end; how a thread is associated
  // with this one (kEventlink*: ipc.h), and the association's generation, which each
  // disassociation moves on; and whether a wait is pending on it.
  uint32_t el_peer, el_peer_gen;
  uint8_t el_assoc;
  uint32_t el_assoc_gen;
  bool el_waiting;
  NotifyRef pd_notify;  // MACH_NOTIFY_PORT_DESTROYED: where the receive right goes when it would die
  int32_t owner_task;  // kernel objects that are a task's (its threads, its semaphores): that
                       // task; they end with it. -1: none
  uint32_t owner_prev, owner_next;  // intrusive list on owner_task's owned_head
  // Tasks currently holding a rev(t)[id] entry for this port. Most ports have 1-2 holders,
  // so kill_port() touches only those instead of scanning all task_hi rev tables.
  static constexpr uint8_t kInlineRefTasks = 8;
  int16_t ref_tasks[kInlineRefTasks];
  uint8_t nref_tasks;
  bool ref_overflow;
};

struct Entry {
  bool used;
  bool recv;
  bool pset;
  uint32_t port;
  uint32_t port_gen;
  uint32_t send_urefs;
  uint32_t sonce;
  uint32_t dead_urefs;
  NotifyRef dn_notify;
  uint32_t was_port;   // a dead name: the port it named (diagnostics)
};

constexpr uint32_t kMaxPorts = 1u << 16;
constexpr uint32_t kMaxNames = 1u << 16;
constexpr int kRing = 1024;

struct Task {
  bool used;
  int32_t pid;
  uint32_t task_port;           // port id of its task port
  uint32_t special[16];         // special ports (port ids, a send right each)
  uint32_t registered[3];       // mach_ports_register / PSPA_REGISTERED_PORTS
  uint32_t name_next;
  uint32_t name_hi;             // one past highest name index ever allocated in this task
  std::atomic<uint32_t> events; // kevent notifications for this task (shared futex)
  std::atomic<uint32_t> waiters; // watch_main threads currently sleeping on &events
  uint32_t ring[kRing];         // ports whose watcher must be told (by port id), each once
  uint32_t ring_head, ring_tail;
  bool ring_overflow;           // one did not fit: the watcher looks at every port it watches
  uint32_t owned;               // ports with owner_task == this task
  uint32_t owned_head;          // head of intrusive doubly-linked list of owned ports
  bool ever_used;               // slot has been allocated at least once
};

struct Ipc {
  shm::Lock lock;
  uint32_t port_hi;             // one past highest port id ever allocated (1..kMaxPorts)
  uint32_t port_free_head;      // FIFO ring head of recycled port ids
  uint32_t port_free_tail;      // FIFO ring tail of recycled port ids
  uint32_t task_hi;             // one past highest task slot ever allocated
  uint32_t host_port, host_priv_port, clock_port;
  uint32_t host_special[64];  // host special ports set by launchd (port ids, a send right each)
  uint32_t port_free_q[kMaxPorts];  // O(1) FIFO reuse maximizes reuse distance (avoids send-once/queued ABA)
  Port ports[kMaxPorts];
  Task tasks[kMaxTasks];
};

Ipc* g;                // shared
Entry* g_names_all;    // [kMaxTasks][kMaxNames], shared
uint32_t* g_rev_all;   // [kMaxTasks][kMaxPorts]: port id -> name index of its send/receive entry
int g_task = -1;       // this process's task

// Collects futex words to wake AFTER g->lock is released so SYS_futex(FUTEX_WAKE) never
// runs inside the global critical section and woken threads don't convoy onto g->lock.
struct WakeBatch {
  static constexpr int kMax = 32;
  struct Item { std::atomic<uint32_t>* addr; bool all; };
  Item items[kMax];
  int n = 0;
  void push(std::atomic<uint32_t>* w, bool all = true) {
    for (int i = 0; i < n; ++i) {
      if (items[i].addr == w) {
        if (all) items[i].all = true;
        return;
      }
    }
    if (n < kMax) items[n++] = {w, all};
    else if (all) shm::futex_wake_all(w);
    else shm::futex_wake_one(w);
  }
  void flush() {
    for (int i = 0; i < n; ++i) {
      if (items[i].all) shm::futex_wake_all(items[i].addr);
      else shm::futex_wake_one(items[i].addr);
    }
    n = 0;
  }
};
thread_local WakeBatch* g_wakes = nullptr;

// Collects IOSurface ids whose last send right vanished so iosurface::port_gone (which may
// invoke blocking GPU RPCs or fallocate) runs after g->lock is released.
struct GoneSurfaces {
  static constexpr int kInline = 16;
  uint32_t ids[kInline];
  int n = 0;
  std::vector<uint32_t> extra;
  void push(uint32_t id) {
    if (n < kInline) ids[n++] = id;
    else extra.push_back(id);
  }
  void flush() {
    for (int i = 0; i < n; ++i) iosurface::port_gone(ids[i]);
    for (uint32_t id : extra) iosurface::port_gone(id);
    n = 0;
    extra.clear();
  }
};
thread_local GoneSurfaces* g_gone_surfaces = nullptr;

struct IpcHold {
  WakeBatch batch;
  GoneSurfaces surfaces;
  IpcHold() {
    g->lock.lock();
    g_wakes = &batch;
    g_gone_surfaces = &surfaces;
  }
  ~IpcHold() {
    g_wakes = nullptr;
    g_gone_surfaces = nullptr;
    g->lock.unlock();
    batch.flush();
    surfaces.flush();
  }
  IpcHold(const IpcHold&) = delete;
  IpcHold& operator=(const IpcHold&) = delete;
};

Entry* names(int t) { return g_names_all + static_cast<size_t>(t) * kMaxNames; }
uint32_t* rev(int t) { return g_rev_all + static_cast<size_t>(t) * kMaxPorts; }

void note_rev_task(Port& p, int t) {
  if (p.ref_overflow) return;
  for (uint8_t i = 0; i < p.nref_tasks; ++i)
    if (p.ref_tasks[i] == t) return;
  if (p.nref_tasks < Port::kInlineRefTasks) {
    p.ref_tasks[p.nref_tasks++] = static_cast<int16_t>(t);
  } else {
    p.ref_overflow = true;
  }
}

void remove_rev_task(Port& p, int t) {
  if (p.ref_overflow) return;
  for (uint8_t i = 0; i < p.nref_tasks; ++i) {
    if (p.ref_tasks[i] == t) {
      p.ref_tasks[i] = p.ref_tasks[--p.nref_tasks];
      return;
    }
  }
}

void set_rev(int t, uint32_t id, uint32_t idx) {
  rev(t)[id] = idx;
  note_rev_task(g->ports[id], t);
}

void clear_rev(int t, uint32_t id, uint32_t expected_idx) {
  if (id && id != kDead && rev(t)[id] == expected_idx) {
    rev(t)[id] = 0;
    if (g->ports[id].used) remove_rev_task(g->ports[id], t);
  }
}

uint32_t name_of(uint32_t index) { return (index << 8) | 3; }
uint32_t index_of(uint32_t name) { return name >> 8; }

Entry* entry_in(int t, uint32_t name) {
  if (!name || name == kDead || (name & 0xFF) != 3) return nullptr;
  uint32_t i = index_of(name);
  return i < kMaxNames && names(t)[i].used ? &names(t)[i] : nullptr;
}
Entry* entry(uint32_t name) { return entry_in(g_task, name); }

void free_port(uint32_t id) {
  Port& p = g->ports[id];
  if (!p.used) return;
  p.used = false;
  g->port_free_q[g->port_free_tail] = id;
  g->port_free_tail = (g->port_free_tail + 1) & (kMaxPorts - 1);
}

uint32_t alloc_port(Kind kind) {
  uint32_t id = 0;
  if (g->port_hi < kMaxPorts) {
    id = g->port_hi++;
  } else if (g->port_free_head != g->port_free_tail) {
    id = g->port_free_q[g->port_free_head];
    g->port_free_head = (g->port_free_head + 1) & (kMaxPorts - 1);
  }
  if (id) {
    Port& p = g->ports[id];
    // Reset all non-atomic fields while leaving seq, waiters, and gen intact.
    memset(reinterpret_cast<uint8_t*>(&p) + offsetof(Port, used), 0, sizeof(Port) - offsetof(Port, used));
    if (++p.gen == 0) p.gen = 1;
    p.seq.fetch_add(1, std::memory_order_release);
    p.used = true;
    p.alive = true;
    p.kind = kind;
    p.recv_task = -1;
    p.hook_task = -1;
    p.owner_task = -1;
    return id;
  }
  // Who holds the table: ports by kind and kernel-object type, and those nobody can name.
  uint32_t by[4][16] = {}, orphans = 0;
  for (uint32_t pid = 1; pid < kMaxPorts; ++pid) {
    const Port& p = g->ports[pid];
    if (!p.used) continue;
    by[static_cast<int>(p.kind) & 3][static_cast<int>(p.kobj) & 15]++;
    if (p.srights == 0 && p.recv_task < 0) ++orphans;
  }
  for (int k = 0; k < 4; ++k)
    for (int o = 0; o < 16; ++o)
      if (by[k][o]) logf("ikernel: ports kind %d kobj %d: %u", k, o, by[k][o]);
  logf("ikernel: ports without a receiver or send rights: %u", orphans);
  fatal("ipc: out of ports");
}

uint64_t port_key(uint32_t id) {
  return (uint64_t{g->ports[id].gen} << 32) | id;
}

uint32_t port_for_key(uint64_t key) {
  const uint32_t id = static_cast<uint32_t>(key);
  if (!id || !g->ports[id].used || !g->ports[id].alive || port_key(id) != key) return 0;
  return id;
}

uint32_t alloc_name_in(int t, uint32_t want = 0) {
  Entry* tbl = names(t);
  Task& tk = g->tasks[t];
  if (want) {
    uint32_t idx = index_of(want);
    tbl[idx] = {};
    tbl[idx].used = true;
    if (idx + 1 > tk.name_hi) tk.name_hi = idx + 1;
    return want;
  }
  for (uint32_t n = 0; n < kMaxNames; ++n) {
    uint32_t i = tk.name_next++;
    if (tk.name_next >= kMaxNames) tk.name_next = 0x10;
    if (i < 0x10) continue;
    if (!tbl[i].used) {
      tbl[i] = {};
      tbl[i].used = true;
      if (i + 1 > tk.name_hi) tk.name_hi = i + 1;
      return name_of(i);
    }
  }
  fatal("ipc: out of names");
}

void owner_link(int t, uint32_t id) {
  Task& tk = g->tasks[t];
  Port& p = g->ports[id];
  p.owner_task = t;
  p.owner_prev = 0;
  p.owner_next = tk.owned_head;
  if (tk.owned_head) g->ports[tk.owned_head].owner_prev = id;
  tk.owned_head = id;
  tk.owned++;
}

void owner_unlink(uint32_t id) {
  Port& p = g->ports[id];
  int t = p.owner_task;
  if (t < 0) return;
  Task& tk = g->tasks[t];
  if (p.owner_prev) g->ports[p.owner_prev].owner_next = p.owner_next;
  else if (tk.owned_head == id) tk.owned_head = p.owner_next;
  if (p.owner_next) g->ports[p.owner_next].owner_prev = p.owner_prev;
  p.owner_prev = 0;
  p.owner_next = 0;
  p.owner_task = -1;
  if (tk.owned) tk.owned--;
}
uint32_t alloc_name(uint32_t want = 0) { return alloc_name_in(g_task, want); }

bool port_alive(uint32_t id, uint32_t gen) {
  if (!id || id == kDead) return false;
  const Port& p = g->ports[id];
  return p.used && p.alive && p.gen == gen;
}

NotifyRef make_notify_ref(uint32_t id) {
  if (!id || id == kDead) return {};
  const Port& p = g->ports[id];
  if (!p.used || !p.alive) return {};
  return {id, p.gen};
}

bool notify_alive(NotifyRef r) { return port_alive(r.port, r.gen); }

void so_dn_add(Port& p, int t, uint32_t idx) {
  uint32_t task = static_cast<uint32_t>(t);
  for (uint32_t i = 0; i < p.nso_dn; ++i)
    if (p.so_dn[i].task == task && p.so_dn[i].idx == idx) return;
  if (p.nso_dn == p.cap_so_dn) {
    uint32_t grown_cap = p.cap_so_dn ? p.cap_so_dn * 2 : 4;
    SoDnRef* grown = shm::make<SoDnRef>(grown_cap);
    if (p.nso_dn) memcpy(grown, p.so_dn, p.nso_dn * sizeof(SoDnRef));
    if (p.so_dn) shm::free(p.so_dn);
    p.so_dn = grown;
    p.cap_so_dn = grown_cap;
  }
  p.so_dn[p.nso_dn++] = {task, idx};
}

void so_dn_remove(Port& p, int t, uint32_t idx) {
  uint32_t task = static_cast<uint32_t>(t);
  for (uint32_t i = 0; i < p.nso_dn; ++i) {
    if (p.so_dn[i].task == task && p.so_dn[i].idx == idx) {
      p.so_dn[i] = p.so_dn[--p.nso_dn];
      return;
    }
  }
}

void detach_dn_notify(int t, uint32_t idx, Entry& e) {
  if (!e.dn_notify) return;
  if (e.port && e.port != kDead && rev(t)[e.port] != idx && port_alive(e.port, e.port_gen))
    so_dn_remove(g->ports[e.port], t, idx);
  e.dn_notify = {};
}

void notify(NotifyRef r, uint32_t msgid, uint32_t value);

void free_name_in(int t, uint32_t name) {
  Entry* e = entry_in(t, name);
  if (!e) return;
  uint32_t idx = index_of(name);
  NotifyRef dn = e->dn_notify;
  detach_dn_notify(t, idx, *e);
  clear_rev(t, e->port, idx);
  *e = {};
  if (dn) notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name);
}
void free_name(uint32_t name) { free_name_in(g_task, name); }

void post_hook(Port& p, uint32_t id) {
  if (p.hook_task < 0) return;
  Task& t = g->tasks[p.hook_task];
  // A port is in the ring once however many messages arrive before the watcher runs (a
  // busy system keeps it waiting), and what does not fit is not forgotten: a message
  // whose arrival nobody hears of stays in its port for good.
  if (!p.hook_posted) {
    uint32_t next = (t.ring_tail + 1) % kRing;
    if (next != t.ring_head) {
      t.ring[t.ring_tail] = id;
      t.ring_tail = next;
      p.hook_posted = true;
    } else {
      t.ring_overflow = true;
    }
  }
  t.events.fetch_add(1, std::memory_order_release);
  if (t.waiters.load(std::memory_order_relaxed) > 0) {
    if (g_wakes) g_wakes->push(&t.events);
    else shm::futex_wake_all(&t.events);
  }
}

void wake(uint32_t id, bool all = true) {
  Port& p = g->ports[id];
  p.seq.fetch_add(1, std::memory_order_release);
  if (p.waiters.load(std::memory_order_relaxed) > 0) {
    if (g_wakes) g_wakes->push(&p.seq, all);
    else if (all) shm::futex_wake_all(&p.seq);
    else shm::futex_wake_one(&p.seq);
  }
  post_hook(p, id);
}

// Lists of port ids in the shared arena (a port's sets, a set's members).
void list_add(uint32_t*& list, uint32_t& n, uint32_t& cap, uint32_t v) {
  if (n == cap) {
    uint32_t grown_cap = cap ? cap * 2 : 4;
    uint32_t* grown = shm::make<uint32_t>(grown_cap);
    if (n) memcpy(grown, list, n * sizeof(uint32_t));
    if (list) shm::free(list);
    list = grown;
    cap = grown_cap;
  }
  list[n++] = v;
}

bool list_remove(uint32_t* list, uint32_t& n, uint32_t v) {
  for (uint32_t i = 0; i < n; ++i)
    if (list[i] == v) { list[i] = list[--n]; return true; }
  return false;
}

void list_free(uint32_t*& list, uint32_t& n, uint32_t& cap) {
  if (list) shm::free(list);
  list = nullptr;
  n = cap = 0;
}

bool in_set(const Port& p, uint32_t set_id) {
  for (uint32_t i = 0; i < p.nsets; ++i)
    if (p.sets[i] == set_id) return true;
  return false;
}

// Port `id` leaves every set it is a member of.
void leave_sets(uint32_t id) {
  Port& p = g->ports[id];
  for (uint32_t i = 0; i < p.nsets; ++i) {
    Port& s = g->ports[p.sets[i]];
    list_remove(s.members, s.nmembers, id);
  }
  list_free(p.sets, p.nsets, p.cap_sets);
}

// A port set ends: its members are members of it no longer, its slot is free.
void destroy_set(uint32_t set_id, bool wake_self = true) {
  Port& s = g->ports[set_id];
  if (!s.used) return;
  for (uint32_t i = 0; i < s.nmembers; ++i) {
    Port& m = g->ports[s.members[i]];
    list_remove(m.sets, m.nsets, set_id);
  }
  list_free(s.members, s.nmembers, s.cap_members);
  s.alive = false;
  s.recv_task = -1;
  s.hook_task = -1;
  if (wake_self) wake(set_id);
  else s.seq.fetch_add(1, std::memory_order_release);
  free_port(set_id);
}

void destroy_msg(Msg* m);
void enqueue(uint32_t port_id, Msg* m);

// A notification from the kernel: header + NDR + one u32 (mscount / name).
void notify(NotifyRef r, uint32_t msgid, uint32_t value) {
  if (!notify_alive(r)) return;
  Msg* m = shm::make<Msg>();
  m->id = msgid;
  m->dest_right = R_SEND_ONCE;
  m->body_len = 12;
  m->body = static_cast<uint8_t*>(shm::alloc(12));
  static const uint8_t kNdr[8] = {0, 0, 0, 0, 1, 0, 0, 0};
  memcpy(m->body, kNdr, 8);
  memcpy(m->body + 8, &value, 4);
  enqueue(r.port, m);
}

void kill_port(uint32_t id, bool wake_self = true);
void destroy_msg(Msg* m);

// The callbacks of a released notifier (key) still queued at its wake port: they go with
// it, and other registrations' messages on the same port stay.
void drop_io_callbacks(uint32_t wake, uint64_t key) {
  if (!wake) return;
  Port& p = g->ports[wake];
  Msg* prev = nullptr;
  for (Msg* m = p.head; m;) {
    Msg* next = m->next;
    if (m->io_notifier == key) {
      (prev ? prev->next : p.head) = next;
      if (p.tail == m) p.tail = prev;
      --p.count;
      destroy_msg(m);
    } else {
      prev = m;
    }
    m = next;
  }
}

// Kernel objects that exist only as the handle a task holds (the kernel keeps no id of
// its own to them): the port goes with its last send right.
bool handle_object(mig::Kobj k) {
  return k == mig::Kobj::kIoObject || k == mig::Kobj::kIoIterator || k == mig::Kobj::kIoConnect ||
         k == mig::Kobj::kIoInterest ||
         k == mig::Kobj::kIoMain || k == mig::Kobj::kMemEntry || k == mig::Kobj::kIoSurface ||
         k == mig::Kobj::kVoucher || k == mig::Kobj::kEventlink || k == mig::Kobj::kTaskIdentityToken;
}

// The other end of eventlink end `p`, while it is alive.
Port* eventlink_peer(const Port& p) {
  Port& q = g->ports[p.el_peer];
  return p.el_peer && q.used && q.alive && q.gen == p.el_peer_gen && q.kind == Kind::kKobj &&
                 q.kobj == mig::Kobj::kEventlink
             ? &q
             : nullptr;
}

// Ends the eventlink `p` is an end of, as XNU's ipc_eventlink_destroy does: both ends stay
// ports (their names good until their own rights go), but no longer link, and their waiters
// return KERN_TERMINATED, as every later wait and signal does.
void eventlink_end(Port& p) {
  if (Port* q = eventlink_peer(p)) {
    q->el_peer = 0;
    wake(static_cast<uint32_t>(q - g->ports));
  }
  p.el_peer = 0;
  wake(static_cast<uint32_t>(&p - g->ports));
}

void drop_send(uint32_t id) {
  if (!id || id == kDead) return;
  Port& p = g->ports[id];
  if (--p.srights <= 0) {
    p.srights = 0;
    if (p.ns_notify) {
      NotifyRef n = p.ns_notify;
      p.ns_notify = {};
      notify(n, 70 /*MACH_NOTIFY_NO_SENDERS*/, p.mscount);
    }
    if (p.used && p.kind == Kind::kKobj && handle_object(p.kobj)) {
      if (p.kobj == mig::Kobj::kMemEntry && p.alive) memobj::port_gone(p.kobj_data);
      if (p.kobj == mig::Kobj::kIoSurface && p.alive) {
        uint32_t sid = static_cast<uint32_t>(p.kobj_data);
        if (g_gone_surfaces) g_gone_surfaces->push(sid);
        else iosurface::port_gone(sid);
      }
      // A shared event's port of the GPU's: its name goes with it.
      if (p.kobj == mig::Kobj::kIoConnect && p.alive && (p.kobj_data & gpu::kEventPortTag))
        gpu::event_port_gone(p.kobj_data & ~gpu::kEventPortTag);
      if (p.kobj == mig::Kobj::kIoInterest && p.alive) {
        destroy_msg(p.interest_pending);
        const uint32_t wake = port_for_key(p.kobj_data);
        drop_io_callbacks(wake, port_key(id));
        drop_send(wake);
        drop_send(p.interest_service);
      }
      // An end nobody holds ends the eventlink: the other end's waiter returns, terminated.
      if (p.kobj == mig::Kobj::kEventlink && p.alive) eventlink_end(p);
      kill_port(id);
    }
  }
}

// A send-once right destroyed unused: its port gets MACH_NOTIFY_SEND_ONCE (a bare
// header), which ends a sync wait for a reply that will never come.
void notify_send_once(uint32_t id) {
  if (!id || id == kDead || !g->ports[id].used || !g->ports[id].alive) return;
  Msg* m = shm::make<Msg>();
  m->id = 71;
  m->dest_right = R_SEND_ONCE;
  m->body_len = 0;
  m->body = nullptr;
  enqueue(id, m);
}

void release_right(uint32_t id, uint8_t right) {
  if (!id || id == kDead) return;
  if (right == R_SEND) drop_send(id);
  else if (right == R_RECEIVE) kill_port(id);
  else if (right == R_SEND_ONCE) notify_send_once(id);
}

void destroy_msg(Msg* m) {
  if (!m) return;
  if (m->io_notifier) {
    // An unread callback gone: the next change sends another.
    if (const uint32_t id = port_for_key(m->io_notifier)) g->ports[id].interest_queued = false;
  }
  release_right(m->reply_port, m->reply_right);
  for (uint32_t i = 0; i < m->ndesc; ++i) {
    Desc& d = m->descs[i];
    if (d.type == 0 || d.type == 4) release_right(d.port, d.right);
    shm::free(d.data);
    if (d.ports) {
      for (uint32_t k = 0; k < d.count; ++k) release_right(d.ports[k], d.rights[k]);
      shm::free(d.ports);
      shm::free(d.rights);
    }
  }
  shm::free(m->descs);
  shm::free(m->body);
  shm::free(m);
}

void enqueue(uint32_t id, Msg* m) {
  Port& p = g->ports[id];
  if (!p.alive) {
    destroy_msg(m);
    return;
  }
  ILOG(kTrap, "  enqueue id %u -> port %u (recv task %d, hook task %d, in %u sets, queued %u)", m->id, id,
       p.recv_task, p.hook_task, p.nsets, p.count);
  if (log_on(Log::kTrap) && m->body && m->body_len) {
    // Readable strings in the message (XPC keys and values, service names).
    char out[4200];
    int n = 0;
    uint32_t run = 0;
    const int kStop = getenv("IDROID_LONG_STRINGS") ? 4100 : 180;
    for (uint32_t i = 0; i < m->body_len && n < kStop; ++i) {
      uint8_t ch = m->body[i];
      bool pr = ch >= 0x20 && ch < 0x7f;
      if (pr) ++run;
      if (!pr || i + 1 == m->body_len) {
        uint32_t end = pr ? i + 1 : i;
        if (run >= 5) {
          uint32_t len = run < 60 ? run : 60;
          n += snprintf(out + n, sizeof out - n, "%s%.*s", n ? "|" : "", static_cast<int>(len),
                        reinterpret_cast<const char*>(m->body + end - run));
          // An XPC dictionary key followed by an integer value (int64 0x3000, uint64
          // 0x4000): show the value, error codes travel this way.
          uint32_t v = (end + 4) & ~3u, type = 0;
          if (v + 12 <= m->body_len) memcpy(&type, m->body + v, 4);
          if ((type == 0x3000 || type == 0x4000) && n < kStop) {
            int64_t val;
            memcpy(&val, m->body + v + 4, 8);
            n += snprintf(out + n, sizeof out - n, "=%lld", static_cast<long long>(val));
          }
        }
        run = 0;
      }
    }
    if (n) logf("    strings: %s", out);
  }
  if (log_on(Log::kLoad)) {
    for (uint32_t i = 0; i < m->ndesc; ++i)
      if ((m->descs[i].type == 0 || m->descs[i].type == 4) && m->descs[i].right == R_RECEIVE)
        logf("ipc: msg id %#x from pid %d carries receive right of port %u to port %u (recv task %d, kind %d)",
             m->id, m->sender_pid, m->descs[i].port, id, p.recv_task, static_cast<int>(p.kind));
  }
  m->next = nullptr;
  if (p.tail) p.tail->next = m;
  else p.head = m;
  p.tail = m;
  ++p.count;
  if ((p.count == 64 || p.count == 512) && log_on(Log::kMissing)) {
    int32_t rp = p.recv_task >= 0 && g->tasks[p.recv_task].used ? g->tasks[p.recv_task].pid : -1;
    logf("ikernel: port %u backlog %u (receiver pid %d task %d, hook task %d, in %u sets, last id %#x)", id, p.count, rp,
         p.recv_task, p.hook_task, p.nsets, m->id);
  }
  wake(id);
  for (uint32_t i = 0; i < p.nsets; ++i) wake(p.sets[i]);
}

// The receive right is gone: queued messages are destroyed, names holding send rights
// in every task become dead names (with dead-name notifications where requested).
void kill_port(uint32_t id, bool wake_self) {
  Port& p = g->ports[id];
  if (!p.used || !p.alive) return;
  if (p.owner_task >= 0) owner_unlink(id);
  if (log_on(Log::kMissing) && p.srights > 1 && !p.pd_notify && p.recv_task >= 0) {
    logf("ikernel: port %u dies with %d send rights (receiver pid %d)", id, p.srights,
         g->tasks[p.recv_task].pid);
    if (p.srights > 20) {
      // Who destroys a widely used port: the host call chain (llvm-addr2line on ikernel).
      uint64_t fp = reinterpret_cast<uint64_t>(__builtin_frame_address(0));
      for (int i = 0; i < 8 && fp; ++i) {
        uint64_t f[2];
        memcpy(f, reinterpret_cast<void*>(fp), 16);
        logf("  kill_port caller %d %#llx", i, (unsigned long long)f[1]);
        if (f[0] <= fp) break;
        fp = f[0];
      }
    }
  }
  if (p.pd_notify) {
    // Port-destroyed request: the port lives on, its receive right travels to the notify
    // port in a MACH_NOTIFY_PORT_DESTROYED message (XPC recovers its connection this way).
    NotifyRef n = p.pd_notify;
    p.pd_notify = {};
    if (n.port != id && notify_alive(n)) {
      leave_sets(id);
      p.recv_task = -1;
      p.hook_task = -1;
      Msg* m = shm::make<Msg>();
      m->id = 69;
      m->bits = 0x80000000u;
      m->dest_right = R_SEND_ONCE;
      m->ndesc = 1;
      m->descs = shm::make<Desc>(1);
      m->descs[0].type = 0;
      m->descs[0].right = R_RECEIVE;
      m->descs[0].port = id;
      m->body_len = 0;
      m->body = nullptr;
      enqueue(n.port, m);
      return;
    }
  }
  p.alive = false;
  p.recv_task = -1;
  while (Msg* m = p.head) {
    p.head = m->next;
    destroy_msg(m);
  }
  p.tail = nullptr;
  p.count = 0;
  leave_sets(id);
  auto kill_entry = [&](uint32_t t, uint32_t idx, bool clear_reverse) {
    if (!g->tasks[t].used) return;
    Entry& e = names(t)[idx];
    if (!e.used || e.port != id || e.port_gen != p.gen || e.recv) return;
    uint32_t refs = e.send_urefs + e.sonce;
    if (!refs) return;
    e.dead_urefs = refs;
    e.send_urefs = 0;
    e.sonce = 0;
    e.was_port = id;
    e.port = kDead;
    e.port_gen = 0;
    if (clear_reverse) rev(t)[id] = 0;
    if (e.dn_notify) {
      NotifyRef dn = e.dn_notify;
      e.dn_notify = {};
      // The notification holds a reference of its own on the dead name: its receiver
      // deallocates the name once for it. The reference is there even when the port the
      // notification would go to died first (tests/abi/deadname.c).
      e.dead_urefs++;
      if (notify_alive(dn)) notify(dn, 72 /*MACH_NOTIFY_DEAD_NAME*/, name_of(idx));
    }
  };
  auto kill_in_task = [&](uint32_t t) {
    if (!g->tasks[t].used) return;
    uint32_t idx = rev(t)[id];
    if (!idx) return;
    kill_entry(t, idx, true);
  };
  if (p.ref_overflow) {
    for (uint32_t t = 0; t < g->task_hi; ++t) kill_in_task(t);
  } else {
    int16_t snap[Port::kInlineRefTasks];
    uint8_t n = p.nref_tasks;
    for (uint8_t i = 0; i < n; ++i) snap[i] = p.ref_tasks[i];
    for (uint8_t i = 0; i < n; ++i) kill_in_task(static_cast<uint32_t>(snap[i]));
  }
  if (p.so_dn) {
    SoDnRef* list = p.so_dn;
    uint32_t n = p.nso_dn;
    p.so_dn = nullptr;
    p.nso_dn = p.cap_so_dn = 0;
    for (uint32_t i = 0; i < n; ++i) kill_entry(list[i].task, list[i].idx, false);
    shm::free(list);
  }
  if (wake_self) wake(id);
  else p.seq.fetch_add(1, std::memory_order_release);
  free_port(id);
}

// This process's timer ports, by id: the timer thread looks at these and not at the whole
// port table, which it would walk with the lock held at every arming (a run loop arms
// its timer at every turn; the table is megabytes). Under g->lock. A port that ended, or
// that is another's by now, leaves the list when the thread next meets it. Past the
// array's end the thread walks the table as before.
constexpr uint32_t kTimerList = 256;
uint32_t g_timers[kTimerList];
uint32_t g_ntimers = 0;
bool g_timers_all = false;

// Inserts a right to port `id` into task t; returns the name.
uint32_t insert_in(int t, uint32_t id, uint8_t right) {
  if (!id) return 0;
  if (id == kDead || !g->ports[id].alive) return kDead;
  Port& p = g->ports[id];
  if (right == R_SEND_ONCE) {
    uint32_t n = alloc_name_in(t);
    Entry* e = entry_in(t, n);
    e->port = id;
    e->port_gen = p.gen;
    e->sonce = 1;
    return n;
  }
  uint32_t idx = rev(t)[id];
  uint32_t n = idx ? name_of(idx) : 0;
  if (!n || !entry_in(t, n) || entry_in(t, n)->port != id) {
    n = alloc_name_in(t);
    Entry* ne = entry_in(t, n);
    ne->port = id;
    ne->port_gen = p.gen;
    set_rev(t, id, index_of(n));
  }
  Entry* e = entry_in(t, n);
  if (right == R_SEND) e->send_urefs++;
  else if (right == R_RECEIVE) {
    e->recv = true;
    p.recv_task = t;
    if (p.kind == Kind::kTimer && t == g_task) {
      if (g_ntimers < kTimerList) g_timers[g_ntimers++] = id;
      else g_timers_all = true;
    }
    ILOG(kLoad, "ipc: receive right of port %u arrives in task %d (pid %d) as %#x (queued %u)", id, t,
         g->tasks[t].pid, n, p.count);
  }
  return n;
}
uint32_t insert(uint32_t id, uint8_t right) { return insert_in(g_task, id, right); }

uint32_t insert_notify_prev(NotifyRef prev) {
  if (!prev) return 0;
  if (!notify_alive(prev)) return kDead;
  return insert(prev.port, R_SEND_ONCE);
}

uint8_t result_type(uint32_t disposition) {
  switch (disposition) {
    case 16: return R_RECEIVE;
    case 18: case 21: return R_SEND_ONCE;
    default: return R_SEND;
  }
}

// Takes a right out of this task's space for a message.
bool copyin(uint32_t name, uint32_t disposition, uint32_t* id_out, uint8_t* right_out) {
  *id_out = 0;
  *right_out = R_NONE;
  if (!name) return true;
  if (name == kDead) { *id_out = kDead; return true; }
  Entry* e = entry(name);
  if (!e) return false;
  if (e->dead_urefs) {
    *id_out = kDead;
    if (disposition == 17 || disposition == 18) { if (--e->dead_urefs == 0) free_name(name); }
    return true;
  }
  uint32_t id = e->port;
  Port& p = g->ports[id];
  switch (disposition) {
    case 16:  // MOVE_RECEIVE
      if (!e->recv) return false;
      e->recv = false;
      ILOG(kLoad, "ipc: receive right of port %u leaves task %d (name %#x)", id, p.recv_task, name);
      p.recv_task = -1;
      if (!e->send_urefs && !e->sonce) free_name(name);
      *right_out = R_RECEIVE;
      break;
    case 17:  // MOVE_SEND
      if (!e->send_urefs) return false;
      if (--e->send_urefs == 0 && !e->recv && !e->sonce) free_name(name);
      *right_out = R_SEND;
      break;
    case 18:  // MOVE_SEND_ONCE
      if (!e->sonce) return false;
      if (!e->recv && !e->send_urefs && !port_alive(id, e->port_gen)) {
        if (--e->sonce == 0) free_name(name);
        *id_out = kDead;
        return true;
      }
      if (--e->sonce == 0 && !e->recv && !e->send_urefs) free_name(name);
      *right_out = R_SEND_ONCE;
      break;
    case 19:  // COPY_SEND
      if (!e->send_urefs && p.kind != Kind::kKobj) return false;
      p.srights++;
      *right_out = R_SEND;
      break;
    case 20:  // MAKE_SEND
      if (!e->recv && p.kind != Kind::kKobj) return false;
      p.srights++;
      p.mscount++;
      *right_out = R_SEND;
      break;
    case 21:  // MAKE_SEND_ONCE
      if (!e->recv && p.kind != Kind::kKobj) return false;
      *right_out = R_SEND_ONCE;
      break;
    default:
      return false;
  }
  *id_out = id;
  return true;
}

uint32_t trailer_size(uint64_t options) {
  static const uint32_t kSizes[8] = {8, 12, 20, 52, 60, 68, 68, 68};
  return kSizes[(options >> 24) & 7];
}

uint32_t desc_size(uint8_t type) { return type == 0 ? 12 : 16; }

uint32_t msg_size(const Msg* m) {
  uint32_t s = 24 + m->body_len;
  if (m->bits & 0x80000000u) {
    s += 4;
    for (uint32_t i = 0; i < m->ndesc; ++i) s += desc_size(m->descs[i].type);
  }
  return s;
}

// OOL ranges to deallocate in the sender's address space after g->lock is released.
struct DeallocList {
  struct Range { uint64_t addr, size; };
  static constexpr int kInline = 16;
  Range items[kInline];
  int n = 0;
  std::vector<Range> extra;
  void add(uint64_t addr, uint64_t size) {
    if (n < kInline) items[n++] = {addr, size};
    else extra.push_back({addr, size});
  }
  void run() {
    for (int i = 0; i < n; ++i) vm::deallocate(items[i].addr, items[i].size);
    for (const auto& r : extra) vm::deallocate(r.addr, r.size);
    n = 0;
    extra.clear();
  }
};

uint64_t copyin_msg(const uint8_t* buf, uint32_t size, uint32_t bits, uint32_t local, uint32_t id,
                    Msg** out, DeallocList* deallocs = nullptr) {
  Msg* m = shm::make<Msg>();
  m->bits = bits & 0x80000000u;
  m->id = id;
  m->sender_pid = g->tasks[g_task].pid;
  m->sender_uid = proc::cred().euid;
  m->sender_gid = proc::cred().egid;
  uint32_t local_disp = (bits >> 8) & 0x1F;
  if (local && !copyin(local, local_disp, &m->reply_port, &m->reply_right)) {
    shm::free(m);
    return MACH_SEND_INVALID_RIGHT;
  }
  if (local && m->reply_right == R_NONE) m->reply_right = result_type(local_disp);
  const uint8_t* p = buf + 24;
  const uint8_t* end = buf + size;
  if (bits & 0x80000000u) {
    uint32_t count;
    memcpy(&count, p, 4);
    p += 4;
    if (count > 1024) {
      destroy_msg(m);
      return MACH_SEND_INVALID_DATA;
    }
    m->descs = shm::make<Desc>(count ? count : 1);
    for (uint32_t i = 0; i < count; ++i) {
      Desc& d = m->descs[i];
      d.type = p[11];
      if (d.type == 0) {
        uint32_t name;
        memcpy(&name, p, 4);
        if (!copyin(name, p[10], &d.port, &d.right)) {
          m->ndesc = i;
          destroy_msg(m);
          return MACH_SEND_INVALID_RIGHT;
        }
        if (d.right == R_NONE) d.right = result_type(p[10]);
        p += 12;
      } else if (d.type == 4) {
        uint32_t name;
        memcpy(&d.guard_ctx, p, 8);
        memcpy(&d.guard_flags, p + 8, 2);
        memcpy(&name, p + 12, 4);
        copyin(name, p[10], &d.port, &d.right);
        if (d.right == R_NONE) d.right = result_type(p[10]);
        p += 16;
      } else if (d.type == 1 || d.type == 3) {
        uint64_t addr;
        uint32_t sz;
        memcpy(&addr, p, 8);
        memcpy(&sz, p + 12, 4);
        d.dealloc = p[8];
        d.copy = p[9];
        d.size = sz;
        if (sz) {
          d.data = static_cast<uint8_t*>(shm::alloc(sz));
          memcpy(d.data, reinterpret_cast<void*>(addr), sz);
          if (d.dealloc) {
            if (deallocs) deallocs->add(addr, sz);
            else vm::deallocate(addr, sz);
          }
        }
        p += 16;
      } else if (d.type == 2) {
        uint64_t addr;
        uint32_t cnt;
        memcpy(&addr, p, 8);
        memcpy(&cnt, p + 12, 4);
        d.dealloc = p[8];
        d.count = cnt;
        d.ports = shm::make<uint32_t>(cnt ? cnt : 1);
        d.rights = shm::make<uint8_t>(cnt ? cnt : 1);
        const uint32_t* nm = reinterpret_cast<const uint32_t*>(addr);
        for (uint32_t k = 0; k < cnt; ++k) {
          copyin(nm[k], p[10], &d.ports[k], &d.rights[k]);
          if (d.rights[k] == R_NONE) d.rights[k] = result_type(p[10]);
        }
        if (d.dealloc && cnt) {
          if (deallocs) deallocs->add(addr, cnt * 4ull);
          else vm::deallocate(addr, cnt * 4ull);
        }
        p += 16;
      } else {
        m->ndesc = i;
        destroy_msg(m);
        return MACH_SEND_INVALID_DATA;
      }
      m->ndesc = i + 1;
    }
  }
  if (p > end) {
    destroy_msg(m);
    return MACH_SEND_INVALID_DATA;
  }
  m->body_len = static_cast<uint32_t>(end - p);
  if (m->body_len) {
    m->body = static_cast<uint8_t*>(shm::alloc(m->body_len));
    memcpy(m->body, p, m->body_len);
  }
  *out = m;
  return MACH_MSG_SUCCESS;
}

// Frees message arena buffers once all carried port rights have been transferred out
// (runs outside g->lock so shm::free / madvise(MADV_REMOVE) never stall global IPC).
void free_msg_storage(Msg* m) {
  if (!m) return;
  for (uint32_t i = 0; i < m->ndesc; ++i) {
    Desc& d = m->descs[i];
    if (d.data) shm::free(d.data);
    if (d.ports) {
      shm::free(d.ports);
      shm::free(d.rights);
    }
  }
  if (m->descs) shm::free(m->descs);
  if (m->body) shm::free(m->body);
  shm::free(m);
}

struct CopyoutMeta {
  uint32_t size;
  uint32_t reply_name;
  uint32_t local_name;
  uint32_t seqno;
  uint64_t context;
  uint64_t io_interest;  // the notifier this registration reply hands over (activate_io_interest)
};

// The registration reply of a notifier is in its client's buffer: the callbacks may go out,
// the change held until then first. Earlier, a thread listening on the wake port could get
// a callback while the registering thread had no notifier yet.
void activate_io_interest(uint64_t key) {
  const uint32_t id = port_for_key(key);
  if (!id) return;
  Port& notifier = g->ports[id];
  notifier.interest_active = true;
  if (Msg* pending = notifier.interest_pending) {
    notifier.interest_pending = nullptr;
    if (const uint32_t wake = port_for_key(notifier.kobj_data)) {
      notifier.interest_queued = true;
      enqueue(wake, pending);
    } else {
      destroy_msg(pending);
    }
  }
}

// Phase 1 of copyout (under g->lock): transfer carried port rights into this task's space
// and snapshot port metadata. Repurposes d.port / d.ports[k] to hold receiver names.
CopyoutMeta prepare_copyout_msg(Msg* m, uint32_t dest_id) {
  CopyoutMeta meta{};
  meta.size = msg_size(m);
  if (m->io_notifier) {
    // Queued messages must not keep a released registration alive. IOKit checks
    // for an outstanding user reference before invoking the callback.
    const uint32_t id = port_for_key(m->io_notifier);
    if (id) {
      g->ports[id].srights++;
      g->ports[id].interest_queued = false;  // read: the next change sends another
    }
    m->reply_port = id ? id : kDead;
    m->reply_right = R_SEND;
  }
  meta.reply_name = insert(m->reply_port, m->reply_right);
  m->reply_port = 0;
  Port& dp = g->ports[dest_id];
  uint32_t idx = rev(g_task)[dest_id];
  meta.local_name = idx ? name_of(idx) : 0;
  meta.seqno = dp.seqno++;
  meta.context = dp.context;
  if (m->bits & 0x80000000u) {
    for (uint32_t i = 0; i < m->ndesc; ++i) {
      Desc& d = m->descs[i];
      if (d.type == 0 || d.type == 4) {
        const uint32_t id = d.port;
        if (m->starts_io_interest) meta.io_interest = port_key(id);
        d.port = insert(id, d.right);
      } else if (d.type == 2) {
        for (uint32_t k = 0; k < d.count; ++k) d.ports[k] = insert(d.ports[k], d.rights[k]);
      }
    }
  }
  return meta;
}

// Phase 2 of copyout (outside g->lock): write header/descriptors/body/trailer into guest
// buffer, map/copy OOL buffers, and free arena storage.
void finish_copyout_msg(Msg* m, const CopyoutMeta& meta, uint8_t* out, uint64_t options) {
  uint32_t bits = m->bits | (static_cast<uint32_t>(m->dest_right) << 8) |
                  (meta.reply_name ? m->reply_right : 0);
  uint32_t h[6] = {bits, meta.size, meta.reply_name, meta.local_name, 0, m->id};
  memcpy(out, h, 24);
  uint8_t* p = out + 24;
  if (m->bits & 0x80000000u) {
    memcpy(p, &m->ndesc, 4);
    p += 4;
    for (uint32_t i = 0; i < m->ndesc; ++i) {
      Desc& d = m->descs[i];
      uint8_t raw[16] = {};
      if (d.type == 0 || d.type == 4) {
        uint32_t name = d.port;
        if (d.type == 0) {
          memcpy(raw, &name, 4);
          raw[10] = d.right;
        } else {
          memcpy(raw, &d.guard_ctx, 8);
          memcpy(raw + 8, &d.guard_flags, 2);
          raw[10] = d.right;
          raw[11] = 4;
          memcpy(raw + 12, &name, 4);
        }
      } else if (d.type == 1 || d.type == 3) {
        uint64_t addr = 0;
        if (d.size) {
          vm::map_anon(&addr, d.size, 0, 1, 3);
          memcpy(reinterpret_cast<void*>(addr), d.data, d.size);
        }
        uint32_t sz = static_cast<uint32_t>(d.size);
        memcpy(raw, &addr, 8);
        raw[9] = d.copy;
        raw[11] = d.type;
        memcpy(raw + 12, &sz, 4);
      } else if (d.type == 2) {
        uint64_t addr = 0;
        if (d.count) {
          vm::map_anon(&addr, d.count * 4ull, 0, 1, 3);
          memcpy(reinterpret_cast<void*>(addr), d.ports, d.count * 4ull);
        }
        memcpy(raw, &addr, 8);
        raw[10] = d.count ? d.rights[0] : R_SEND;
        raw[11] = 2;
        memcpy(raw + 12, &d.count, 4);
      }
      memcpy(p, raw, desc_size(d.type));
      p += desc_size(d.type);
    }
  }
  if (m->body_len) memcpy(p, m->body, m->body_len);
  uint8_t tr[68] = {};
  uint32_t tsize = trailer_size(options);
  memcpy(tr + 4, &tsize, 4);
  memcpy(tr + 8, &meta.seqno, 4);
  int32_t uid = static_cast<int32_t>(m->sender_uid), gid = static_cast<int32_t>(m->sender_gid);
  int32_t audit[8] = {-1, uid, gid, uid, gid, m->sender_pid, m->sender_pid, 1};
  memcpy(tr + 20, audit, 32);
  memcpy(tr + 52, &meta.context, 8);
  memcpy(out + meta.size, tr, tsize);
  if (log_on(Log::kTrap)) {
    char hex[3 * 96 + 1] = {};
    uint32_t nshow = meta.size < 96 ? meta.size : 96;
    for (uint32_t i = 0; i < nshow; ++i) snprintf(hex + 3 * i, 4, "%02x ", out[i]);
    logf("  rcv id %u size %u: %s", m->id, meta.size, hex);
    // XPC errors: the keys with their values (type word + value) in hex.
    if (m->body && m->body_len > 16) {
      const char* key = "ErrorPOSIXErrno";
      for (uint32_t i = 0; i + 15 + 24 < m->body_len; ++i) {
        if (memcmp(m->body + i, "Error", 5) != 0) continue;
        char h[200];
        int k = 0;
        const uint8_t* q = m->body + i;
        uint32_t j = 0;
        while (j < 40 && q[j] >= 0x20 && q[j] < 0x7f) h[k++] = static_cast<char>(q[j++]);
        h[k++] = ' ';
        j = (j + 4) & ~3u;
        for (uint32_t z = 0; z < 16 && i + j + z < m->body_len; ++z) k += snprintf(h + k, sizeof h - k, "%02x", q[j + z]);
        h[k] = 0;
        logf("    xpc %s", h);
        i += 5;
      }
      (void)key;
    }
  }
  free_msg_storage(m);
}

uint32_t ready_port(uint32_t name, bool* bad) {
  *bad = false;
  Entry* e = entry(name);
  if (!e) { *bad = true; return 0; }
  if (e->pset) {
    Port& s = g->ports[e->port];
    for (uint32_t i = 0; i < s.nmembers; ++i)
      if (g->ports[s.members[i]].head) return s.members[i];
    return 0;
  }
  if (!e->recv) { *bad = true; return 0; }
  return g->ports[e->port].head ? e->port : 0;
}

uint64_t receive(uint32_t name, uint64_t options, uint8_t* buf, uint32_t cap, int64_t timeout_ms,
                 uint32_t* out_size) {
  struct timespec deadline{};
  if (timeout_ms > 0) {
    clock_gettime(CLOCK_MONOTONIC, &deadline);
    deadline.tv_sec += timeout_ms / 1000;
    deadline.tv_nsec += (timeout_ms % 1000) * 1000000;
    if (deadline.tv_nsec >= 1000000000) { deadline.tv_sec++; deadline.tv_nsec -= 1000000000; }
  }
  while (true) {
    uint32_t seq = 0;
    Port* waitp_ptr = nullptr;
    Msg* got = nullptr;
    CopyoutMeta meta{};
    {
      IpcHold h;
      bool bad;
      uint32_t id = ready_port(name, &bad);
      if (bad) return MACH_RCV_INVALID_NAME;
      Entry* e = entry(name);
      Port& waitp = g->ports[e->port];
      if (id) {
        Port& p = g->ports[id];
        Msg* m = p.head;
        uint32_t need = msg_size(m) + trailer_size(options);
        if (need > cap) {
          if (options & 0x4 /*MACH_RCV_LARGE*/) {
            // The message stays queued. The header gets the size to come back with
            // (trailer included) and, with MACH_RCV_LARGE_IDENTITY, the name of the
            // port it waits on: a receiver on a port set retries on that port.
            if (cap >= 8) memcpy(buf + 4, &need, 4);
            if ((options & 0x8) && cap >= 16) {
              uint32_t idx = rev(g_task)[id];
              uint32_t on = idx ? name_of(idx) : 0;
              memcpy(buf + 12, &on, 4);
            }
            *out_size = need;
            return MACH_RCV_TOO_LARGE;
          }
          p.head = m->next;
          if (!p.head) p.tail = nullptr;
          --p.count;
          destroy_msg(m);
          return MACH_RCV_TOO_LARGE;
        }
        p.head = m->next;
        if (!p.head) p.tail = nullptr;
        --p.count;
        meta = prepare_copyout_msg(m, id);
        *out_size = meta.size;
        got = m;
      } else {
        if (!waitp.alive && !e->pset) return MACH_RCV_PORT_DIED;
        if (timeout_ms == 0) return MACH_RCV_TIMED_OUT;
        waitp_ptr = &waitp;
        seq = waitp.seq.load(std::memory_order_relaxed);
        waitp.waiters.fetch_add(1, std::memory_order_relaxed);
      }
    }
    if (got) {
      finish_copyout_msg(got, meta, buf, options);
      if (meta.io_interest) {
        IpcHold h;
        activate_io_interest(meta.io_interest);
      }
      return MACH_MSG_SUCCESS;
    }
    int64_t left = -1;
    if (timeout_ms > 0) {
      struct timespec now;
      clock_gettime(CLOCK_MONOTONIC, &now);
      left = (deadline.tv_sec - now.tv_sec) * 1000000000ll + (deadline.tv_nsec - now.tv_nsec);
      if (left <= 0) {
        waitp_ptr->waiters.fetch_sub(1, std::memory_order_relaxed);
        return MACH_RCV_TIMED_OUT;
      }
    }
    shm::wait(&waitp_ptr->seq, seq, left);
    waitp_ptr->waiters.fetch_sub(1, std::memory_order_relaxed);
  }
}

// ---- per-process helper threads ---------------------------------------------------------
// Started lazily in each process (threads do not survive fork).

void futex_private_wait(std::atomic<uint32_t>* w, uint32_t v, const struct timespec* ts) {
  futex_call(w, FUTEX_WAIT_PRIVATE, static_cast<int>(v), ts);
}
void futex_private_wake(std::atomic<uint32_t>* w) { futex_call(w, FUTEX_WAKE_PRIVATE, 1); }

bool g_timer_started = false;
std::atomic<uint32_t> g_timer_seq{0};
// Whether port `id` is still a timer of this task; fires it, or lowers `next` to its
// deadline, if it is armed.
bool timer_look(uint32_t id, uint64_t now, uint64_t* next) {
  Port& p = g->ports[id];
  if (!p.used || p.kind != Kind::kTimer || p.recv_task != g_task) return false;
  if (!p.armed) return true;
  if (p.deadline <= now) {
    p.armed = false;
    Msg* m = shm::make<Msg>();
    m->body_len = 24;  // mk_timer_expire_msg_t: header + 3 x uint64
    m->body = static_cast<uint8_t*>(shm::alloc(24));
    m->dest_right = R_SEND;
    enqueue(id, m);
  } else if (p.deadline < *next) {
    *next = p.deadline;
  }
  return true;
}
bool g_watch_started = false;
ReadyHook g_hook = nullptr;

void* timer_main(void*) {
  while (true) {
    uint32_t seq = g_timer_seq.load();
    uint64_t next = UINT64_MAX;
    {
      IpcHold h;
      uint64_t now = commpage::absolute_time();
      if (g_timers_all) {
        for (uint32_t id = 1; id < g->port_hi; ++id) timer_look(id, now, &next);
      } else {
        uint32_t kept = 0;
        for (uint32_t k = 0; k < g_ntimers; ++k)
          if (timer_look(g_timers[k], now, &next)) g_timers[kept++] = g_timers[k];
        g_ntimers = kept;
      }
    }
    struct timespec ts, *tp = nullptr;
    if (next != UINT64_MAX) {
      uint64_t now = commpage::absolute_time();
      uint64_t ns = next > now ? (next - now) * commpage::kTimebaseNumer / commpage::kTimebaseDenom : 0;
      ts = {static_cast<time_t>(ns / 1000000000), static_cast<long>(ns % 1000000000)};
      tp = &ts;
    }
    futex_private_wait(&g_timer_seq, seq, tp);
  }
  return nullptr;
}

void kick_timer() {
  if (!g_timer_started) {
    g_timer_started = true;
    pthread_t t;
    create_host_thread(&t, nullptr, timer_main, nullptr);
  }
  g_timer_seq.fetch_add(1);
  futex_private_wake(&g_timer_seq);
}

// Delivers this task's port notifications to kevent (in this process).
void* watch_main(void*) {
  Task& t = g->tasks[g_task];
  while (true) {
    uint64_t batch[32];
    int nbatch = 0;
    std::vector<uint64_t> overflow;
    uint32_t seq = 0;
    bool sleep_now = false;
    {
      IpcHold h;
      if (t.ring_overflow) {
        t.ring_overflow = false;
        for (uint32_t id = 1; id < g->port_hi; ++id) {
          const Port& p = g->ports[id];
          if (p.used && p.hook_task == g_task && (p.head || p.kind == Kind::kSet)) overflow.push_back(p.hook_cookie);
        }
      }
      while (nbatch < 32 && t.ring_head != t.ring_tail) {
        uint32_t id = t.ring[t.ring_head];
        t.ring_head = (t.ring_head + 1) % kRing;
        Port& p = g->ports[id];
        if (p.used && p.hook_task == g_task) {
          p.hook_posted = false;
          batch[nbatch++] = p.hook_cookie;
        }
      }
      if (overflow.empty() && nbatch == 0 && t.ring_head == t.ring_tail && !t.ring_overflow) {
        seq = t.events.load(std::memory_order_relaxed);
        t.waiters.fetch_add(1, std::memory_order_relaxed);
        sleep_now = true;
      }
    }
    for (uint64_t c : overflow)
      if (g_hook) g_hook(c);
    for (int i = 0; i < nbatch; ++i)
      if (g_hook) g_hook(batch[i]);
    if (sleep_now) {
      shm::wait(&t.events, seq, -1);
      t.waiters.fetch_sub(1, std::memory_order_relaxed);
    }
  }
  return nullptr;
}

void start_watch() {
  if (g_watch_started) return;
  g_watch_started = true;
  pthread_t th;
  create_host_thread(&th, nullptr, watch_main, nullptr);
}

int new_task(int32_t pid) {
  for (int t = 0; t < kMaxTasks; ++t) {
    Task& tk = g->tasks[t];
    if (tk.used) continue;
    // Fresh slots come zero-initialized from memfd; reused slots were cleared by
    // task_destroy(), so only reclaim memfd pages if the prior task grew very large.
    if (tk.ever_used && tk.name_hi > 4096) {
      shm::zero(names(t), sizeof(Entry) * tk.name_hi);
    }
    memset(static_cast<void*>(&tk), 0, sizeof tk);
    tk.used = true;
    tk.ever_used = true;
    tk.pid = pid;
    tk.name_next = 0x10;
    tk.name_hi = 0x10;
    if (static_cast<uint32_t>(t + 1) > g->task_hi) g->task_hi = static_cast<uint32_t>(t + 1);
    // Fixed names: task, host, host_priv, clock.
    tk.task_port = alloc_port(Kind::kKobj);
    g->ports[tk.task_port].kobj = mig::Kobj::kTask;
    g->ports[tk.task_port].kobj_data = static_cast<uint64_t>(t);
    struct { uint32_t name, id; } fixed[] = {{kTaskName, tk.task_port}, {kHostName, g->host_port},
                                             {kHostPrivName, g->host_priv_port}, {kClockName, g->clock_port}};
    for (auto& f : fixed) {
      alloc_name_in(t, f.name);
      Entry* e = entry_in(t, f.name);
      e->port = f.id;
      e->port_gen = g->ports[f.id].gen;
      e->send_urefs = 1;
      set_rev(t, f.id, index_of(f.name));
      g->ports[f.id].srights++;
    }
    return t;
  }
  return -1;
}

}  // namespace

// ---- public -------------------------------------------------------------------------------

void init(int32_t pid) {
  g = shm::make<Ipc>();
  g_names_all = shm::make<Entry>(static_cast<size_t>(kMaxTasks) * kMaxNames);
  g_rev_all = shm::make<uint32_t>(static_cast<size_t>(kMaxTasks) * kMaxPorts);
  g->port_hi = 1;
  g->port_free_head = 0;
  g->port_free_tail = 0;
  struct { uint32_t* slot; mig::Kobj kind; } globals[] = {
      {&g->host_port, mig::Kobj::kHost}, {&g->host_priv_port, mig::Kobj::kHostPriv},
      {&g->clock_port, mig::Kobj::kClock}};
  for (auto& x : globals) {
    *x.slot = alloc_port(Kind::kKobj);
    g->ports[*x.slot].kobj = x.kind;
  }
  IpcHold h;
  g_task = new_task(pid);
}

int current_task() { return g_task; }

int task_create_for_spawn(int32_t pid, int parent) {
  IpcHold h;
  int t = new_task(pid);
  if (t < 0) return -1;
  // Special and registered ports are inherited: each copy holds a send right.
  for (int i = 0; i < 3; ++i) {
    uint32_t id = g->tasks[parent].registered[i];
    if (id && id != kDead && g->ports[id].alive) {
      g->tasks[t].registered[i] = id;
      g->ports[id].srights++;
    }
  }
  for (int i = 0; i < 16; ++i) {
    uint32_t id = g->tasks[parent].special[i];
    if (id && id != kDead && g->ports[id].alive) {
      g->tasks[t].special[i] = id;
      g->ports[id].srights++;
    }
  }
  return t;
}

void become_task(int t) {
  // In a new process (after fork): this process is task t; helper threads restart.
  g_task = t;
  g_wakes = nullptr;
  g_gone_surfaces = nullptr;
  g_timer_started = false;
  g_watch_started = false;
  g_ntimers = 0;
  g_timers_all = false;
}

void task_destroy(int t) {
  IpcHold h;
  Task& tk = g->tasks[t];
  if (!tk.used) return;
  Entry* tbl = names(t);
  uint32_t hi = tk.name_hi;
  if (hi > kMaxNames) hi = kMaxNames;
  for (uint32_t i = 0x10; i < hi; ++i) {
    Entry& e = tbl[i];
    if (!e.used) continue;
    uint32_t ep = e.port;
    uint32_t ep_gen = e.port_gen;
    bool was_pset = e.pset;
    bool was_recv = e.recv;
    uint32_t send_urefs = e.send_urefs;
    uint32_t sonce = e.sonce;
    NotifyRef dn = e.dn_notify;
    detach_dn_notify(t, i, e);
    clear_rev(t, ep, i);
    e = {};
    if (was_pset) {
      destroy_set(ep, false);
    } else {
      if (was_recv && port_alive(ep, ep_gen)) kill_port(ep, false);
      // If a port-destroyed notification kept the port alive, still drop this task's send rights.
      if (send_urefs && port_alive(ep, ep_gen)) {
        for (uint32_t k = 0; k < send_urefs; ++k) drop_send(ep);
      }
    }
    if (sonce && port_alive(ep, ep_gen))
      for (uint32_t k = 0; k < sonce; ++k) notify_send_once(ep);
    if (notify_alive(dn) && g->ports[dn.port].recv_task != t)
      notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name_of(i));
  }
  for (uint32_t i = 0; i < 0x10; ++i) {
    Entry& e = tbl[i];
    if (!e.used) continue;
    NotifyRef dn = e.dn_notify;
    detach_dn_notify(t, i, e);
    clear_rev(t, e.port, i);
    e = {};
    if (notify_alive(dn) && g->ports[dn.port].recv_task != t)
      notify(dn, 65 /*MACH_NOTIFY_PORT_DELETED*/, name_of(i));
  }
  for (int i = 0; i < 16; ++i) drop_send(tk.special[i]);
  for (int i = 0; i < 3; ++i) drop_send(tk.registered[i]);
  // Its threads and semaphores go with it (whoever else holds a right has a dead name).
  while (uint32_t id = tk.owned_head) {
    owner_unlink(id);
    kill_port(id);
  }
  tk.owned = 0;
  kill_port(tk.task_port);
  tk.used = false;
}

int32_t pid_of_task(int t) {
  IpcHold h;
  if (t < 0 || t >= kMaxTasks || !g->tasks[t].used) return -1;
  return g->tasks[t].pid;
}

uint32_t task_port_name(int t, int32_t pid) {
  // A send right to task t's task port in this task's space.
  IpcHold h;
  if (t < 0 || t >= kMaxTasks || !g->tasks[t].used || (pid >= 0 && g->tasks[t].pid != pid)) return 0;
  uint32_t id = g->tasks[t].task_port;
  g->ports[id].srights++;
  return insert(id, R_SEND);
}

int special_port_get(int t, int which, uint32_t* name) {
  IpcHold h;
  *name = 0;
  if (t < 0 || t >= kMaxTasks || which < 0 || which >= 16) return 4;
  uint32_t id = g->tasks[t].special[which];
  // TASK_KERNEL_PORT, TASK_NAME_PORT, TASK_INSPECT_PORT, TASK_READ_PORT: the task port
  if (which == 1 || which == 3 || which == 5 || which == 6) id = g->tasks[t].task_port;
  if (which == 2) id = g->host_port;           // TASK_HOST_PORT
  if (!id) return 0;
  if (id == kDead || !g->ports[id].alive) { *name = kDead; return 0; }
  g->ports[id].srights++;
  *name = insert(id, R_SEND);
  return 0;
}

int special_port_set(int t, int which, uint32_t name) {
  IpcHold h;
  if (t < 0 || t >= kMaxTasks || which < 0 || which >= 16) return 4;
  uint32_t id = 0;
  if (name && name != kDead) {
    Entry* e = entry(name);
    if (!e || (!e->send_urefs && !e->recv)) return 17;
    id = e->port;
    g->ports[id].srights++;
  }
  drop_send(g->tasks[t].special[which]);
  g->tasks[t].special[which] = id;
  return 0;
}

int host_special_get(int which, uint32_t* name) {
  IpcHold h;
  *name = 0;
  uint32_t id = 0;
  if (which == 1) id = g->host_port;
  else if (which == 2) id = g->host_priv_port;
  else if (which > 0 && which < 64) id = g->host_special[which];
  else return 4;
  if (!id) return 0;
  if (id == kDead || !g->ports[id].alive) { *name = kDead; return 0; }
  g->ports[id].srights++;
  *name = insert(id, R_SEND);
  return 0;
}

int host_special_set(int which, uint32_t name) {
  IpcHold h;
  if (which <= 2 || which >= 64) return 4;
  uint32_t id = 0;
  if (name && name != kDead) {
    Entry* e = entry(name);
    if (!e || (!e->send_urefs && !e->recv)) return 17;
    id = e->port;
    g->ports[id].srights++;
  }
  drop_send(g->host_special[which]);
  g->host_special[which] = id;
  return 0;
}

int registered_get(int t, int which, uint32_t* name) {
  IpcHold h;
  *name = 0;
  if (t < 0 || t >= kMaxTasks || which < 0 || which >= 3) return 4;
  uint32_t id = g->tasks[t].registered[which];
  if (!id) return 0;
  if (id == kDead || !g->ports[id].alive) { *name = kDead; return 0; }
  g->ports[id].srights++;
  *name = insert(id, R_SEND);
  return 0;
}

int registered_set(int t, int which, uint32_t name) {
  IpcHold h;
  if (t < 0 || t >= kMaxTasks || which < 0 || which >= 3) return 4;
  uint32_t id = 0;
  if (name && name != kDead) {
    Entry* e = entry(name);
    if (!e || (!e->send_urefs && !e->recv)) return 17;
    id = e->port;
    g->ports[id].srights++;
  }
  drop_send(g->tasks[t].registered[which]);
  g->tasks[t].registered[which] = id;
  return 0;
}

uint32_t kobject_port(mig::Kobj kind, uint64_t data) {
  IpcHold h;
  uint32_t id = alloc_port(Kind::kKobj);
  g->ports[id].kobj = kind;
  g->ports[id].kobj_data = data;
  g->ports[id].srights = 1;
  if (kind == mig::Kobj::kThread || kind == mig::Kobj::kSemaphore)
    owner_link(g_task, id);
  return insert(id, R_SEND);
}

// The kernel object `name` stands for is gone (a thread ended, a semaphore was destroyed):
// its port dies, and the names tasks have for it become dead names.
void kobject_destroy(uint32_t name) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || e->dead_urefs || e->port == kDead) return;
  Port& p = g->ports[e->port];
  if (p.kind != Kind::kKobj || p.owner_task != g_task) return;
  kill_port(e->port);
}

mig::Kobj kobject_of(uint32_t name, uint64_t* data) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || e->dead_urefs || e->port == kDead) return mig::Kobj::kNone;
  Port& p = g->ports[e->port];
  if (p.kind != Kind::kKobj) return mig::Kobj::kNone;
  if (data) *data = p.kobj_data;
  return p.kobj;
}

// WebKit passes semaphore send rights between WebContent and the GPU process.
// Keep the count on their shared port and use its normal wait and death notifications.
uint32_t semaphore_create(int32_t value) {
  return kobject_port(mig::Kobj::kSemaphore, value > 0 ? static_cast<uint64_t>(value) : 0);
}

static Port* semaphore_port(uint32_t name) {
  Entry* e = entry(name);
  if (!e || !e->send_urefs || e->port == kDead) return nullptr;
  Port& p = g->ports[e->port];
  return p.used && p.alive && p.kind == Kind::kKobj && p.kobj == mig::Kobj::kSemaphore ? &p : nullptr;
}

// What a name that is no semaphore is refused with (tests/abi/semaphore.c): no such name,
// or a dead one, is KERN_INVALID_NAME; a name without a send right (a receive right
// alone, a port set) KERN_INVALID_RIGHT; a send right to something else
// KERN_INVALID_CAPABILITY.
static uint64_t not_a_semaphore(uint32_t name) {
  Entry* e = entry(name);
  if (!e || e->port == kDead || e->dead_urefs) return 15;
  return e->send_urefs ? 20 : 17;
}

uint64_t semaphore_destroy(uint32_t name) {
  IpcHold h;
  Port* p = semaphore_port(name);
  if (!p || p->owner_task != g_task) return 15;
  kill_port(static_cast<uint32_t>(p - g->ports));
  // The request moves the caller's send right (now a dead name after kill_port).
  Entry* e = entry(name);
  if (e && e->dead_urefs && --e->dead_urefs == 0) free_name(name);
  return 0;
}

uint64_t semaphore_signal(uint32_t name, bool all) {
  IpcHold h;
  Port* p = semaphore_port(name);
  if (!p) return not_a_semaphore(name);
  if (all) {
    // Advance the broadcast generation (seqno is unused on kobject ports) so all current
    // waiters wake without leaving excess count behind for future waiters.
    p->seqno++;
    wake(static_cast<uint32_t>(p - g->ports), true);
  } else {
    p->kobj_data++;
    wake(static_cast<uint32_t>(p - g->ports), false);
  }
  return 0;
}

uint64_t semaphore_wait(uint32_t name, int64_t timeout_ns) {
  auto now = [] {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<int64_t>(t.tv_sec) * 1000000000ll + t.tv_nsec;
  };
  int64_t deadline = 0;
  if (timeout_ns >= 0) {
    int64_t t = now();
    deadline = timeout_ns > INT64_MAX - t ? INT64_MAX : t + timeout_ns;
  }
  bool waited = false;
  uint32_t gen = 0;
  while (true) {
    Port* p;
    uint32_t seq;
    int64_t left = -1;
    {
      IpcHold h;
      p = semaphore_port(name);
      if (!p) return waited ? 37 /*KERN_TERMINATED*/ : not_a_semaphore(name);
      if (waited && p->seqno != gen) return 0;
      if (p->kobj_data) {
        --p->kobj_data;
        return 0;
      }
      if (timeout_ns >= 0 && (left = deadline - now()) <= 0) return 49;
      if (!waited) {
        gen = p->seqno;
        waited = true;
      }
      seq = p->seq.load(std::memory_order_relaxed);
      p->waiters.fetch_add(1, std::memory_order_relaxed);
    }
    shm::wait(&p->seq, seq, left);
    p->waiters.fetch_sub(1, std::memory_order_relaxed);
  }
}

// Eventlinks (os_eventlink: the real-time threads of Core Audio's out-of-process converters):
// two ends, each a port with a count. Signaling one end counts on the other and wakes the
// thread waiting there; a wait returns once its end's count is past the one the caller has.
// The ends usually live in two processes, so the counts are on the shared ports.
void eventlink_create(uint32_t names[2]) {
  IpcHold h;
  uint32_t ids[2] = {alloc_port(Kind::kKobj), alloc_port(Kind::kKobj)};
  for (int k = 0; k < 2; ++k) {
    Port& p = g->ports[ids[k]];
    p.kobj = mig::Kobj::kEventlink;
    p.kobj_data = 0;
    p.srights = 1;
    p.el_peer = ids[1 - k];
  }
  for (int k = 0; k < 2; ++k) {
    g->ports[ids[k]].el_peer_gen = g->ports[ids[1 - k]].gen;
    names[k] = insert(ids[k], R_SEND);
  }
}

static Port* eventlink_port(uint32_t name) {
  Entry* e = entry(name);
  if (!e || !e->send_urefs || e->port == kDead) return nullptr;
  Port& p = g->ports[e->port];
  return p.used && p.alive && p.kind == Kind::kKobj && p.kobj == mig::Kobj::kEventlink ? &p : nullptr;
}

// mach_eventlink_destroy consumes the send right it is called with, as on XNU (libdispatch
// adds a reference for it before the call, and drops its own afterwards).
uint64_t eventlink_destroy(uint32_t name) {
  IpcHold h;
  Port* p = eventlink_port(name);
  if (!p) return not_a_semaphore(name);
  eventlink_end(*p);
  Entry* e = entry(name);
  const uint32_t id = e->port;
  --e->send_urefs;
  if (!e->send_urefs && !e->recv && !e->sonce && !e->pset) free_name(name);
  drop_send(id);
  return 0;
}

uint64_t eventlink_associate(uint32_t name, uint8_t mode) {
  IpcHold h;
  Port* p = eventlink_port(name);
  if (!p) return not_a_semaphore(name);
  if (!p->el_peer) return 37;  // KERN_TERMINATED
  if (mode != kEventlinkNoThread) {
    if (p->el_assoc != kEventlinkNoThread) return 13;  // KERN_NAME_EXISTS
    p->el_assoc = mode;
    return 0;
  }
  if (p->el_assoc == kEventlinkNoThread) return 4;  // KERN_INVALID_ARGUMENT
  p->el_assoc = kEventlinkNoThread;
  ++p->el_assoc_gen;
  wake(static_cast<uint32_t>(p - g->ports));  // its waiter ends, terminated
  return 0;
}

uint64_t eventlink_wait(uint32_t name, uint64_t* count, bool signal, int64_t timeout_ns) {
  auto now = [] {
    timespec t;
    clock_gettime(CLOCK_MONOTONIC, &t);
    return static_cast<int64_t>(t.tv_sec) * 1000000000ll + t.tv_nsec;
  };
  int64_t deadline = 0;
  if (timeout_ns > 0) {
    int64_t t = now();
    deadline = timeout_ns > INT64_MAX - t ? INT64_MAX : t + timeout_ns;
  }
  // A wait needs a thread associated with the end (associate-on-wait takes one waiter at a
  // time), and ends, terminated, when the eventlink ends or the end is disassociated, even
  // if it is associated again before the waiter runs. Timed out, it gives back the count
  // the end had when it began.
  bool waited = false, claimed = false;
  uint32_t gen = 0;
  uint64_t observed = 0;
  while (true) {
    Port* p;
    uint32_t seq;
    int64_t left = -1;
    {
      IpcHold h;
      p = eventlink_port(name);
      if (!p) return waited ? 37 /*KERN_TERMINATED*/ : not_a_semaphore(name);
      auto done = [&](uint64_t kr) {
        if (claimed) p->el_waiting = false;
        return kr;
      };
      if (!p->el_peer) return done(37);  // the eventlink ended
      if (!waited) {
        if (p->el_assoc == kEventlinkNoThread) return 4;  // KERN_INVALID_ARGUMENT
        if (p->el_assoc == kEventlinkOnWait) {
          if (p->el_waiting) return 4;
          p->el_waiting = claimed = true;
        }
        gen = p->el_assoc_gen;
        if (signal) {
          Port* q = eventlink_peer(*p);
          if (!q) return done(37);
          q->kobj_data++;
          wake(static_cast<uint32_t>(q - g->ports));
        }
        observed = p->kobj_data;
      } else if (p->el_assoc_gen != gen) {
        return done(37);  // disassociated while waiting
      }
      if (p->kobj_data > *count) {
        *count = p->kobj_data;
        return done(0);
      }
      if (timeout_ns == 0 || (timeout_ns > 0 && (left = deadline - now()) <= 0)) {
        *count = observed;
        return done(49);  // KERN_OPERATION_TIMED_OUT
      }
      waited = true;
      seq = p->seq.load(std::memory_order_relaxed);
      p->waiters.fetch_add(1, std::memory_order_relaxed);
    }
    shm::wait(&p->seq, seq, left);
    p->waiters.fetch_sub(1, std::memory_order_relaxed);
  }
}

uint64_t eventlink_signal(uint32_t name) {
  IpcHold h;
  Port* p = eventlink_port(name);
  if (!p) return not_a_semaphore(name);
  Port* q = eventlink_peer(*p);
  if (!q) return 37;
  q->kobj_data++;
  wake(static_cast<uint32_t>(q - g->ports));
  return 0;
}

uint32_t port_allocate(uint32_t right) {
  IpcHold h;
  if (right == 1) {
    uint32_t id = alloc_port(Kind::kNormal);
    return insert(id, R_RECEIVE);
  }
  if (right == 3) {
    uint32_t id = alloc_port(Kind::kSet);
    uint32_t n = alloc_name();
    entry(n)->port = id;
    entry(n)->port_gen = g->ports[id].gen;
    entry(n)->pset = true;
    set_rev(g_task, id, index_of(n));
    g->ports[id].recv_task = g_task;
    return n;
  }
  if (right == 4) {
    uint32_t n = alloc_name();
    entry(n)->dead_urefs = 1;
    entry(n)->port = kDead;
    return n;
  }
  return 0;
}

uint32_t port_construct(uint64_t options_ptr, uint64_t context) {
  uint32_t flags = 0;
  if (options_ptr) memcpy(&flags, reinterpret_cast<void*>(options_ptr), 4);
  IpcHold h;
  uint32_t id = alloc_port(Kind::kNormal);
  uint32_t n = insert(id, R_RECEIVE);
  Entry* e = entry(n);
  g->ports[id].context = context;
  if (flags & 0x10 /*MPO_INSERT_SEND_RIGHT*/) {
    e->send_urefs = 1;
    g->ports[id].srights++;
    g->ports[id].mscount++;
  }
  return n;
}

int port_destruct(uint32_t name, int32_t srdelta, uint64_t) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || !e->recv) return 17;
  if (srdelta < 0) {
    uint32_t dlt = static_cast<uint32_t>(-srdelta);
    if (e->send_urefs >= dlt) {
      e->send_urefs -= dlt;
      for (uint32_t i = 0; i < dlt; ++i) drop_send(e->port);
    }
  }
  uint32_t id = e->port;
  e->recv = false;
  kill_port(id);
  if (!e->send_urefs && !e->sonce && !e->dead_urefs) free_name(name);
  return 0;
}

bool fixed_kobj(const Port& p) {
  return p.kind == Kind::kKobj && p.kobj != mig::Kobj::kThread && p.kobj != mig::Kobj::kSemaphore &&
         !handle_object(p.kobj);
}

int port_deallocate(uint32_t name) {
  if (!name || name == kDead) return 0;
  IpcHold h;
  if (!name || name == kDead) return 0;
  Entry* e = entry(name);
  if (!e) return 15;
  if (e->dead_urefs) {
    if (--e->dead_urefs == 0) free_name(name);
    return 0;
  }
  if (e->send_urefs) {
    uint32_t id = e->port;
    if (fixed_kobj(g->ports[id]) && e->send_urefs == 1) return 0;  // keep the task's own ports
    --e->send_urefs;
    drop_send(id);
    if (!e->send_urefs && !e->recv && !e->sonce) free_name(name);
    return 0;
  }
  if (e->sonce) {
    // Given up unused: its port is told (MACH_NOTIFY_SEND_ONCE). Core Animation's render
    // server answers a commit's sync request this way, by letting go of the right.
    uint32_t id = e->port;
    uint32_t gen = e->port_gen;
    if (--e->sonce == 0 && !e->recv && !e->send_urefs) free_name(name);
    if (port_alive(id, gen)) notify_send_once(id);
    return 0;
  }
  return 17;
}

int port_get_refs(int task, uint32_t name, uint32_t right, uint32_t* refs) {
  IpcHold h;
  if (task < 0 || task >= kMaxTasks || !g->tasks[task].used) return 4;
  if (right > 4) return 18;  // KERN_INVALID_VALUE
  if (!name || name == kDead) {
    if (right == 0 || right == 2) { *refs = 1; return 0; }
    return 15;
  }
  Entry* e = entry_in(task, name);
  if (!e) return 15;
  // An existing name can lack the requested right. WebKit checks SEND, then DEAD_NAME.
  switch (right) {
    case 0: *refs = e->send_urefs; break;
    case 1: *refs = e->recv; break;
    case 2: *refs = e->sonce; break;
    case 3: *refs = e->pset; break;
    case 4: *refs = e->dead_urefs; break;
    default: return 18;  // KERN_INVALID_VALUE
  }
  return 0;
}

int port_mod_refs(uint32_t name, uint32_t right, int32_t delta) {
  if (right > 4) return 18;  // KERN_INVALID_VALUE
  if (!name || name == kDead) return (right == 0 || right == 2) ? 0 : 15;
  IpcHold h;
  if (!name || (name == kDead && (right == 0 || right == 2))) return 0;
  Entry* e = entry(name);
  if (!e) return 15;
  switch (right) {
    case 0:  // SEND
      if (e->dead_urefs) {
        e->dead_urefs = static_cast<uint32_t>(static_cast<int32_t>(e->dead_urefs) + delta);
        if (!e->dead_urefs) free_name(name);
        return 0;
      }
      if (delta < 0 && static_cast<uint32_t>(-delta) > e->send_urefs) return 18;
      if (fixed_kobj(g->ports[e->port])) {
        int32_t v = static_cast<int32_t>(e->send_urefs) + delta;
        e->send_urefs = v < 1 ? 1 : static_cast<uint32_t>(v);
        return 0;
      }
      if (delta > 0) {
        e->send_urefs += static_cast<uint32_t>(delta);
        g->ports[e->port].srights += delta;
      } else {
        for (int32_t i = 0; i < -delta; ++i) {
          --e->send_urefs;
          drop_send(e->port);
        }
      }
      if (!e->send_urefs && !e->recv && !e->sonce && !e->pset) free_name(name);
      return 0;
    case 1:  // RECEIVE
      if (delta < 0) {
        if (!e->recv) return 17;
        e->recv = false;
        kill_port(e->port);
        if (!e->send_urefs && !e->sonce && !e->dead_urefs) free_name(name);
      }
      return 0;
    case 2:  // SEND_ONCE
      if (delta < 0 && e->sonce) {
        uint32_t id = e->port;
        uint32_t gen = e->port_gen;
        e->sonce--;
        if (!e->sonce && !e->recv && !e->send_urefs) free_name(name);
        if (port_alive(id, gen)) notify_send_once(id);
      }
      return 0;
    case 3:  // PORT_SET
      if (delta < 0 && e->pset) {
        destroy_set(e->port);
        free_name(name);
      }
      return 0;
    case 4:  // DEAD_NAME
      if (e->dead_urefs) {
        e->dead_urefs = static_cast<uint32_t>(static_cast<int32_t>(e->dead_urefs) + delta);
        if (!e->dead_urefs) free_name(name);
      }
      return 0;
    default:
      return 4;
  }
}

int port_insert_right(uint32_t name, uint32_t poly, uint32_t disposition) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e) return 15;
  if (disposition == 20 || disposition == 19 || disposition == 17) {
    if (name != poly) return 4;
    // A send right is made from the receive right and copied from a send right: a name
    // that holds neither (a dead name, a port set) has no port to count them on.
    if (disposition == 19 ? !e->send_urefs : !e->recv) return 17;  // KERN_INVALID_RIGHT
    if (disposition == 20) {
      g->ports[e->port].srights++;
      g->ports[e->port].mscount++;
      e->send_urefs++;
    } else if (disposition == 19) {
      g->ports[e->port].srights++;
      e->send_urefs++;
    }
    return 0;
  }
  if (disposition == 21) {
    if (!e->recv) return 17;
    e->sonce++;
    return 0;
  }
  return 4;
}

// mach_port_insert_member: the port becomes a member of this set too (it stays in the
// sets it is in already).
int port_insert_member(uint32_t name, uint32_t pset) {
  IpcHold h;
  Entry* e = entry(name);
  Entry* s = entry(pset);
  if (!e || !s) return 15;                // KERN_INVALID_NAME
  if (!s->pset || !e->recv) return 17;    // KERN_INVALID_RIGHT
  Port& set = g->ports[s->port];
  Port& p = g->ports[e->port];
  if (in_set(p, s->port)) return 11;      // KERN_ALREADY_IN_SET
  list_add(set.members, set.nmembers, set.cap_members, e->port);
  list_add(p.sets, p.nsets, p.cap_sets, s->port);
  if (p.head) wake(s->port);
  return 0;
}

int port_extract_member(uint32_t name, uint32_t pset) {
  IpcHold h;
  Entry* e = entry(name);
  Entry* s = entry(pset);
  if (!e || !s || !s->pset || !e->recv) return 15;
  Port& set = g->ports[s->port];
  Port& p = g->ports[e->port];
  if (!list_remove(p.sets, p.nsets, s->port)) return 12;  // KERN_NOT_IN_SET
  list_remove(set.members, set.nmembers, e->port);
  return 0;
}

// mach_port_move_member: out of every set it is in, then into `after` (0: into none).
int port_move_member(uint32_t member, uint32_t after) {
  IpcHold h;
  Entry* e = entry(member);
  if (!e || !e->recv) return 15;
  Entry* s = nullptr;
  if (after) {
    s = entry(after);
    if (!s || !s->pset) return 15;
  }
  if (!after && !g->ports[e->port].nsets) return 12;  // KERN_NOT_IN_SET
  leave_sets(e->port);
  if (!after) return 0;
  Port& set = g->ports[s->port];
  Port& p = g->ports[e->port];
  if (!in_set(p, s->port)) {
    list_add(set.members, set.nmembers, set.cap_members, e->port);
    list_add(p.sets, p.nsets, p.cap_sets, s->port);
    if (p.head) wake(s->port);
  }
  return 0;
}

int port_type(uint32_t name, uint32_t* type) {
  if (!name) return 15;
  if (name == kDead) {
    *type = TYPE_DEAD_NAME;
    return 0;
  }
  IpcHold h;
  Entry* e = entry(name);
  if (!e) return 15;
  uint32_t t = 0;
  if (e->send_urefs) t |= TYPE_SEND;
  if (e->recv) t |= TYPE_RECEIVE;
  if (e->sonce) t |= TYPE_SEND_ONCE;
  if (e->pset) t |= TYPE_PORT_SET;
  if (e->dead_urefs) t |= TYPE_DEAD_NAME;
  *type = t;
  return 0;
}

int port_request_notification(uint32_t name, int32_t msgid, uint32_t sync, uint32_t notify_name,
                              uint32_t disposition, uint32_t* previous) {
  IpcHold h;
  *previous = 0;
  if (notify_name && notify_name != kDead && result_type(disposition) != R_SEND_ONCE) return 17;
  uint32_t nid = 0;
  uint8_t right = R_NONE;
  if (notify_name && !copyin(notify_name, disposition, &nid, &right)) return 17;
  NotifyRef nref = make_notify_ref(nid);
  auto fail = [&](int kr) {
    if (notify_alive(nref)) notify_send_once(nref.port);
    return kr;
  };
  if (notify_name && !nref) return 20;  // KERN_INVALID_CAPABILITY
  if (!name || name == kDead) return fail(4);  // KERN_INVALID_ARGUMENT
  Entry* e = entry(name);
  if (!e) return fail(15);  // KERN_INVALID_NAME
  switch (msgid) {
    case 70: {  // NO_SENDERS
      if (!e->recv) return fail(17);
      Port& p = g->ports[e->port];
      NotifyRef prev = p.ns_notify;
      p.ns_notify = nref;
      if (nref && p.srights == 0 && sync <= p.mscount) {
        p.ns_notify = {};
        notify(nref, 70, p.mscount);
      }
      if (prev) *previous = insert_notify_prev(prev);
      return 0;
    }
    case 72:  // DEAD_NAME
    case 66:  // SEND_POSSIBLE: queues here never fill; sync=0 still arms DEAD_NAME (XNU)
      if (!e->dead_urefs && e->port != kDead && e->sonce && !e->recv && !e->send_urefs &&
          !port_alive(e->port, e->port_gen)) {
        e->dead_urefs = e->sonce;
        e->sonce = 0;
        e->was_port = e->port;
        e->port = kDead;
        e->port_gen = 0;
      }
      if (e->dead_urefs || e->port == kDead) {
        // Only a send-possible request takes a name that is dead already, and is answered
        // at once; a dead-name request for one is refused, whatever `sync`
        // (tests/abi/deadname.c).
        // Taking a request back (no port given) finds none there and is no error.
        if (msgid == 72 && notify_name) return fail(4);  // KERN_INVALID_ARGUMENT
        if (nref) {
          e->dead_urefs++;  // the notification's own reference, as when the port dies later
          notify(nref, 72, name);
        }
        return 0;
      }
      if (!e->send_urefs && !e->recv && !e->sonce) return fail(17);
      {
        uint32_t idx = index_of(name);
        NotifyRef prev = e->dn_notify;
        detach_dn_notify(g_task, idx, *e);
        if (prev) *previous = insert_notify_prev(prev);
        if (nref) {
          if (msgid == 66 && sync) {
            notify(nref, 66, name);  // fires at once when armed with sync
          } else {
            e->dn_notify = nref;
            if (rev(g_task)[e->port] != idx) so_dn_add(g->ports[e->port], g_task, idx);
          }
        }
      }
      return 0;
    case 69: {  // PORT_DESTROYED (on a receive right)
      if (!e->recv) return fail(17);
      g->ports[e->port].pd_notify = nref;
      return 0;
    }
    case 74:
      return 0;
    default:
      return fail(4);
  }
}

int port_get_attributes(uint32_t name, int32_t flavor, uint64_t info, uint64_t count_ptr) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e) return 15;
  uint32_t cnt;
  memcpy(&cnt, reinterpret_cast<void*>(count_ptr), 4);
  int32_t out[10] = {};
  uint32_t n = 1;
  Port& p = g->ports[e->port == kDead ? 0 : e->port];
  switch (flavor) {
    case 1: out[0] = 1024; break;
    case 2:
      out[0] = p.nsets > 0;  // mps_pset: whether a set contains it, not how many
      out[1] = static_cast<int32_t>(p.seqno);
      out[2] = static_cast<int32_t>(p.mscount); out[3] = 1024; out[4] = static_cast<int32_t>(p.count);
      out[6] = p.srights > 0; out[8] = static_cast<bool>(p.ns_notify); n = 10; break;
    default: break;
  }
  if (n > cnt) n = cnt;
  memcpy(reinterpret_cast<void*>(info), out, n * 4);
  memcpy(reinterpret_cast<void*>(count_ptr), &n, 4);
  return 0;
}

int port_set_attributes(uint32_t, int32_t, const int32_t*, uint32_t) { return 0; }

int port_get_context(uint32_t name, uint64_t* context) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || !e->recv) return 15;
  *context = g->ports[e->port].context;
  return 0;
}

int port_set_context(uint32_t name, uint64_t context) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || !e->recv) return 15;
  g->ports[e->port].context = context;
  return 0;
}

bool port_is_receive(uint32_t name) {
  IpcHold h;
  Entry* e = entry(name);
  return e && (e->recv || e->pset);
}

uint64_t io_interest_create(uint32_t wake_port, uint64_t service_node) {
  IpcHold h;
  Entry* wake = entry(wake_port);
  if (!wake || wake->dead_urefs || (!wake->recv && !wake->send_urefs) ||
      g->ports[wake->port].kind != Kind::kNormal) return 0;
  g->ports[wake->port].srights++;
  const uint32_t service = alloc_port(Kind::kKobj);
  g->ports[service].kobj = mig::Kobj::kIoObject;
  g->ports[service].kobj_data = service_node;
  g->ports[service].srights = 1;
  const uint32_t id = alloc_port(Kind::kKobj);
  Port& notifier = g->ports[id];
  notifier.kobj = mig::Kobj::kIoInterest;
  notifier.kobj_data = port_key(wake->port);
  notifier.interest_service = service;
  notifier.srights = 1;
  return port_key(id);
}

void io_interest_cancel(uint64_t key) {
  IpcHold h;
  drop_send(port_for_key(key));
}

bool io_interest_notify(uint64_t key, uint32_t msg_id, const void* body, uint32_t size) {
  IpcHold h;
  const uint32_t id = port_for_key(key);
  if (!id) return false;
  Port& notifier = g->ports[id];
  const uint32_t dest = port_for_key(notifier.kobj_data);
  if (!dest) return false;
  // Every callback says the same (the gauge changed: read it), so one unread is enough,
  // even while its receiver is suspended.
  if (notifier.interest_queued) return true;
  const uint32_t service = notifier.interest_service;
  g->ports[service].srights++;
  Msg* m = shm::make<Msg>();
  m->id = msg_id;
  m->bits = 0x80000000u;
  m->dest_right = R_SEND;
  m->io_notifier = key;
  m->ndesc = 1;
  m->descs = shm::make<Desc>();
  m->descs[0].type = 0;
  m->descs[0].port = service;
  m->descs[0].right = R_SEND;
  m->body_len = size;
  m->body = static_cast<uint8_t*>(shm::alloc(size));
  memcpy(m->body, body, size);
  if (notifier.interest_active) {
    notifier.interest_queued = true;
    enqueue(dest, m);
  } else {
    destroy_msg(notifier.interest_pending);
    notifier.interest_pending = m;
  }
  return true;
}

uint64_t kernel_send(uint32_t dest_name, uint32_t dest_disposition, const uint8_t* msg, uint32_t size,
                     uint64_t reply_notifier) {
  IpcHold h;
  const uint32_t notifier = port_for_key(reply_notifier);
  uint32_t dest_id;
  uint8_t right;
  if (!copyin(dest_name, dest_disposition, &dest_id, &right) || !dest_id || dest_id == kDead) {
    drop_send(notifier);
    return MACH_SEND_INVALID_DEST;
  }
  uint32_t bits, id;
  memcpy(&bits, msg, 4);
  memcpy(&id, msg + 20, 4);
  Msg* m;
  uint64_t r = copyin_msg(msg, size, bits & ~0x1F1Fu, 0, id, &m);
  if (r) {
    drop_send(notifier);
    return r;
  }
  m->sender_pid = 0;
  m->sender_uid = m->sender_gid = 0;
  m->dest_right = right;
  if (notifier) {
    m->descs[0].port = notifier;
    m->starts_io_interest = true;
  }
  enqueue(dest_id, m);
  return MACH_MSG_SUCCESS;
}

uint64_t mach_msg(trap::Ctx& c, const MsgArgs& a) {
  if (a.options & 1) {
    uint8_t* buf = reinterpret_cast<uint8_t*>(a.buf);
    uint32_t remote_disp = a.bits & 0x1F;
    mig::Kobj kind = mig::Kobj::kNone;
    uint64_t kdata = 0;
    uint64_t send_err = MACH_MSG_SUCCESS;
    DeallocList deallocs;
    {
      IpcHold h;
      Entry* re = entry(a.remote);
      if (re && !re->dead_urefs && re->port != kDead && g->ports[re->port].kind == Kind::kKobj) {
        kind = g->ports[re->port].kobj;
        kdata = g->ports[re->port].kobj_data;
      } else {
        uint32_t dest_id;
        uint8_t right;
        if (!copyin(a.remote, remote_disp, &dest_id, &right) || !dest_id || dest_id == kDead) {
          Entry* de = entry(a.remote);
          ILOG(kMissing, "ikernel: pid %d send id %#x to %#x: invalid dest (%s, was port %u)",
               g->tasks[g_task].pid, a.id, a.remote,
               !de ? "no such name" : de->dead_urefs ? "dead name" : "no send right",
               de ? de->was_port : 0);
          send_err = MACH_SEND_INVALID_DEST;
        } else {
          Msg* m;
          send_err = copyin_msg(buf, a.send_size, a.bits, a.local, a.id, &m, &deallocs);
          if (!send_err) {
            m->dest_right = right == R_RECEIVE ? R_SEND : right;
            enqueue(dest_id, m);
          }
        }
      }
    }
    deallocs.run();
    if (send_err) return send_err;
    if (kind != mig::Kobj::kNone) {
      mig::Request rq{a.bits, a.send_size, a.remote, a.local, a.voucher, a.id, buf + 24};
      rq.kobj_data = kdata;
      if (!mig::parse(rq)) return MACH_SEND_INVALID_DATA;
      uint8_t reply[4096 + 512];  // an io_connect_method reply carries up to 4096 bytes inband
      uint32_t rsize = 0;
      uint64_t reply_notifier = 0;
      mig::serve(c, kind, rq, reply, sizeof reply, &rsize, &reply_notifier);
      ILOG(kTrap, "  kobject %d id %u -> reply %u", static_cast<int>(kind), a.id, rsize);
      uint32_t local_disp = (a.bits >> 8) & 0x1F;
      if ((a.local && rsize) || reply_notifier) {
        uint64_t r = kernel_send(rsize ? a.local : 0, local_disp, reply, rsize, reply_notifier);
        if (r && a.local && rsize) {
          logf("ikernel: MIG %u reply to %#x failed: %#llx", a.id, a.local, (unsigned long long)r);
          return 0x10000009;  // MACH_SEND_INVALID_REPLY
        }
      }
    }
  }
  if (a.options & 2) {
    int64_t timeout = (a.options & 0x100) ? static_cast<int64_t>(a.timeout_ms) : -1;
    uint32_t out_size = 0;
    return receive(a.rcv_name, a.options, reinterpret_cast<uint8_t*>(a.buf), a.rcv_size, timeout, &out_size);
  }
  return MACH_MSG_SUCCESS;
}

bool peek(uint32_t name, uint32_t* size, uint32_t* member_name) {
  IpcHold h;
  bool bad;
  uint32_t id = ready_port(name, &bad);
  if (!id) return false;
  if (size) *size = msg_size(g->ports[id].head);
  if (member_name) {
    uint32_t idx = rev(g_task)[id];
    *member_name = idx ? name_of(idx) : name;
  }
  return true;
}

uint64_t receive_into(uint32_t name, uint64_t options, uint64_t buf, uint32_t size, uint32_t* out_size) {
  return receive(name, options, reinterpret_cast<uint8_t*>(buf), size, 0, out_size);
}

void set_ready_hook(uint32_t name, ReadyHook hook, uint64_t cookie) {
  bool ready = false;
  {
    IpcHold h;
    Entry* e = entry(name);
    if (!e || e->port == kDead) return;
    g_hook = hook;
    Port& p = g->ports[e->port];
    p.hook_task = g_task;
    p.hook_cookie = cookie;
    p.hook_posted = false;
    ready = p.head != nullptr;
    if (p.kind == Kind::kSet)
      for (uint32_t i = 0; i < p.nmembers; ++i) ready |= g->ports[p.members[i]].head != nullptr;
  }
  start_watch();
  if (ready) hook(cookie);
}

void clear_ready_hook(uint32_t name) {
  IpcHold h;
  Entry* e = entry(name);
  if (e && e->port != kDead) g->ports[e->port].hook_task = -1;
}

uint32_t mk_timer_create() {
  IpcHold h;
  uint32_t id = alloc_port(Kind::kTimer);
  return insert(id, R_RECEIVE);
}

int mk_timer_destroy(uint32_t name) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || g->ports[e->port].kind != Kind::kTimer) return 4;
  e->recv = false;
  kill_port(e->port);
  free_name(name);
  return 0;
}

int mk_timer_arm(uint32_t name, uint64_t deadline) {
  {
    IpcHold h;
    Entry* e = entry(name);
    if (!e || g->ports[e->port].kind != Kind::kTimer) return 4;
    g->ports[e->port].deadline = deadline;
    g->ports[e->port].armed = true;
  }
  kick_timer();
  return 0;
}

int mk_timer_cancel(uint32_t name, uint64_t* result_time) {
  IpcHold h;
  Entry* e = entry(name);
  if (!e || g->ports[e->port].kind != Kind::kTimer) return 4;
  Port& p = g->ports[e->port];
  if (result_time) *result_time = p.armed ? p.deadline : 0;
  p.armed = false;
  return 0;
}

}  // namespace idroid::ipc
