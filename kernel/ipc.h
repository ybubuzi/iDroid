// SPDX-License-Identifier: GPL-3.0-or-later

// Mach IPC: ports, port sets, rights in the task's name space, messages and their
// queues, mk_timer ports. One task for now (P1); everything is reachable through ids
// rather than pointers so the tables can move to memory shared between processes (P2).
#pragma once
#include <cstdint>

#include "mig.h"
#include "trap.h"

namespace idroid::ipc {

// Fixed names of this task's kernel-object ports (as XNU hands them out at exec).
inline constexpr uint32_t kTaskName = 0x103;
inline constexpr uint32_t kHostName = 0x203;
inline constexpr uint32_t kHostPrivName = 0x303;
inline constexpr uint32_t kClockName = 0x403;

inline constexpr int kMaxTasks = 512;

// Creates the shared IPC tables (in the shared arena) and the first task.
void init(int32_t pid);
int current_task();

// Processes: a new task for a spawned child (inherits the parent's special ports), the
// switch to it in the new process, and its teardown when the process ends.
// The guest pid of task t (-1: none).
int32_t pid_of_task(int t);
int task_create_for_spawn(int32_t pid, int parent_task);
void become_task(int task);
void task_destroy(int task);
// A send right to task t's task port, inserted into this task's space; with a pid, only
// while task t is that process's (0 when it is not).
uint32_t task_port_name(int task, int32_t pid = -1);
// Task special ports (TASK_BOOTSTRAP_PORT 4, ...): get inserts a send right into this
// task's space; set takes a name from this task's space.
int special_port_get(int task, int which, uint32_t* name);
int special_port_set(int task, int which, uint32_t name);
// Host special ports (HOST_PORT 1, HOST_PRIV_PORT 2, others set by launchd).
int host_special_get(int which, uint32_t* name);
int host_special_set(int which, uint32_t name);
// Registered ports (mach_ports_register/lookup, posix_spawn PSPA_REGISTERED_PORTS).
int registered_get(int task, int which, uint32_t* name);
int registered_set(int task, int which, uint32_t name);

uint32_t semaphore_create(int32_t value);
uint64_t semaphore_destroy(uint32_t name);
uint64_t semaphore_signal(uint32_t name, bool all);
// timeout_ns < 0: forever. Returns KERN_SUCCESS or KERN_OPERATION_TIMED_OUT.
uint64_t semaphore_wait(uint32_t name, int64_t timeout_ns);

// Mach eventlinks: a pair of ends, a send right to each in the caller's space.
void eventlink_create(uint32_t names[2]);
// Ends the eventlink: both ends stay ports, and their waits and signals return KERN_TERMINATED.
// Consumes the send right `name` holds, as mach_eventlink_destroy does.
uint64_t eventlink_destroy(uint32_t name);
// How a thread is associated with an end: none (disassociates), the one thread, or
// whichever thread waits (MELA_OPTION_ASSOCIATE_ON_WAIT). KERN_TERMINATED once it ended.
inline constexpr uint8_t kEventlinkNoThread = 0, kEventlinkThread = 1, kEventlinkOnWait = 2;
uint64_t eventlink_associate(uint32_t name, uint8_t mode);
// Counts one on the other end and wakes its waiter.
uint64_t eventlink_signal(uint32_t name);
// Waits until this end's count is past *count (after signaling the other end, with
// `signal`), and sets *count to it (timed out: to the count it had when the wait began).
// timeout_ns < 0: forever; 0: not at all. Returns a kern_return_t: 0, KERN_INVALID_ARGUMENT
// (no thread associated), KERN_OPERATION_TIMED_OUT or KERN_TERMINATED.
uint64_t eventlink_wait(uint32_t name, uint64_t* count, bool signal, int64_t timeout_ns);

// A new kernel-object port (thread, semaphore, ...) with a send right in the task's
// space; returns its name.
uint32_t kobject_port(mig::Kobj kind, uint64_t data);
// Ends the kernel object of this task that `name` stands for (a thread, a semaphore).
void kobject_destroy(uint32_t name);
// The kernel object behind a name (kNone if it is not one).
mig::Kobj kobject_of(uint32_t name, uint64_t* data = nullptr);

// mach_msg return codes.
enum : uint32_t {
  MACH_MSG_SUCCESS = 0,
  MACH_SEND_INVALID_DATA = 0x10000002,
  MACH_SEND_INVALID_DEST = 0x10000003,
  MACH_SEND_TIMED_OUT = 0x10000004,
  MACH_SEND_INVALID_RIGHT = 0x1000000a,
  MACH_SEND_INVALID_HEADER = 0x10000010,
  MACH_RCV_INVALID_NAME = 0x10004002,
  MACH_RCV_TIMED_OUT = 0x10004003,
  MACH_RCV_TOO_LARGE = 0x10004004,
  MACH_RCV_INTERRUPTED = 0x10004005,
  MACH_RCV_PORT_DIED = 0x10004009,
};

// Port rights (mach_port_type_t bits).
enum : uint32_t {
  TYPE_SEND = 1u << 16,
  TYPE_RECEIVE = 1u << 17,
  TYPE_SEND_ONCE = 1u << 18,
  TYPE_PORT_SET = 1u << 19,
  TYPE_DEAD_NAME = 1u << 20,
};

// --- name space -------------------------------------------------------------------
uint32_t port_allocate(uint32_t right);  // MACH_PORT_RIGHT_RECEIVE 1, PORT_SET 3, DEAD_NAME 4
uint32_t port_construct(uint64_t options_ptr, uint64_t context);
int port_destruct(uint32_t name, int32_t srdelta, uint64_t guard);
int port_deallocate(uint32_t name);
int port_mod_refs(uint32_t name, uint32_t right, int32_t delta);
int port_get_refs(int task, uint32_t name, uint32_t right, uint32_t* refs);
int port_insert_right(uint32_t name, uint32_t poly, uint32_t disposition);
int port_move_member(uint32_t member, uint32_t after);   // after = 0: remove from its set
int port_insert_member(uint32_t name, uint32_t pset);
int port_extract_member(uint32_t name, uint32_t pset);
int port_type(uint32_t name, uint32_t* type);
int port_request_notification(uint32_t name, int32_t msgid, uint32_t sync, uint32_t notify,
                              uint32_t disposition, uint32_t* previous);
int port_get_attributes(uint32_t name, int32_t flavor, uint64_t info, uint64_t count_ptr);
int port_set_attributes(uint32_t name, int32_t flavor, const int32_t* info, uint32_t count);
int port_get_context(uint32_t name, uint64_t* context);
int port_set_context(uint32_t name, uint64_t context);
bool port_is_receive(uint32_t name);

// --- messages ----------------------------------------------------------------------
// mach_msg2 in scalar form: the header comes in registers, the rest from `buf`.
struct MsgArgs {
  uint64_t options;  // mach_msg_option64_t
  uint32_t bits, send_size, remote, local, voucher, id;
  uint64_t buf;       // user message buffer (send data and receive area)
  uint32_t rcv_size;
  uint32_t rcv_name;
  uint64_t timeout_ms;
};
uint64_t mach_msg(trap::Ctx& c, const MsgArgs& m);

// Sends a message the kernel built (a MIG reply, a notification, a timer expiry) to
// `port_name` in the task's space with `disposition` (MOVE_SEND_ONCE, ...). `msg` is a
// complete message with header; port descriptors carry names in the task's space.
uint64_t kernel_send(uint32_t dest_name, uint32_t dest_disposition, const uint8_t* msg, uint32_t size,
                     uint64_t reply_notifier = 0);

// Create the initial notifier right in the kernel. kernel_send transfers it with
// the registration reply. The watcher holds a weak key.
uint64_t io_interest_create(uint32_t wake_port, uint64_t service_node);
void io_interest_cancel(uint64_t key);
bool io_interest_notify(uint64_t key, uint32_t msg_id, const void* body, uint32_t size);

// Receive readiness for kevent: does the port or port set have a message, and its size.
bool peek(uint32_t name, uint32_t* size, uint32_t* member_name = nullptr);
// Receives into buf (kevent's MACH_RCV_MSG); returns a mach_msg return code.
uint64_t receive_into(uint32_t name, uint64_t options, uint64_t buf, uint32_t size, uint32_t* out_size);

// kevent hooks: a knote is told when its port or set gets a message.
using ReadyHook = void (*)(uint64_t cookie);
void set_ready_hook(uint32_t name, ReadyHook hook, uint64_t cookie);
void clear_ready_hook(uint32_t name);

// --- mk_timer ----------------------------------------------------------------------
uint32_t mk_timer_create();
int mk_timer_destroy(uint32_t name);
int mk_timer_arm(uint32_t name, uint64_t deadline_abs);
int mk_timer_cancel(uint32_t name, uint64_t* result_time);

}  // namespace idroid::ipc
