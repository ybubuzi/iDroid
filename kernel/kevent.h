// SPDX-License-Identifier: GPL-3.0-or-later

// kqueue/kevent: knotes for mach ports and port sets, timers, user events and file
// descriptors (through a host epoll), on plain kqueues and on the process's workqueue
// kqueue, whose events are delivered to workqueue threads (WQ_FLAG_THREAD_KEVENT).
#pragma once
#include <cstdint>

#include "trap.h"

namespace idroid::kevent {

trap::Sys kqueue_create();
void socket_connecting(int fd);
void socket_listening(int fd);
void fd_closed(int fd);
trap::Sys workloop_ctl(const uint64_t* a);  // kqueue_workloop_ctl
// In a new process: no knotes, kqueues or helper threads.
void reset_after_fork();
trap::Sys kevent(trap::Ctx& c, int which, const uint64_t* a);  // which: 363/369/374

// Workqueue side: called when a worker starts or returns with KEVENT. Applies `changes`
// (kevent_qos_s[nchanges]) to the workqueue kqueue, then collects up to 16 ready events
// into list (kevent_qos_s[16]); message data goes downwards from data_top. Returns the
// count and the remaining data bytes in *data_left.
// `manager`: collect only the knotes registered for the event manager (their qos has
// _PTHREAD_PRIORITY_EVENT_MANAGER_FLAG), else only the others.
int workq_collect(uint64_t changes, int nchanges, uint64_t list, uint64_t data_buf,
                  uint64_t data_size, uint64_t* data_left, bool manager);

// Workloops: a thread serves the workloop `id`. Applies `changes` (from
// THREAD_WORKLOOP_RETURN when `returning`), then collects its events into list (the id
// goes in the 8 bytes before it). 0 events: the workloop needs no thread now.
int workloop_collect(uint64_t id, uint64_t changes, int nchanges, uint64_t list,
                     uint64_t data_buf, uint64_t data_size, uint64_t* data_left, bool returning,
                     uint32_t thread);

// Applies changes to the workqueue kqueue only.
void workq_apply(uint64_t changes, int nchanges);

// Whether the workqueue kqueue has deliverable events (a worker should be requested).
bool workq_pending(bool manager);

// Logs this process's last delivered events and recent changes (for crash reports).
void dump_recent();

}  // namespace idroid::kevent
