// SPDX-License-Identifier: GPL-3.0-or-later

// A small lock for kernel tables, usable from the trap handler (guest code never
// holds it, so a guest thread cannot be interrupted while holding it).
#pragma once
#include <linux/futex.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <atomic>
#include <cerrno>
#include <ctime>

#include "log.h"

namespace idroid {

inline long futex_call(void* addr, int op, int val, const struct timespec* ts = nullptr) {
  return syscall(SYS_futex, addr, op, val, ts, nullptr, 0);
}

class Lock {
 public:
  void lock() {
    int c = 0;
    if (s_.compare_exchange_strong(c, 1, std::memory_order_acquire)) { owner_.store(gettid(), std::memory_order_relaxed); return; }
    if (c != 2) c = s_.exchange(2, std::memory_order_acquire);
    int waits = 0;
    while (c != 0) {
      // Waits are bounded only for diagnosis: a lock held for seconds is a kernel bug.
      struct timespec ts{5, 0};
      if (futex_call(&s_, FUTEX_WAIT_PRIVATE, 2, &ts) != 0 && errno == ETIMEDOUT && ++waits == 1)
        logf("ikernel: kernel lock %p held > 5 s by tid %d (waiter tid %d)", static_cast<void*>(this),
             owner_.load(std::memory_order_relaxed), static_cast<int>(gettid()));
      c = s_.exchange(2, std::memory_order_acquire);
    }
    owner_.store(gettid(), std::memory_order_relaxed);
  }
  void unlock() {
    owner_.store(0, std::memory_order_relaxed);
    if (s_.exchange(0, std::memory_order_release) == 2) futex_call(&s_, FUTEX_WAKE_PRIVATE, 1);
  }

 private:
  std::atomic<int> s_{0};
  std::atomic<int> owner_{0};
};

struct Hold {
  explicit Hold(Lock& l) : l_(l) { l_.lock(); }
  ~Hold() { l_.unlock(); }
  Hold(const Hold&) = delete;
  Hold& operator=(const Hold&) = delete;
  Lock& l_;
};

}  // namespace idroid
