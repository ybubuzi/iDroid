// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin ABI values the kernel speaks to the guest, and conversions from Linux's.
#pragma once
#include <cerrno>
#include <cstdint>

namespace idroid::darwin {

// errno (Darwin values; suffixed to avoid the host's macros).
enum : int {
  EPERM_ = 1, ENOENT_ = 2, ESRCH_ = 3, EINTR_ = 4, EIO_ = 5, EBADF_ = 9, ECHILD_ = 10,
  EDEADLK_ = 11, ENOMEM_ = 12, EACCES_ = 13, EFAULT_ = 14, EBUSY_ = 16, EEXIST_ = 17,
  ENXIO_ = 6, ENOTDIR_ = 20, EISDIR_ = 21, EINVAL_ = 22, EMFILE_ = 24, ENOTTY_ = 25, ENOSPC_ = 28,
  ESPIPE_ = 29, EROFS_ = 30, EPIPE_ = 32, ERANGE_ = 34, EAGAIN_ = 35, EINPROGRESS_ = 36,
  EALREADY_ = 37, ENOTSOCK_ = 38, ENOPROTOOPT_ = 42, EPROTONOSUPPORT_ = 43,
  ENOTSUP_ = 45, EAFNOSUPPORT_ = 47, EADDRNOTAVAIL_ = 49, ETIMEDOUT_ = 60,
  ECONNREFUSED_ = 61, ELOOP_ = 62, ENAMETOOLONG_ = 63, ENOTEMPTY_ = 66, ENOLCK_ = 77,
  ENOSYS_ = 78, EOVERFLOW_ = 84, ECANCELED_ = 89, ENOATTR_ = 93, EOPNOTSUPP_ = 102,
  EOWNERDEAD_ = 105,
};

// Linux errno -> Darwin errno.
int err(int linux_errno);

// open(2) flags.
enum : int {
  O_RDONLY_ = 0, O_WRONLY_ = 1, O_RDWR_ = 2, O_ACCMODE_ = 3, O_NONBLOCK_ = 0x4,
  O_APPEND_ = 0x8, O_SHLOCK_ = 0x10, O_EXLOCK_ = 0x20, O_ASYNC_ = 0x40, O_NOFOLLOW_ = 0x100,
  O_CREAT_ = 0x200, O_TRUNC_ = 0x400, O_EXCL_ = 0x800, O_EVTONLY_ = 0x8000,
  O_NOCTTY_ = 0x20000, O_DIRECTORY_ = 0x100000, O_SYMLINK_ = 0x200000, O_DSYNC_ = 0x400000,
  O_CLOEXEC_ = 0x1000000, O_CLOFORK_ = 0x8000000, O_NOFOLLOW_ANY_ = 0x20000000,
};
int open_flags_to_linux(int darwin_flags);

// mmap(2).
enum : int {
  MAP_SHARED_ = 0x1, MAP_PRIVATE_ = 0x2, MAP_FIXED_ = 0x10, MAP_NORESERVE_ = 0x40,
  MAP_JIT_ = 0x800, MAP_ANON_ = 0x1000, MAP_TPRO_ = 0x80000,
};

inline constexpr int AT_FDCWD_ = -2;
inline constexpr int AT_SYMLINK_NOFOLLOW_ = 0x20;
inline constexpr int AT_REMOVEDIR_ = 0x80;

// struct stat64 (Darwin, 144 bytes).
struct timespec_ { int64_t sec; int64_t nsec; };
struct stat64_ {
  int32_t dev;
  uint16_t mode;
  uint16_t nlink;
  uint64_t ino;
  uint32_t uid;
  uint32_t gid;
  int32_t rdev;
  int32_t pad0;
  timespec_ atime, mtime, ctime, birthtime;
  int64_t size;
  int64_t blocks;
  int32_t blksize;
  uint32_t flags;
  uint32_t gen;
  int32_t lspare;
  int64_t qspare[2];
};
static_assert(sizeof(stat64_) == 144);

}  // namespace idroid::darwin

struct stat;
namespace idroid::darwin {
void stat_from_linux(const struct ::stat& in, stat64_* out);
// Darwin's dev_t from Linux's: the major in the top 8 bits, the minor in the low 24.
int32_t dev_from_linux(uint64_t dev);

// The guest runs as root, the host process as an ordinary user: permission bits that
// would lock the owner out (a 0555 directory, a 0444 file) are kept on the host with
// owner access added, and the guest's own mode lives in the xattr user.idroid.mode.
// Either a host path (lchmod semantics when !follow) or an fd.
int set_guest_mode(const char* host_path, int fd, uint32_t mode, bool follow = true);
// Puts the guest's mode into a host stat result (owner/mode lookups can be skipped when unneeded).
void apply_guest_mode(struct ::stat& st, const char* host_path, int fd, bool follow = true,
                      bool need_owner = true, bool need_mode = true);
// Guest file owner (kept in an xattr; the host's is the App's). A new file is its creator's.
// Returns 0 or a Darwin errno when the owner could not be recorded (a symbolic link's
// cannot: Linux gives a link no user xattrs, and answers EPERM).
int set_owner(const char* host_path, int fd, uint32_t uid, uint32_t gid, bool follow = true, bool is_new = false);
// BSD file flags (chflags/fchflags, e.g. UF_DATAVAULT), persisted in user.idroid.flags.
int set_guest_flags(const char* host_path, int fd, uint32_t flags, bool follow = true);
uint32_t get_guest_flags(const char* host_path, int fd, bool follow = true);

}
