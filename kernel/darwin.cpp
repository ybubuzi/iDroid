// SPDX-License-Identifier: GPL-3.0-or-later

#include "darwin.h"

#include <fcntl.h>
#include <sys/stat.h>
#include <sys/xattr.h>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <unistd.h>

#include "path.h"

namespace idroid::darwin {

int err(int e) {
  if (e >= 1 && e <= 34 && e != 11) return e;
  switch (e) {
    case EAGAIN: return EAGAIN_;
    case EDEADLK: return EDEADLK_;
    case ENAMETOOLONG: return ENAMETOOLONG_;
    case ENOLCK: return ENOLCK_;
    case ENOSYS: return ENOSYS_;
    case ENOTEMPTY: return ENOTEMPTY_;
    case ELOOP: return ELOOP_;
    case ENOMSG: return 91;
    case EIDRM: return 90;
    case ENODATA: return ENOATTR_;
    case ETIME: return 101;
    case EPROTO: return 100;
    case EBADMSG: return 94;
    case EOVERFLOW: return EOVERFLOW_;
    case EILSEQ: return 92;
    case ENOTSOCK: return ENOTSOCK_;
    case EDESTADDRREQ: return 39;
    case EMSGSIZE: return 40;
    case EPROTOTYPE: return 41;
    case ENOPROTOOPT: return ENOPROTOOPT_;
    case EPROTONOSUPPORT: return EPROTONOSUPPORT_;
    case ESOCKTNOSUPPORT: return 44;
    case EOPNOTSUPP: return ENOTSUP_;
    case EPFNOSUPPORT: return 46;
    case EAFNOSUPPORT: return EAFNOSUPPORT_;
    case EADDRINUSE: return 48;
    case EADDRNOTAVAIL: return 49;
    case ENETDOWN: return 50;
    case ENETUNREACH: return 51;
    case ENETRESET: return 52;
    case ECONNABORTED: return 53;
    case ECONNRESET: return 54;
    case ENOBUFS: return 55;
    case EISCONN: return 56;
    case ENOTCONN: return 57;
    case ESHUTDOWN: return 58;
    case ETOOMANYREFS: return 59;
    case ETIMEDOUT: return ETIMEDOUT_;
    case ECONNREFUSED: return ECONNREFUSED_;
    case EHOSTDOWN: return 64;
    case EHOSTUNREACH: return 65;
    case EALREADY: return EALREADY_;
    case EINPROGRESS: return EINPROGRESS_;
    case ESTALE: return 70;
    case EDQUOT: return 69;
    case ECANCELED: return ECANCELED_;
    case EOWNERDEAD: return EOWNERDEAD_;
    case ENOTRECOVERABLE: return 104;
    default: return EIO_;
  }
}

int open_flags_to_linux(int d) {
  int l = d & O_ACCMODE_;
  if (d & O_NONBLOCK_) l |= O_NONBLOCK;
  if (d & O_APPEND_) l |= O_APPEND;
  if (d & O_NOFOLLOW_) l |= O_NOFOLLOW;
  if (d & O_CREAT_) l |= O_CREAT;
  if (d & O_TRUNC_) l |= O_TRUNC;
  if (d & O_EXCL_) l |= O_EXCL;
  if (d & O_NOCTTY_) l |= O_NOCTTY;
  if (d & O_DIRECTORY_) l |= O_DIRECTORY;
  if (d & O_DSYNC_) l |= O_DSYNC;
  if (d & O_CLOEXEC_) l |= O_CLOEXEC;
  if (d & O_SYMLINK_) l |= O_PATH | O_NOFOLLOW;
  return l;
}

int32_t dev_from_linux(uint64_t dev) {
  // Linux: the major in bits 8..19, the minor in bits 0..7 and 20..31.
  uint32_t major = static_cast<uint32_t>((dev >> 8) & 0xfff);
  uint32_t minor = static_cast<uint32_t>((dev & 0xff) | ((dev >> 12) & 0xfff00));
  // Darwin keeps 8 bits of major and 24 of minor; no device here has a major over 255.
  return static_cast<int32_t>(((major & 0xff) << 24) | (minor & 0xffffff));
}

void stat_from_linux(const struct ::stat& s, stat64_* o) {
  *o = {};
  o->dev = static_cast<int32_t>(s.st_dev);
  o->mode = static_cast<uint16_t>(s.st_mode);
  o->nlink = static_cast<uint16_t>(s.st_nlink);
  o->ino = s.st_ino;
  // The guest owner (apply_guest_mode), not the host's.
  o->uid = s.st_uid;
  o->gid = s.st_gid;
  o->rdev = dev_from_linux(s.st_rdev);
  o->atime = {s.st_atim.tv_sec, s.st_atim.tv_nsec};
  o->mtime = {s.st_mtim.tv_sec, s.st_mtim.tv_nsec};
  o->ctime = {s.st_ctim.tv_sec, s.st_ctim.tv_nsec};
  o->birthtime = o->ctime;
  o->size = s.st_size;
  o->blocks = s.st_blocks;
  o->blksize = static_cast<int32_t>(s.st_blksize);
}


namespace {
constexpr const char* kModeAttr = "user.idroid.mode";
}

int set_guest_mode(const char* host_path, int fd, uint32_t mode, bool follow) {
  struct ::stat st;
  int r = fd >= 0 ? fstat(fd, &st) : (follow ? stat(host_path, &st) : lstat(host_path, &st));
  if (r != 0) return err(errno);
  if (S_ISLNK(st.st_mode)) return 0;  // symlink modes do not matter on Linux
  uint32_t perms = mode & 07777;
  uint32_t host_perms = perms | (S_ISDIR(st.st_mode) ? 0700 : 0600);
  r = fd >= 0 ? fchmod(fd, host_perms) : chmod(host_path, host_perms);
  if (r != 0) return err(errno);
  uint16_t v = static_cast<uint16_t>(perms);
  if (host_perms != perms) {
    if (fd >= 0) fsetxattr(fd, kModeAttr, &v, 2, 0);
    else setxattr(host_path, kModeAttr, &v, 2, 0);
  } else {
    if (fd >= 0) fremovexattr(fd, kModeAttr);
    else removexattr(host_path, kModeAttr);
  }
  return 0;
}

constexpr const char* kOwnerAttr = "user.idroid.owner";
constexpr const char* kFlagsAttr = "user.idroid.flags";

// Files on the immutable System volume or /dev never carry user.idroid.* xattrs and are
// always owned by root (0:0) with host permissions and flags == 0. Skipping xattr queries
// on them avoids three getxattr syscalls per stat/getattrlist during LaunchServices and
// dyld scans.
bool is_immutable_system_path(const char* host_path) {
  if (!host_path) return false;
  if (strncmp(host_path, "/dev/", 5) == 0 || strcmp(host_path, "/dev") == 0) return true;
  const char* root = path::root();
  size_t rl = path::root_len();
  if (!rl || strncmp(host_path, root, rl) != 0) return false;
  const char* rel = host_path + rl;
  if (rel[0] != '/') return false;
  auto match = [&](const char* prefix, size_t n) {
    return strncmp(rel, prefix, n) == 0 && (rel[n] == 0 || rel[n] == '/');
  };
  return match("/System", 7) || match("/Applications", 13) || match("/usr", 4) ||
         match("/bin", 4) || match("/sbin", 5);
}

int set_guest_flags(const char* host_path, int fd, uint32_t flags, bool follow) {
  struct ::stat st;
  int r = fd >= 0 ? fstat(fd, &st) : (follow ? stat(host_path, &st) : lstat(host_path, &st));
  if (r != 0) return err(errno);
  // Linux forbids user.* xattrs (EPERM) on anything other than regular files and directories
  // (sockets, FIFOs, symlinks, device nodes).
  if (!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return 0;
  if (flags == 0) {
    if (fd >= 0) fremovexattr(fd, kFlagsAttr);
    else if (follow) removexattr(host_path, kFlagsAttr);
    else lremovexattr(host_path, kFlagsAttr);
    return 0;
  }
  r = fd >= 0 ? fsetxattr(fd, kFlagsAttr, &flags, 4, 0)
              : (follow ? setxattr(host_path, kFlagsAttr, &flags, 4, 0)
                        : lsetxattr(host_path, kFlagsAttr, &flags, 4, 0));
  if (r != 0 && errno != ENOTSUP && errno != EOPNOTSUPP) return err(errno);
  return 0;
}

uint32_t get_guest_flags(const char* host_path, int fd, bool follow) {
  if (host_path && is_immutable_system_path(host_path)) return 0;
  uint32_t flags = 0;
  ssize_t n = fd >= 0 ? fgetxattr(fd, kFlagsAttr, &flags, 4)
                      : (follow ? getxattr(host_path, kFlagsAttr, &flags, 4)
                                : lgetxattr(host_path, kFlagsAttr, &flags, 4));
  return n == 4 ? flags : 0;
}

// Without a recorded owner: the mobile user's home is mobile's (501), the rest root's.
uint32_t default_owner(const char* host_path, int fd) {
  char buf[4096];
  // A descriptor, or a file named through one (/proc/self/fd/N): where it is says whose.
  const bool through_fd = host_path && strncmp(host_path, "/proc/self/fd/", 14) == 0;
  if (!host_path || through_fd) {
    char link[64];
    if (!through_fd) snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
    ssize_t n = readlink(through_fd ? host_path : link, buf, sizeof buf - 1);
    if (n <= 0) return 0;
    buf[n] = 0;
    host_path = buf;
  }
  const char* m = strstr(host_path, "/private/var/mobile");
  return m && (m[19] == 0 || m[19] == '/') ? 501 : 0;
}

int set_owner(const char* host_path, int fd, uint32_t uid, uint32_t gid, bool follow, bool is_new) {
  uint32_t v[2] = {uid, gid};
  uint32_t def = default_owner(host_path, fd);
  int r;
  if (uid == def && gid == def) {
    if (is_new) return 0;
    r = fd >= 0 ? fremovexattr(fd, kOwnerAttr)
                : (follow ? removexattr(host_path, kOwnerAttr) : lremovexattr(host_path, kOwnerAttr));
    if (r != 0 && errno == ENODATA) return 0;  // none was recorded: it is the default already
  } else {
    r = fd >= 0 ? fsetxattr(fd, kOwnerAttr, v, 8, 0)
                : (follow ? setxattr(host_path, kOwnerAttr, v, 8, 0) : lsetxattr(host_path, kOwnerAttr, v, 8, 0));
  }
  // Linux forbids user.* xattrs (EPERM) on anything other than regular files and directories
  // (sockets, FIFOs, symlinks, device nodes). Callers already check guest credentials;
  // propagating EPERM from setxattr breaks callers that forward set_owner()
  // errors (such as setattrlist() with ATTR_CMN_OWNERID/ATTR_CMN_GRPID).
  if (r != 0 && errno == EPERM) {
    struct ::stat st;
    int sr = fd >= 0 ? fstat(fd, &st) : (follow ? stat(host_path, &st) : lstat(host_path, &st));
    if (sr == 0 && !S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) return 0;
    errno = EPERM;
  }
  // A file system without extended attributes keeps no owner, as it keeps no flags.
  if (r != 0 && errno != ENOTSUP && errno != EOPNOTSUPP) return err(errno);
  return 0;
}

void apply_guest_mode(struct ::stat& st, const char* host_path, int fd, bool follow,
                      bool need_owner, bool need_mode) {
  if (!need_owner && !need_mode) return;
  if (host_path && is_immutable_system_path(host_path)) {
    if (need_owner) st.st_uid = st.st_gid = 0;
    return;
  }
  if (need_owner) {
    uint32_t own[2];
    ssize_t on = fd >= 0 ? fgetxattr(fd, kOwnerAttr, own, 8)
                         : (follow ? getxattr(host_path, kOwnerAttr, own, 8) : lgetxattr(host_path, kOwnerAttr, own, 8));
    if (on == 8) {
      st.st_uid = own[0];
      st.st_gid = own[1];
    } else {
      st.st_uid = st.st_gid = default_owner(host_path, fd);
    }
  }
  if (!need_mode || S_ISLNK(st.st_mode)) return;
  uint16_t v;
  ssize_t n = fd >= 0 ? fgetxattr(fd, kModeAttr, &v, 2)
                      : (follow ? getxattr(host_path, kModeAttr, &v, 2) : lgetxattr(host_path, kModeAttr, &v, 2));
  if (n == 2) st.st_mode = (st.st_mode & S_IFMT) | (v & 07777);
}
}  // namespace idroid::darwin
