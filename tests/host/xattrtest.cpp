// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of set_owner and set_guest_flags (kernel/darwin.cpp) on special files: Linux
// forbids user.* extended attributes (EPERM) on anything other than regular files and
// directories (Unix domain sockets, FIFOs, symbolic links). Callers that forward helper
// errors (such as setattrlist() with ATTR_CMN_OWNERID/GRPID/FLAGS and chflags()/fchflags())
// otherwise fail with EPERM on special files.
//   scripts/test-host.sh
#include <fcntl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "../../kernel/darwin.h"
#include "../../kernel/path.h"

namespace idroid {
uint32_t g_log_mask = 0;
void logf(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
}
[[noreturn]] void fatal(const char* fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  vfprintf(stderr, fmt, ap);
  va_end(ap);
  fputc(10, stderr);
  abort();
}
}  // namespace idroid

using namespace idroid;

static int failures;

static void check(bool ok, const char* what) {
  if (!ok) {
    fprintf(stderr, "FAIL %s\n", what);
    ++failures;
  } else {
    printf("ok %s\n", what);
  }
}

int main() {
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char dir[256];
  snprintf(dir, sizeof dir, "%s/xattrtest.XXXXXX", tmp);
  if (!mkdtemp(dir)) {
    perror("mkdtemp");
    return 2;
  }
  path::set_root(dir);

  char reg[512], sock[512], fifo[512], lnk[512], missing[512];
  snprintf(reg, sizeof reg, "%s/reg", dir);
  snprintf(sock, sizeof sock, "%s/s.sock", dir);
  snprintf(fifo, sizeof fifo, "%s/p.fifo", dir);
  snprintf(lnk, sizeof lnk, "%s/lnk", dir);
  snprintf(missing, sizeof missing, "%s/does-not-exist", dir);

  int rfd = open(reg, O_CREAT | O_RDWR, 0644);
  check(rfd >= 0, "create regular file");
  if (rfd >= 0) {
    check(darwin::set_owner(reg, -1, 0, 1, false) == 0, "set_owner on regular file");
    check(darwin::set_owner(reg, -1, 0, 0, false) == 0, "reset set_owner on regular file");
    check(darwin::set_guest_flags(reg, -1, 0x20, false) == 0, "set_guest_flags on regular file");
    check(darwin::set_guest_flags(reg, -1, 0, false) == 0, "clear set_guest_flags on regular file");
    close(rfd);
  }

  // Unix domain socket (fd checks always run; path checks skip only if host SELinux denies bind).
  int sfd = socket(AF_UNIX, SOCK_STREAM, 0);
  check(sfd >= 0, "create Unix socket");
  if (sfd >= 0) {
    check(darwin::set_owner(nullptr, sfd, 0, 1) == 0, "set_owner(fd) on Unix socket");
    check(darwin::set_guest_flags(nullptr, sfd, 0x20) == 0, "set_guest_flags(fd) on Unix socket");
    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof addr.sun_path, "%s", sock);
    if (bind(sfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof addr) == 0) {
      printf("ok bind Unix socket\n");
      check(darwin::set_owner(sock, -1, 0, 1, false) == 0, "set_owner(nofollow) on Unix socket");
      check(darwin::set_owner(sock, -1, 0, 1, true) == 0, "set_owner(follow) on Unix socket");
      check(darwin::set_owner(sock, -1, 0, 0, false) == 0, "reset set_owner on Unix socket");
      check(darwin::set_guest_flags(sock, -1, 0x20, false) == 0, "set_guest_flags on Unix socket");
    } else if (errno == EACCES) {
      printf("skip bound Unix socket path checks (EACCES in %s)\n", dir);
    } else {
      check(false, "bind Unix socket");
    }
    close(sfd);
  }

  if (mkfifo(fifo, 0644) == 0) {
    printf("ok create FIFO\n");
    check(darwin::set_owner(fifo, -1, 0, 1, false) == 0, "set_owner on FIFO");
    check(darwin::set_guest_flags(fifo, -1, 0x20, false) == 0, "set_guest_flags on FIFO");
  } else if (errno == EACCES) {
    printf("skip FIFO checks (EACCES in %s)\n", dir);
  } else {
    check(false, "create FIFO");
  }

  check(symlink("reg", lnk) == 0, "create symlink");
  check(darwin::set_owner(lnk, -1, 0, 1, false) == 0, "set_owner(nofollow) on symlink");
  check(darwin::set_guest_flags(lnk, -1, 0x20, false) == 0, "set_guest_flags(nofollow) on symlink");

  // Error handling for missing paths and invalid descriptors is preserved.
  check(darwin::set_owner(missing, -1, 0, 1, false) == darwin::ENOENT_, "set_owner ENOENT on missing path");
  check(darwin::set_owner(nullptr, 9999, 0, 1) == darwin::EBADF_, "set_owner EBADF on bad fd");
  check(darwin::set_guest_flags(missing, -1, 0x20, false) == darwin::ENOENT_, "set_guest_flags ENOENT on missing path");

  unlink(reg);
  unlink(sock);
  unlink(fifo);
  unlink(lnk);
  rmdir(dir);

  if (failures) {
    fprintf(stderr, "xattrtest: %d failed\n", failures);
    return 1;
  }
  printf("xattrtest: all ok\n");
  return 0;
}
