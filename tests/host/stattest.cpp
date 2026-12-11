// SPDX-License-Identifier: GPL-3.0-or-later

// Host test of stat_from_linux (built for Android, run on the device): a device node's
// st_rdev is Darwin's dev_t, the major in the top 8 bits and the minor in the low 24
// (XNU's major()/minor()), not the number Linux's dev_t packs; a file without a device
// has none.
//   scripts/test-host.sh
#include <cstdarg>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

#include "../../kernel/darwin.h"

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
  abort();
}
}  // namespace idroid

using namespace idroid;

static int failures;

static void same(const char* what, long long got, long long want) {
  if (got != want) {
    fprintf(stderr, "FAIL %s: %lld, want %lld\n", what, got, want);
    ++failures;
  } else {
    printf("ok %s: %lld\n", what, got);
  }
}

// Darwin's dev_t from Linux's: the major in the top 8 bits, the minor in the low 24.
static long long darwin_dev(dev_t linux_dev) {
  return static_cast<long long>((major(linux_dev) << 24) | minor(linux_dev));
}

int main() {
  darwin::stat64_ out{};
  struct stat st{};

  // /dev/null on Linux is 1:3. Darwin says 0x01000003 for it.
  st.st_rdev = makedev(1, 3);
  darwin::stat_from_linux(st, &out);
  same("st_rdev 1:3", out.rdev, 0x01000003);

  // The minor's high bits are Linux's bits 20..31, not beside its low 8: 5:0x12345.
  st.st_rdev = makedev(5, 0x12345);
  darwin::stat_from_linux(st, &out);
  same("st_rdev 5:0x12345", out.rdev, 0x05012345);

  // The host's own /dev/null, as the guest reads it.
  if (stat("/dev/null", &st) == 0) {
    darwin::stat_from_linux(st, &out);
    same("/dev/null st_rdev", out.rdev, darwin_dev(st.st_rdev));
  } else {
    perror("stat /dev/null");
    ++failures;
  }

  // A regular file has no device number: 0 stays 0.
  const char* tmp = getenv("TMPDIR");
  if (!tmp || !*tmp) tmp = access("/data/local/tmp", W_OK) == 0 ? "/data/local/tmp" : "/tmp";
  char p[256];
  snprintf(p, sizeof p, "%s/stattest.XXXXXX", tmp);
  int fd = mkstemp(p);
  if (fd < 0) {
    perror("mkstemp");
    return 2;
  }
  if (fstat(fd, &st) != 0) {
    perror("fstat");
    return 2;
  }
  darwin::stat_from_linux(st, &out);
  same("a file's st_rdev", out.rdev, 0);
  close(fd);
  unlink(p);

  if (failures) {
    fprintf(stderr, "%d failures\n", failures);
    return 1;
  }
  printf("done\n");
  return 0;
}
