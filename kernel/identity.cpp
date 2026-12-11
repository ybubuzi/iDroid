// SPDX-License-Identifier: GPL-3.0-or-later

#include "identity.h"

#include <fcntl.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>

#include "path.h"

namespace idroid::identity {
namespace {

Identity g_id;
bool g_loaded = false;

void set(char* dst, size_t cap, const char* v) { snprintf(dst, cap, "%s", v); }

void apply(const char* k, const char* v) {
  if (!*v) return;
  if (!strcmp(k, "machine")) set(g_id.machine, sizeof g_id.machine, v);
  else if (!strcmp(k, "board")) set(g_id.board, sizeof g_id.board, v);
  else if (!strcmp(k, "target_type")) set(g_id.target_type, sizeof g_id.target_type, v);
  else if (!strcmp(k, "hostname")) set(g_id.hostname, sizeof g_id.hostname, v);
  else if (!strcmp(k, "os_build")) set(g_id.os_build, sizeof g_id.os_build, v);
  else if (!strcmp(k, "os_version")) set(g_id.os_version, sizeof g_id.os_version, v);
  else if (!strcmp(k, "kern_version")) set(g_id.kern_version, sizeof g_id.kern_version, v);
  else if (!strcmp(k, "panel_width")) g_id.panel_width = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "panel_height")) g_id.panel_height = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "panel_ppi")) g_id.panel_ppi = static_cast<uint32_t>(atoi(v));
  else if (!strcmp(k, "display_scale")) g_id.display_scale = static_cast<uint32_t>(atoi(v));
}

}  // namespace

const Identity& get() {
  if (g_loaded) return g_id;
  g_loaded = true;
  char hp[path::kMax];
  if (path::resolve("/System/Library/Caches/idroid/identity", true, hp) != 0) return g_id;
  int fd = open(hp, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return g_id;
  char buf[2048];
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return g_id;
  buf[n] = 0;
  for (char* line = buf; line && *line;) {
    char* nl = strchr(line, '\n');
    if (nl) *nl = 0;
    if (char* eq = strchr(line, '=')) {
      *eq = 0;
      apply(line, eq + 1);
    }
    line = nl ? nl + 1 : nullptr;
  }
  if (!g_id.panel_width || !g_id.panel_height || !g_id.panel_ppi) {
    Identity phone;
    g_id.panel_width = phone.panel_width, g_id.panel_height = phone.panel_height, g_id.panel_ppi = phone.panel_ppi;
  }
  return g_id;
}

bool phone() { return strncmp(get().machine, "iPhone", 6) == 0; }

}  // namespace idroid::identity
