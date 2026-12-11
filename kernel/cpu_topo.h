// SPDX-License-Identifier: GPL-3.0-or-later

// Host big.LITTLE CPU topology detection and Darwin QoS -> Linux nice/affinity mapping.
// Initialized once in main() before launchd forks so all guest processes inherit the
// parsed cluster masks without re-reading sysfs.
#pragma once

#include <dirent.h>
#include <sched.h>
#include <sys/resource.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace idroid::cpu_topo {

struct Info {
  int total = 1;
  int p_cpus = 1;
  int e_cpus = 0;
  bool heterogeneous = false;
  cpu_set_t all_mask;
  cpu_set_t p_mask;
  cpu_set_t e_mask;
};

inline Info g_info;
inline bool g_initialized = false;

inline void parse_cpu_list(const char* s, cpu_set_t* out, int* count) {
  const char* p = s;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r') ++p;
    if (!*p) break;
    char* end = nullptr;
    long a = strtol(p, &end, 10);
    if (end == p) break;
    p = end;
    long b = a;
    if (*p == '-') {
      b = strtol(p + 1, &end, 10);
      if (end > p + 1) p = end;
    }
    for (long c = a; c <= b && c >= 0 && c < CPU_SETSIZE; ++c) {
      if (!CPU_ISSET(static_cast<int>(c), out)) {
        CPU_SET(static_cast<int>(c), out);
        ++(*count);
      }
    }
  }
}

inline void init() {
  if (g_initialized) return;
  g_initialized = true;

  int ncpu = static_cast<int>(sysconf(_SC_NPROCESSORS_CONF));
  if (ncpu < 1) ncpu = 1;
  if (ncpu > CPU_SETSIZE) ncpu = CPU_SETSIZE;

  g_info.total = ncpu;
  g_info.p_cpus = ncpu;
  g_info.e_cpus = 0;
  g_info.heterogeneous = false;
  CPU_ZERO(&g_info.all_mask);
  CPU_ZERO(&g_info.p_mask);
  CPU_ZERO(&g_info.e_mask);
  for (int i = 0; i < ncpu; ++i) CPU_SET(i, &g_info.all_mask);

  // Read cpufreq policy max frequencies to distinguish efficiency vs performance clusters.
  struct Policy {
    long max_khz;
    cpu_set_t mask;
    int count;
  };
  Policy policies[16]{};
  int npol = 0;
  long min_khz = 0, max_khz = 0;

  DIR* dir = opendir("/sys/devices/system/cpu/cpufreq");
  if (!dir) return;
  while (dirent* e = readdir(dir)) {
    if (strncmp(e->d_name, "policy", 6) != 0 || npol >= 16) continue;
    char path[256], buf[256];
    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpufreq/%s/cpuinfo_max_freq", e->d_name);
    FILE* f = fopen(path, "r");
    if (!f) continue;
    long khz = 0;
    if (fscanf(f, "%ld", &khz) != 1) khz = 0;
    fclose(f);
    if (khz <= 0) continue;

    snprintf(path, sizeof path, "/sys/devices/system/cpu/cpufreq/%s/related_cpus", e->d_name);
    f = fopen(path, "r");
    if (!f) continue;
    size_t n = fread(buf, 1, sizeof buf - 1, f);
    fclose(f);
    buf[n] = '\0';

    Policy& pol = policies[npol];
    pol.max_khz = khz;
    CPU_ZERO(&pol.mask);
    pol.count = 0;
    parse_cpu_list(buf, &pol.mask, &pol.count);
    if (pol.count <= 0) continue;
    if (min_khz == 0 || khz < min_khz) min_khz = khz;
    if (khz > max_khz) max_khz = khz;
    ++npol;
  }
  closedir(dir);

  // Need at least two distinct frequency clusters (at least 10% apart).
  if (npol < 2 || max_khz <= min_khz + min_khz / 10) return;

  int pc = 0, ec = 0;
  for (int i = 0; i < npol; ++i) {
    // Lowest-frequency cluster(s) are efficiency cores; all faster clusters are performance cores.
    bool is_e = (policies[i].max_khz <= min_khz + min_khz / 20);
    for (int c = 0; c < ncpu; ++c) {
      if (!CPU_ISSET(c, &policies[i].mask)) continue;
      if (is_e) {
        CPU_SET(c, &g_info.e_mask);
        ++ec;
      } else {
        CPU_SET(c, &g_info.p_mask);
        ++pc;
      }
    }
  }
  if (pc > 0 && ec > 0) {
    g_info.p_cpus = pc;
    g_info.e_cpus = ec;
    g_info.heterogeneous = true;
  }
}

inline const Info& info() {
  if (!g_initialized) init();
  return g_info;
}

// Maps Darwin QoS class (1=maintenance, 2=background, 3=utility, 4=legacy/default,
// 5=user-initiated, 6=user-interactive) to Linux nice + optional big/LITTLE affinity.
inline int8_t tier_for_qos(uint32_t qos) {
  if (qos >= 6) return 3;   // USER_INTERACTIVE -> nice -8, P-cores
  if (qos == 5) return 2;   // USER_INITIATED -> nice -4, all cores
  if (qos == 4) return 1;   // LEGACY / DEFAULT -> nice 0, all cores
  if (qos == 3) return 0;   // UTILITY -> nice +6, all cores
  return -1;                // BACKGROUND (2) / MAINTENANCE (1) -> nice +15, E-cores
}

inline void apply_tier(int8_t tier) {
  int nice_val = 0;
  switch (tier) {
    case 3:  nice_val = -8; break;
    case 2:  nice_val = -4; break;
    case 1:  nice_val = 0;  break;
    case 0:  nice_val = 6;  break;
    default: nice_val = 15; break;
  }
  setpriority(PRIO_PROCESS, 0, nice_val);

  const Info& t = info();
  if (!t.heterogeneous) return;
  if (tier <= -1 && t.e_cpus >= 2) {
    // Keep background/maintenance iOS daemons on efficiency cores.
    sched_setaffinity(0, sizeof t.e_mask, &t.e_mask);
  } else if (tier >= 3 && t.p_cpus >= 4) {
    // Keep interactive UI/compositor threads off LITTLE cores when enough P-cores exist.
    sched_setaffinity(0, sizeof t.p_mask, &t.p_mask);
  } else {
    sched_setaffinity(0, sizeof t.all_mask, &t.all_mask);
  }
}

inline void apply_qos(uint32_t qos, int8_t* last_tier = nullptr) {
  if (qos == 0) return;
  int8_t tier = tier_for_qos(qos);
  if (last_tier) {
    if (*last_tier == tier) return;
    *last_tier = tier;
  }
  apply_tier(tier);
}

inline uint32_t qos_from_pthread_priority(uint64_t pp) {
  uint32_t bits = static_cast<uint32_t>((pp >> 8) & 0x3fff);
  return bits ? static_cast<uint32_t>(__builtin_ctz(bits)) + 1 : 0;
}

}  // namespace idroid::cpu_topo
