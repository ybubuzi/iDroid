// SPDX-License-Identifier: GPL-3.0-or-later

// The app's end of the display link (kernel/display_link.h): the panel's pictures arrive as
// AHardwareBuffers the GPU drew into, and each becomes the buffer of a layer over the panel's
// view (a child of its surface), which SurfaceFlinger composes or scans out as it is. Nothing
// is copied: not into this process, not into a bitmap.
//
// Java (DisplayLink) says what the layer lies on and where; a thread here serves the link.
#define _GNU_SOURCE
#include <android/hardware_buffer.h>
#include <android/log.h>
#include <android/native_window_jni.h>
#include <android/surface_control.h>
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <jni.h>
#include <poll.h>
#include <pthread.h>
#include <sched.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "../../kernel/display_link.h"

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "iDroid", __VA_ARGS__)

enum { kBuffers = 16 };
struct Buffer {
  uint64_t id;
  AHardwareBuffer* buffer;
  uint32_t width, height;
};

// The layer, held by the surface it lies on and by each transaction whose end is yet to come
// (ASurfaceControl_acquire is Android 12's; this runs from 10).
struct Layer {
  ASurfaceControl* control;
  int holds;  // guarded by g_lock
};

static void layer_drop(struct Layer* layer) {  // g_lock held
  if (--layer->holds) return;
  ASurfaceControl_release(layer->control);
  free(layer);
}

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
// Guarded by g_lock.
static ANativeWindow* g_window;
static struct Layer* g_layer;
static int g_left, g_top, g_width, g_height;  // the panel's rectangle on the surface
static int g_shown = 1;                       // the panel is on
static float g_alpha = 0;                     // how much the layer shows (Java's boot animation is under it)
static int64_t g_frames;                      // frames the host has sent, all told
static int g_client = -1;                     // the host's connection
static uint32_t g_generation;                 // of g_client
static int g_on_screen;                       // a frame of this client's is the layer's buffer
static uint32_t g_on_screen_seq;
static uint32_t g_frame_width, g_frame_height;  // of the frame on the screen
static int g_size_changed;                     // the frames' size is not the one last told
static struct Buffer g_buffers[kBuffers];
static int g_started;
static float g_rate;      // the pictures a second the layer gets at most (0: not said)
static float g_rate_set;  // what the layer was last told

// The layer's frame rate goes with the next transaction where it changed (g_lock held).
// Prefer Android 12's ASurfaceTransaction_setFrameRateWithChangeStrategy so the panel holds
// iOS's rate (e.g. 120 Hz) even when the picture stands still; fall back to Android 11's call.
// The app's DisplayLink, told when the pictures' size changes (the panel lays out by it, and
// under hardware rendering its frames never reach the view's bitmap to say it themselves).
static JavaVM* g_vm;
static jclass g_display_link;
static jmethodID g_on_frame_size;

// Android ADPF (API 33+ / 35+): resolved dynamically so this library still loads on Android 10+.
typedef struct APerformanceHintManager APerformanceHintManager;
typedef struct APerformanceHintSession APerformanceHintSession;
static APerformanceHintManager* (*g_hint_mgr)(void);
static APerformanceHintSession* (*g_hint_create)(APerformanceHintManager*, const int32_t*, size_t, int64_t);
static int (*g_hint_update_target)(APerformanceHintSession*, int64_t);
static int (*g_hint_report_work)(APerformanceHintSession*, int64_t);
static int (*g_hint_notify_inc)(APerformanceHintSession*, int, int, const char*);
static APerformanceHintSession* g_hint_session;
static int64_t g_hint_target_ns = 8333333LL;  // 120 Hz default until iOS reports its rate
static int64_t g_last_boost_ns;
static int64_t g_last_frame_ns;
static int64_t g_last_gpu_scan_ns;
static cpu_set_t g_p_mask;
static int g_p_cpus;
static int g_has_p_cores;

static int64_t mono_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec;
}

static void parse_cpu_list(const char* s, cpu_set_t* out, int* count) {
  const char* p = s;
  while (*p) {
    while (*p == ' ' || *p == '\t' || *p == ',' || *p == '\n' || *p == '\r') ++p;
    if (!*p) break;
    char* end = NULL;
    long a = strtol(p, &end, 10);
    if (end == p) break;
    p = end;
    long b = a;
    if (*p == '-') {
      b = strtol(p + 1, &end, 10);
      if (end > p + 1) p = end;
    }
    for (long c = a; c <= b && c >= 0 && c < CPU_SETSIZE; ++c) {
      if (!CPU_ISSET((int)c, out)) {
        CPU_SET((int)c, out);
        ++(*count);
      }
    }
  }
}

static void detect_p_cores(void) {
  struct {
    long max_khz;
    cpu_set_t mask;
    int count;
  } pols[16];
  memset(pols, 0, sizeof pols);
  int npol = 0;
  long min_khz = 0, max_khz = 0;
  DIR* dir = opendir("/sys/devices/system/cpu/cpufreq");
  if (!dir) return;
  struct dirent* e;
  while ((e = readdir(dir)) != NULL && npol < 16) {
    if (strncmp(e->d_name, "policy", 6) != 0) continue;
    char path[320], buf[256];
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
    CPU_ZERO(&pols[npol].mask);
    pols[npol].max_khz = khz;
    parse_cpu_list(buf, &pols[npol].mask, &pols[npol].count);
    if (pols[npol].count <= 0) continue;
    if (min_khz == 0 || khz < min_khz) min_khz = khz;
    if (khz > max_khz) max_khz = khz;
    ++npol;
  }
  closedir(dir);
  if (npol < 2 || max_khz <= min_khz + min_khz / 10) return;
  CPU_ZERO(&g_p_mask);
  g_p_cpus = 0;
  for (int i = 0; i < npol; ++i) {
    if (pols[i].max_khz <= min_khz + min_khz / 20) continue;
    for (int c = 0; c < CPU_SETSIZE; ++c) {
      if (CPU_ISSET(c, &pols[i].mask) && !CPU_ISSET(c, &g_p_mask)) {
        CPU_SET(c, &g_p_mask);
        ++g_p_cpus;
      }
    }
  }
  g_has_p_cores = (g_p_cpus >= 4);
}

static void boost_gpuhost_threads(void) {
  static int last_matched = -1, last_prio = -1, last_aff = -1;
  uid_t self_uid = getuid();
  DIR* proc_dir = opendir("/proc");
  if (!proc_dir) return;
  int matched = 0, prio_ok = 0, aff_ok = 0;
  struct dirent* pe;
  while ((pe = readdir(proc_dir)) != NULL) {
    if (pe->d_name[0] < '0' || pe->d_name[0] > '9') continue;
    int pid = atoi(pe->d_name);
    if (pid <= 0) continue;
    char path[64], comm[64];
    struct stat st;
    snprintf(path, sizeof path, "/proc/%d", pid);
    if (stat(path, &st) != 0 || st.st_uid != self_uid) continue;
    snprintf(path, sizeof path, "/proc/%d/comm", pid);
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) continue;
    ssize_t n = read(fd, comm, sizeof comm - 1);
    close(fd);
    if (n <= 0) continue;
    comm[n] = '\0';
    if (strncmp(comm, "libgpuhost.so", 13) != 0) continue;

    snprintf(path, sizeof path, "/proc/%d/task", pid);
    DIR* task_dir = opendir(path);
    if (!task_dir) continue;
    struct dirent* te;
    while ((te = readdir(task_dir)) != NULL) {
      if (te->d_name[0] < '0' || te->d_name[0] > '9') continue;
      int tid = atoi(te->d_name);
      if (tid <= 0) continue;
      char tpath[64], tcomm[64];
      snprintf(tpath, sizeof tpath, "/proc/%d/task/%d/comm", pid, tid);
      int tfd = open(tpath, O_RDONLY | O_CLOEXEC);
      if (tfd < 0) continue;
      ssize_t tn = read(tfd, tcomm, sizeof tcomm - 1);
      close(tfd);
      if (tn <= 0) continue;
      tcomm[tn] = '\0';
      if (strncmp(tcomm, "reims-vgpu.comp", 15) == 0) {
        setpriority(PRIO_PROCESS, (id_t)tid, 4);
      } else if (strncmp(tcomm, "reims-vgpu.disp", 15) == 0 ||
                 strncmp(tcomm, "reims-vgpu.wind", 15) == 0 ||
                 strncmp(tcomm, "reims-vgpu.grap", 15) == 0 ||
                 strncmp(tcomm, "reims-vgpu.ctrl", 15) == 0 ||
                 strncmp(tcomm, "m2v-submit", 10) == 0 ||
                 strncmp(tcomm, "m2v-complete", 12) == 0 ||
                 strncmp(tcomm, "VsyncReceiver", 13) == 0 ||
                 strncmp(tcomm, "ImageReader", 11) == 0 ||
                 strncmp(tcomm, "libgpuhost.so", 13) == 0) {
        ++matched;
        if (setpriority(PRIO_PROCESS, (id_t)tid, -8) == 0) ++prio_ok;
        if (g_has_p_cores && sched_setaffinity((pid_t)tid, sizeof g_p_mask, &g_p_mask) == 0) ++aff_ok;
      }
    }
    closedir(task_dir);
  }
  closedir(proc_dir);
  if (matched > 0 && (matched != last_matched || prio_ok != last_prio || aff_ok != last_aff)) {
    last_matched = matched;
    last_prio = prio_ok;
    last_aff = aff_ok;
    LOGI("display link: gpuhost threads boosted: matched=%d prio_ok=%d aff_ok=%d (p_cores=%d)",
         matched, prio_ok, aff_ok, g_p_cpus);
  }
}

static void hint_init_for_tid(int32_t tid) {
  static int looked;
  if (!looked) {
    looked = 1;
    g_hint_mgr = (APerformanceHintManager* (*)(void))dlsym(RTLD_DEFAULT, "APerformanceHint_getManager");
    g_hint_create = (APerformanceHintSession* (*)(APerformanceHintManager*, const int32_t*, size_t, int64_t))
        dlsym(RTLD_DEFAULT, "APerformanceHint_createSession");
    g_hint_update_target = (int (*)(APerformanceHintSession*, int64_t))
        dlsym(RTLD_DEFAULT, "APerformanceHint_updateTargetWorkDuration");
    g_hint_report_work = (int (*)(APerformanceHintSession*, int64_t))
        dlsym(RTLD_DEFAULT, "APerformanceHint_reportActualWorkDuration");
    g_hint_notify_inc = (int (*)(APerformanceHintSession*, int, int, const char*))
        dlsym(RTLD_DEFAULT, "APerformanceHint_notifyWorkloadIncrease");
  }
  if (!g_hint_mgr || !g_hint_create || g_hint_session) return;
  APerformanceHintManager* mgr = g_hint_mgr();
  if (!mgr) return;
  int64_t target = g_rate > 10.0f ? (int64_t)(1000000000.0 / g_rate) : g_hint_target_ns;
  g_hint_target_ns = target;
  g_hint_session = g_hint_create(mgr, &tid, 1, target);
  if (g_hint_session) LOGI("display link: ADPF hint session active (target %lld ns)", (long long)target);
}

static void hint_notify_burst(const char* reason) {  // g_lock held
  if (!g_hint_session || !g_hint_notify_inc) return;
  int64_t now = mono_ns();
  if (now - g_last_boost_ns < 80000000LL) return;  // throttle to <= 12.5 Hz
  g_last_boost_ns = now;
  g_hint_notify_inc(g_hint_session, 1 /* cpu */, 1 /* gpu */, reason);
}

static void set_rate(ASurfaceTransaction* t) {
  static void (*set_strategy)(ASurfaceTransaction*, ASurfaceControl*, float, int8_t, int8_t);
  static void (*set_compat)(ASurfaceTransaction*, ASurfaceControl*, float, int8_t);
  static int looked;
  if (!looked) {
    looked = 1;
    set_strategy = (void (*)(ASurfaceTransaction*, ASurfaceControl*, float, int8_t, int8_t))
        dlsym(RTLD_DEFAULT, "ASurfaceTransaction_setFrameRateWithChangeStrategy");
    set_compat = (void (*)(ASurfaceTransaction*, ASurfaceControl*, float, int8_t))
        dlsym(RTLD_DEFAULT, "ASurfaceTransaction_setFrameRate");
  }
  if (!g_layer || g_rate == g_rate_set) return;
  if (set_strategy) {
    set_strategy(t, g_layer->control, g_rate, 0 /* ANATIVEWINDOW_FRAME_RATE_COMPATIBILITY_DEFAULT */,
                 1 /* ANATIVEWINDOW_CHANGE_FRAME_RATE_ALWAYS */);
    g_rate_set = g_rate;
  } else if (set_compat) {
    set_compat(t, g_layer->control, g_rate, 0 /* ANATIVEWINDOW_FRAME_RATE_COMPATIBILITY_DEFAULT */);
    g_rate_set = g_rate;
  }
}

static void send_released(int fd, uint32_t seq) {
  struct DisplayPacket p = {kDisplayReleased, seq, 0, 0, 0};
  send(fd, &p, sizeof p, MSG_NOSIGNAL);
}

static void send_showing(void) {  // g_lock held
  if (g_client < 0) return;
  struct DisplayPacket p = {kDisplayShowing, g_layer != NULL, 0, 0, 0};
  send(g_client, &p, sizeof p, MSG_NOSIGNAL);
}

// A transaction's end: the frame it replaced is off the screen once its release fence
// signals. The context is the frame replaced.
struct Shown {
  uint32_t generation;
  uint32_t replaced_seq;
  int replaced;
  struct Layer* layer;  // held
};

static void on_complete(void* context, ASurfaceTransactionStats* stats) {
  struct Shown* shown = context;
  int fence = ASurfaceTransactionStats_getPreviousReleaseFenceFd(stats, shown->layer->control);
  if (fence >= 0) {
    struct pollfd p = {fence, POLLIN, 0};
    poll(&p, 1, 1000);
    close(fence);
  }
  pthread_mutex_lock(&g_lock);
  if (shown->replaced && shown->generation == g_generation && g_client >= 0)
    send_released(g_client, shown->replaced_seq);
  layer_drop(shown->layer);
  pthread_mutex_unlock(&g_lock);
  free(shown);
}

// Shows or hides the layer, and how much (g_lock held, g_layer there).
static void set_shown(ASurfaceTransaction* t) {
  int visible = g_shown && g_on_screen && g_alpha > 0;
  ASurfaceTransaction_setVisibility(t, g_layer->control,
                                    visible ? ASURFACE_TRANSACTION_VISIBILITY_SHOW : ASURFACE_TRANSACTION_VISIBILITY_HIDE);
  if (visible) ASurfaceTransaction_setBufferAlpha(t, g_layer->control, g_alpha);
}

// Places the layer and shows or hides it (g_lock held). With a buffer, a frame of it.
static void apply(AHardwareBuffer* buffer, uint32_t width, uint32_t height, int fence, uint32_t seq) {
  if (!g_layer) {
    if (fence >= 0) close(fence);
    if (buffer && g_client >= 0) send_released(g_client, seq);
    return;
  }
  ASurfaceTransaction* t = ASurfaceTransaction_create();
  if (buffer) {
    ASurfaceTransaction_setBuffer(t, g_layer->control, buffer, fence);
    ASurfaceTransaction_setBufferTransparency(t, g_layer->control, ASURFACE_TRANSACTION_TRANSPARENCY_OPAQUE);
    ARect source = {0, 0, (int32_t)width, (int32_t)height};
    ARect dest = {g_left, g_top, g_left + g_width, g_top + g_height};
    if (g_width > 0 && g_height > 0)
      ASurfaceTransaction_setGeometry(t, g_layer->control, &source, &dest, ANATIVEWINDOW_TRANSFORM_IDENTITY);
    struct Shown* shown = calloc(1, sizeof *shown);
    shown->generation = g_generation;
    shown->replaced = g_on_screen;
    shown->replaced_seq = g_on_screen_seq;
    shown->layer = g_layer;
    ++g_layer->holds;
    ASurfaceTransaction_setOnComplete(t, shown, on_complete);
    g_on_screen = 1;
    g_on_screen_seq = seq;
    if (width != g_frame_width || height != g_frame_height) g_size_changed = 1;
    g_frame_width = width, g_frame_height = height;
  }
  set_shown(t);
  ASurfaceTransaction_setZOrder(t, g_layer->control, 1);
  set_rate(t);
  ASurfaceTransaction_apply(t);
  ASurfaceTransaction_delete(t);
}

static void forget_buffers(void) {
  for (int i = 0; i < kBuffers; ++i) {
    if (g_buffers[i].buffer) AHardwareBuffer_release(g_buffers[i].buffer);
    g_buffers[i].buffer = NULL;
  }
}

// The app's end of a size change: DisplayLink.onFrameSize, on a thread of its own (this one
// may not be the main one, and the panel's layout is the main one's business).
static void tell_frame_size(void) {
  JNIEnv* env = NULL;
  if (!g_vm || !g_display_link || !g_on_frame_size) return;
  if ((*g_vm)->GetEnv(g_vm, (void**)&env, JNI_VERSION_1_6) != JNI_OK) {
    if ((*g_vm)->AttachCurrentThread(g_vm, (void**)&env, NULL) != JNI_OK) return;
    (*env)->CallStaticVoidMethod(env, g_display_link, g_on_frame_size);
    (*g_vm)->DetachCurrentThread(g_vm);
    return;
  }
  (*env)->CallStaticVoidMethod(env, g_display_link, g_on_frame_size);
}

static void serve(int fd) {
  pthread_mutex_lock(&g_lock);
  g_client = fd;
  ++g_generation;
  g_on_screen = 0;
  send_showing();
  pthread_mutex_unlock(&g_lock);
  LOGI("display link: the host is here");
  boost_gpuhost_threads();
  g_last_gpu_scan_ns = mono_ns();
  for (;;) {
    struct DisplayPacket p;
    char control[CMSG_SPACE(sizeof(int) * 4)];
    struct iovec iov = {&p, sizeof p};
    struct msghdr msg = {0};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = control;
    msg.msg_controllen = sizeof control;
    ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (n < 0 && errno == EINTR) continue;
    if (n != (ssize_t)sizeof p) break;
    int fence = -1;
    for (struct cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
      int count = (int)((c->cmsg_len - CMSG_LEN(0)) / sizeof(int));
      for (int i = 0; i < count; ++i) {
        int got;
        memcpy(&got, CMSG_DATA(c) + i * sizeof(int), sizeof got);
        if (fence < 0) fence = got; else close(got);
      }
    }
    uint64_t id = (uint64_t)p.b << 32 | p.a;
    if (p.magic == kDisplayBuffer) {
      if (fence >= 0) close(fence);
      AHardwareBuffer* buffer = NULL;
      if (AHardwareBuffer_recvHandleFromUnixSocket(fd, &buffer) != 0 || !buffer) break;
      pthread_mutex_lock(&g_lock);
      int slot = -1;
      for (int i = 0; i < kBuffers; ++i)
        if (g_buffers[i].buffer && g_buffers[i].id == id) slot = i;
      for (int i = 0; slot < 0 && i < kBuffers; ++i)
        if (!g_buffers[i].buffer) slot = i;
      if (slot < 0) slot = (int)(id % kBuffers);
      if (g_buffers[slot].buffer && g_buffers[slot].id == id) {
        // The same buffer again (the host forgets what this end knows while the panel has no
        // surface): the handle held stays. Both carry the buffer's id, which SurfaceFlinger
        // caches the layer's buffers by; releasing the held one would uncache the id while the
        // new handle is sent as cached, and each frame in it would be lost ("invalid buffer id").
        AHardwareBuffer_release(buffer);
        g_buffers[slot].width = p.c, g_buffers[slot].height = p.d;
      } else {
        if (g_buffers[slot].buffer) AHardwareBuffer_release(g_buffers[slot].buffer);
        g_buffers[slot] = (struct Buffer){id, buffer, p.c, p.d};
      }
      pthread_mutex_unlock(&g_lock);
    } else if (p.magic == kDisplayFrame) {
      int64_t t0 = mono_ns();
      pthread_mutex_lock(&g_lock);
      if (g_last_frame_ns > 0 && t0 - g_last_frame_ns > 50000000LL) hint_notify_burst("idroid-frame");
      g_last_frame_ns = t0;
      struct Buffer* b = NULL;
      for (int i = 0; i < kBuffers; ++i)
        if (g_buffers[i].buffer && g_buffers[i].id == id) b = &g_buffers[i];
      int resized = 0;
      if (b) {
        ++g_frames;
        apply(b->buffer, b->width, b->height, fence, p.c);
        resized = g_size_changed;
        g_size_changed = 0;
      } else {
        if (fence >= 0) close(fence);
        send_released(fd, p.c);
      }
      if (g_hint_session && g_hint_report_work) {
        int64_t dt = mono_ns() - t0;
        if (dt > 0) g_hint_report_work(g_hint_session, dt);
      }
      pthread_mutex_unlock(&g_lock);
      if (t0 - g_last_gpu_scan_ns > 3000000000LL) {
        g_last_gpu_scan_ns = t0;
        if (g_has_p_cores) sched_setaffinity(0, sizeof g_p_mask, &g_p_mask);
        boost_gpuhost_threads();
      }
      if (resized) tell_frame_size();
    } else {
      if (fence >= 0) close(fence);
      break;
    }
  }
  pthread_mutex_lock(&g_lock);
  g_client = -1;
  ++g_generation;
  g_on_screen = 0;
  // The size stays: it is the guest's panel, which a new host draws the same, and a panel laid
  // out while no frame is coming (the app coming back to the front) reads it. The next frame is
  // news either way.
  g_size_changed = 1;
  forget_buffers();
  apply(NULL, 0, 0, -1, 0);  // the layer hides: what is under it shows
  pthread_mutex_unlock(&g_lock);
  close(fd);
  LOGI("display link: the host is gone");
}

static void* listen_main(void* arg) {
  (void)arg;
  detect_p_cores();
  setpriority(PRIO_PROCESS, 0, -8);
  if (g_has_p_cores) sched_setaffinity(0, sizeof g_p_mask, &g_p_mask);
  pthread_mutex_lock(&g_lock);
  hint_init_for_tid((int32_t)syscall(SYS_gettid));
  pthread_mutex_unlock(&g_lock);
  if (g_has_p_cores) sched_setaffinity(0, sizeof g_p_mask, &g_p_mask);
  struct sockaddr_un sa = {0};
  sa.sun_family = AF_UNIX;
  const size_t n = strlen(IDROID_DISPLAY_LINK_NAME);
  memcpy(sa.sun_path + 1, IDROID_DISPLAY_LINK_NAME, n);
  int ls = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
  if (ls < 0 || bind(ls, (struct sockaddr*)&sa, (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + n)) != 0 ||
      listen(ls, 1) != 0) {
    LOGI("display link: cannot listen: %s", strerror(errno));
    if (ls >= 0) close(ls);
    return NULL;
  }
  for (;;) {
    int fd = accept4(ls, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0) {
      if (errno == EINTR) continue;
      break;
    }
    serve(fd);
  }
  close(ls);
  return NULL;
}

// The surface the layer lies on (null: none), from the panel's view.
JNIEXPORT void JNICALL Java_dev_idroid_panel_DisplayLink_setSurface(JNIEnv* env, jclass cls, jobject surface) {
  if (g_vm == NULL) (*env)->GetJavaVM(env, &g_vm);
  if (g_display_link == NULL) g_display_link = (jclass)(*env)->NewGlobalRef(env, cls);
  if (g_on_frame_size == NULL) {
    g_on_frame_size = (*env)->GetStaticMethodID(env, cls, "onFrameSize", "()V");
    if (g_on_frame_size == NULL) (*env)->ExceptionClear(env);  // no such method: the panel stays as it is
  }
  pthread_mutex_lock(&g_lock);
  if (g_layer) layer_drop(g_layer);
  if (g_window) ANativeWindow_release(g_window);
  g_layer = NULL;
  g_window = surface ? ANativeWindow_fromSurface(env, surface) : NULL;
  ASurfaceControl* control = g_window ? ASurfaceControl_createFromWindow(g_window, "iDroid panel") : NULL;
  if (control) {
    g_layer = calloc(1, sizeof *g_layer);
    g_layer->control = control;
    g_layer->holds = 1;
  }
  g_rate_set = 0;  // a new layer has no rate yet
  // The frame that was on the old layer went with it.
  if (g_on_screen && g_client >= 0) send_released(g_client, g_on_screen_seq);
  g_on_screen = 0;
  send_showing();
  if (!g_started) {
    g_started = 1;
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &attr, listen_main, NULL);
    pthread_attr_destroy(&attr);
  }
  pthread_mutex_unlock(&g_lock);
}

// How many pictures a second the host sends at most.
JNIEXPORT void JNICALL Java_dev_idroid_panel_DisplayLink_setFrameRate(JNIEnv* env, jclass cls, jfloat hz) {
  (void)env;
  (void)cls;
  pthread_mutex_lock(&g_lock);
  g_rate = hz;
  if (hz > 10.0f) {
    g_hint_target_ns = (int64_t)(1000000000.0 / hz);
    if (g_hint_session && g_hint_update_target) g_hint_update_target(g_hint_session, g_hint_target_ns);
  }
  if (g_layer && g_rate != g_rate_set) {
    ASurfaceTransaction* t = ASurfaceTransaction_create();
    set_rate(t);
    ASurfaceTransaction_apply(t);
    ASurfaceTransaction_delete(t);
  }
  pthread_mutex_unlock(&g_lock);
}

// The panel's rectangle on the surface, in its pixels, and whether the panel is on.
JNIEXPORT void JNICALL Java_dev_idroid_panel_DisplayLink_setPanel(JNIEnv* env, jclass cls, jint left, jint top,
                                                                   jint width, jint height, jboolean on) {
  (void)env;
  (void)cls;
  pthread_mutex_lock(&g_lock);
  g_left = left, g_top = top, g_width = width, g_height = height;
  g_shown = on;
  if (g_layer) {
    ASurfaceTransaction* t = ASurfaceTransaction_create();
    if (g_on_screen && g_width > 0 && g_height > 0) {
      ARect source = {0, 0, (int32_t)g_frame_width, (int32_t)g_frame_height};
      ARect dest = {g_left, g_top, g_left + g_width, g_top + g_height};
      ASurfaceTransaction_setGeometry(t, g_layer->control, &source, &dest, ANATIVEWINDOW_TRANSFORM_IDENTITY);
    }
    set_shown(t);
    ASurfaceTransaction_apply(t);
    ASurfaceTransaction_delete(t);
  }
  pthread_mutex_unlock(&g_lock);
}

// How much the layer shows, from 0 (hidden) to 1: the panel fades in over the boot animation.
JNIEXPORT void JNICALL Java_dev_idroid_panel_DisplayLink_setAlpha(JNIEnv* env, jclass cls, jfloat alpha) {
  (void)env;
  (void)cls;
  if (alpha < 0) alpha = 0;
  if (alpha > 1) alpha = 1;
  pthread_mutex_lock(&g_lock);
  if (alpha != g_alpha) {
    g_alpha = alpha;
    if (g_layer) {
      ASurfaceTransaction* t = ASurfaceTransaction_create();
      set_shown(t);
      ASurfaceTransaction_apply(t);
      ASurfaceTransaction_delete(t);
    }
  }
  pthread_mutex_unlock(&g_lock);
}

// How many frames the host has sent: the panel tells from them when iOS's screen moves.
JNIEXPORT jlong JNICALL Java_dev_idroid_panel_DisplayLink_frameCount(JNIEnv* env, jclass cls) {
  (void)env;
  (void)cls;
  pthread_mutex_lock(&g_lock);
  int64_t n = g_frames;
  pthread_mutex_unlock(&g_lock);
  return n;
}

// The size of the picture the host's frames carry, as the last one said it, in one read: width
// in the high half, height in the low, and 0 where none has come. Under hardware rendering no
// frame reaches PanelView's bitmap, so this is what its layout reads the panel's shape from.
JNIEXPORT jlong JNICALL Java_dev_idroid_panel_DisplayLink_frameSizeNative(JNIEnv* env, jclass cls) {
  (void)env;
  (void)cls;
  pthread_mutex_lock(&g_lock);
  jlong size = (jlong)g_frame_width << 32 | (jlong)g_frame_height;
  pthread_mutex_unlock(&g_lock);
  return size;
}

// Signals an imminent CPU+GPU workload burst (e.g. touch start) via ADPF.
JNIEXPORT void JNICALL Java_dev_idroid_panel_DisplayLink_hintBoost(JNIEnv* env, jclass cls) {
  (void)env;
  (void)cls;
  pthread_mutex_lock(&g_lock);
  hint_notify_burst("idroid-touch");
  pthread_mutex_unlock(&g_lock);
}
