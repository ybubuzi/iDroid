// SPDX-License-Identifier: GPL-3.0-or-later

// The GPU's clock, raised when a finger comes down (GpuWarm.java). An idle Adreno runs at its
// lowest clock (160 to 222 MHz on an Adreno 830), and its governor raises it only after it has
// seen the GPU busy for a while: a quarter of a second, longer than the first frames of an
// app's opening or closing, which then take 50 to 120 ms each, where the same frames take 8 ms
// at the clock that follows. A tap's animation starts when the finger lifts, a swipe's once it
// has moved: 100 ms or more after it came down. That while, this thread keeps the GPU busy
// with a context of its own at low priority, in short batches, one always queued behind the
// other: the governor has the clock at its top (1200 MHz) about 100 ms after the touch, and
// iOS's frames go first. Opening Settings on an S25 Ultra, 6 to 10 of its first frames took
// over 33 ms (up to 92); with this, none or one (up to 35). Batches each waited for before the
// next, the GPU idle between them, did not raise the clock at all.
#include <EGL/egl.h>
#include <EGL/eglext.h>
#include <GLES3/gl3.h>
#include <android/log.h>
#include <jni.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#define LOGI(...) __android_log_print(ANDROID_LOG_INFO, "iDroid", __VA_ARGS__)

#ifndef EGL_CONTEXT_PRIORITY_LEVEL_IMG
#define EGL_CONTEXT_PRIORITY_LEVEL_IMG 0x3100
#define EGL_CONTEXT_PRIORITY_LOW_IMG 0x3103
#endif

enum {
  kWarmMs = 300,    // from a finger's coming down: past the start of what it starts
  kBatchUs = 2000,  // the GPU's time a batch aims at: what one of iOS's frames may wait
  kTarget = 1024,   // the side of the square drawn into
};

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_wake = PTHREAD_COND_INITIALIZER;
static int64_t g_until_ns;  // guarded by g_lock: warm until then
static bool g_started, g_broken;

static int64_t now_ns(void) {
  struct timespec ts;
  clock_gettime(CLOCK_MONOTONIC, &ts);
  return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static const char* kVertex =
    "#version 300 es\n"
    "void main() {\n"
    "  vec2 p = vec2(float((gl_VertexID & 1) << 2) - 1.0, float((gl_VertexID & 2) << 1) - 1.0);\n"
    "  gl_Position = vec4(p, 0.0, 1.0);\n"
    "}\n";
// Work for the shader cores that nothing can skip: each pixel's value depends on every step.
static const char* kFragment =
    "#version 300 es\n"
    "precision highp float;\n"
    "uniform int steps;\n"
    "out vec4 color;\n"
    "void main() {\n"
    "  vec2 v = gl_FragCoord.xy * 0.001;\n"
    "  for (int i = 0; i < steps; ++i) v = vec2(sin(v.x * 1.3 + v.y), cos(v.y * 0.7 - v.x));\n"
    "  color = vec4(v, 0.0, 1.0);\n"
    "}\n";

static GLuint shader(GLenum type, const char* source) {
  GLuint s = glCreateShader(type);
  glShaderSource(s, 1, &source, NULL);
  glCompileShader(s);
  GLint ok = 0;
  glGetShaderiv(s, GL_COMPILE_STATUS, &ok);
  return ok ? s : 0;
}

// A context of its own, current on this thread, drawing into a texture: false where there is none.
static bool setup(GLint* steps_at) {
  EGLDisplay d = eglGetDisplay(EGL_DEFAULT_DISPLAY);
  if (d == EGL_NO_DISPLAY || !eglInitialize(d, NULL, NULL)) return false;
  const EGLint attrs[] = {EGL_RENDERABLE_TYPE, EGL_OPENGL_ES3_BIT, EGL_SURFACE_TYPE, EGL_PBUFFER_BIT,
                          EGL_RED_SIZE, 8, EGL_GREEN_SIZE, 8, EGL_BLUE_SIZE, 8, EGL_NONE};
  EGLConfig config;
  EGLint n = 0;
  if (!eglChooseConfig(d, attrs, &config, 1, &n) || n < 1) return false;
  const char* ext = eglQueryString(d, EGL_EXTENSIONS);
  const bool priority = ext && strstr(ext, "EGL_IMG_context_priority");
  const EGLint low[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_CONTEXT_PRIORITY_LEVEL_IMG, EGL_CONTEXT_PRIORITY_LOW_IMG,
                        EGL_NONE};
  const EGLint plain[] = {EGL_CONTEXT_CLIENT_VERSION, 3, EGL_NONE};
  EGLContext c = eglCreateContext(d, config, EGL_NO_CONTEXT, priority ? low : plain);
  const EGLint size[] = {EGL_WIDTH, 1, EGL_HEIGHT, 1, EGL_NONE};
  EGLSurface s = c != EGL_NO_CONTEXT ? eglCreatePbufferSurface(d, config, size) : EGL_NO_SURFACE;
  if (s == EGL_NO_SURFACE || !eglMakeCurrent(d, s, s, c)) return false;

  GLuint texture, fbo;
  glGenTextures(1, &texture);
  glBindTexture(GL_TEXTURE_2D, texture);
  glTexStorage2D(GL_TEXTURE_2D, 1, GL_RGBA8, kTarget, kTarget);
  glGenFramebuffers(1, &fbo);
  glBindFramebuffer(GL_FRAMEBUFFER, fbo);
  glFramebufferTexture2D(GL_FRAMEBUFFER, GL_COLOR_ATTACHMENT0, GL_TEXTURE_2D, texture, 0);
  GLuint vs = shader(GL_VERTEX_SHADER, kVertex), fs = shader(GL_FRAGMENT_SHADER, kFragment);
  if (!vs || !fs) return false;
  GLuint program = glCreateProgram();
  glAttachShader(program, vs);
  glAttachShader(program, fs);
  glLinkProgram(program);
  GLint ok = 0;
  glGetProgramiv(program, GL_LINK_STATUS, &ok);
  if (!ok) return false;
  glUseProgram(program);
  glViewport(0, 0, kTarget, kTarget);
  *steps_at = glGetUniformLocation(program, "steps");
  LOGI("GPU warm-up on a touch: ready (%s priority)", priority ? "low" : "normal");
  return true;
}

static void* run(void* unused) {
  (void)unused;
  GLint steps_at = -1;
  if (!setup(&steps_at)) {
    LOGI("GPU warm-up on a touch: no GLES context, none");
    pthread_mutex_lock(&g_lock);
    g_broken = true;
    pthread_mutex_unlock(&g_lock);
    return NULL;
  }
  // A batch's steps, kept near kBatchUs of the GPU's time as the clock changes under it:
  // the time between two batches' ends, the next one queued behind each, so that the GPU
  // never waits for this thread and the governor sees it busy throughout.
  int steps = 16;
  GLsync queued = 0;
  int64_t last_end = 0;
  for (;;) {
    pthread_mutex_lock(&g_lock);
    if (now_ns() >= g_until_ns) {
      pthread_mutex_unlock(&g_lock);
      if (queued) {
        glClientWaitSync(queued, GL_SYNC_FLUSH_COMMANDS_BIT, 100000000);
        glDeleteSync(queued);
        queued = 0;
      }
      last_end = 0;
      pthread_mutex_lock(&g_lock);
      while (now_ns() >= g_until_ns) pthread_cond_wait(&g_wake, &g_lock);
    }
    pthread_mutex_unlock(&g_lock);
    glUniform1i(steps_at, steps);
    glDrawArrays(GL_TRIANGLES, 0, 3);
    GLsync done = glFenceSync(GL_SYNC_GPU_COMMANDS_COMPLETE, 0);
    glFlush();
    if (queued) {
      glClientWaitSync(queued, GL_SYNC_FLUSH_COMMANDS_BIT, 100000000);
      glDeleteSync(queued);
      const int64_t end = now_ns();
      if (last_end) {
        const int64_t took_us = (end - last_end) / 1000;
        if (took_us < kBatchUs * 3 / 4 && steps < 65536) steps = steps * 5 / 4 + 1;
        else if (took_us > kBatchUs * 3 / 2 && steps > 4) steps = steps * 3 / 4;
      }
      last_end = end;
    }
    queued = done;
  }
  return NULL;
}

JNIEXPORT void JNICALL Java_dev_idroid_panel_GpuWarm_touch0(JNIEnv* env, jclass cls) {
  (void)env, (void)cls;
  pthread_mutex_lock(&g_lock);
  if (!g_broken) {
    g_until_ns = now_ns() + (int64_t)kWarmMs * 1000000;
    if (!g_started) {
      pthread_t t;
      g_started = pthread_create(&t, NULL, run, NULL) == 0;
      if (g_started) pthread_detach(t);
    }
    pthread_cond_signal(&g_wake);
  }
  pthread_mutex_unlock(&g_lock);
}
