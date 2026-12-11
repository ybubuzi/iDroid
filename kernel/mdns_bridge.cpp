// SPDX-License-Identifier: GPL-3.0-or-later

#include "mdns_bridge.h"

#include <arpa/inet.h>
#include <fcntl.h>
#include <netinet/in.h>
#include <pthread.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cerrno>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <vector>

#include "log.h"
#include "signals.h"

namespace idroid::trap {
int resolve_android_dns(const char* host, int linux_family, uint8_t* out, int max_addrs);
}

namespace idroid::mdns {

const char* g_socket_path = nullptr;

namespace {

std::mutex g_fd_lock;
int g_listener = -1;
std::atomic<int> g_log_hits{0};

// Apple dnssd_ipc.h opcodes & constants (all wire integers are big-endian).
enum : uint32_t {
  kIpcVersion = 1,
  kIpcFlagNoReply = 1u << 0,
  kIpcFlagNoErrSd = 1u << 2,
};

enum : uint32_t {
  kReqConnection = 1,
  kReqQuery = 8,
  kReqGetProperty = 13,
  kReqAddrInfo = 15,
  kReqRelease = 18,
  kReqConnectionDelegate = 19,
  kReqCancel = 63,
};

enum : uint32_t {
  kReplyQuery = 68,
  kReplyAddrInfo = 72,
};

enum : uint32_t {
  kFlagMoreComing = 0x1,
  kFlagAdd = 0x2,
};

enum : int32_t {
  kErrNoError = 0,
  kErrUnsupported = -65544,
  kErrNoSuchRecord = -65554,
};

struct __attribute__((packed)) IpcHdr {
  uint32_t version;
  uint32_t datalen;
  uint32_t ipc_flags;
  uint32_t op;
  uint8_t client_ctx[8];
  uint32_t reg_index;
};
static_assert(sizeof(IpcHdr) == 28);

bool write_all(int fd, const void* buf, size_t n) {
  const auto* p = static_cast<const uint8_t*>(buf);
  size_t sent = 0;
  while (sent < n) {
    ssize_t r = send(fd, p + sent, n - sent, MSG_NOSIGNAL);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    sent += static_cast<size_t>(r);
  }
  return true;
}

bool recv_all_rights(int fd, uint8_t* dst, size_t n, int* out_fd) {
  size_t got = 0;
  while (got < n) {
    iovec iov{dst + got, n - got};
    char cbuf[CMSG_SPACE(4 * sizeof(int))]{};
    msghdr msg{};
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cbuf;
    msg.msg_controllen = sizeof cbuf;
    ssize_t r = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    if (r == 0) return false;
    got += static_cast<size_t>(r);
    for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
      if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
      size_t count = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
      const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
      for (size_t i = 0; i < count; ++i) {
        if (*out_fd < 0) *out_fd = fds[i];
        else close(fds[i]);
      }
    }
  }
  return true;
}

void put_u16(std::vector<uint8_t>& out, uint16_t v) {
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(v & 0xff));
}

void put_u32(std::vector<uint8_t>& out, uint32_t v) {
  out.push_back(static_cast<uint8_t>((v >> 24) & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 16) & 0xff));
  out.push_back(static_cast<uint8_t>((v >> 8) & 0xff));
  out.push_back(static_cast<uint8_t>(v & 0xff));
}

bool get_u32(const uint8_t** p, const uint8_t* end, uint32_t* out) {
  if (*p + 4 > end) return false;
  uint32_t v;
  memcpy(&v, *p, 4);
  *p += 4;
  *out = ntohl(v);
  return true;
}

bool get_u16(const uint8_t** p, const uint8_t* end, uint16_t* out) {
  if (*p + 2 > end) return false;
  uint16_t v;
  memcpy(&v, *p, 2);
  *p += 2;
  *out = ntohs(v);
  return true;
}

bool get_cstr(const uint8_t** p, const uint8_t* end, std::string* out) {
  const uint8_t* cur = *p;
  while (cur < end && *cur != 0) ++cur;
  if (cur >= end) return false;
  out->assign(reinterpret_cast<const char*>(*p), static_cast<size_t>(cur - *p));
  *p = cur + 1;
  return true;
}

bool send_reply_record(int fd, uint32_t op, const uint8_t ctx[8], uint32_t reg_idx_be,
                       uint32_t cb_flags, uint32_t cb_ifindex, int32_t cb_err,
                       const std::string& host, uint16_t rrtype, uint16_t rrclass,
                       const void* rdata, uint16_t rdlen, uint32_t ttl) {
  std::vector<uint8_t> payload;
  payload.reserve(32 + host.size() + rdlen);
  put_u32(payload, cb_flags);
  put_u32(payload, cb_ifindex);
  put_u32(payload, static_cast<uint32_t>(cb_err));
  payload.insert(payload.end(), host.begin(), host.end());
  payload.push_back(0);
  put_u16(payload, rrtype);
  put_u16(payload, rrclass);
  put_u16(payload, rdlen);
  if (rdlen && rdata) {
    const auto* rp = static_cast<const uint8_t*>(rdata);
    payload.insert(payload.end(), rp, rp + rdlen);
  }
  put_u32(payload, ttl);

  IpcHdr hdr{};
  hdr.version = htonl(kIpcVersion);
  hdr.datalen = htonl(static_cast<uint32_t>(payload.size()));
  hdr.ipc_flags = 0;
  hdr.op = htonl(op);
  memcpy(hdr.client_ctx, ctx, 8);
  hdr.reg_index = reg_idx_be;

  std::vector<uint8_t> frame(sizeof hdr + payload.size());
  memcpy(frame.data(), &hdr, sizeof hdr);
  memcpy(frame.data() + sizeof hdr, payload.data(), payload.size());
  return write_all(fd, frame.data(), frame.size());
}

void resolve_names(const std::string& raw_host, bool want_v4, bool want_v6,
                   std::vector<std::array<uint8_t, 4>>& v4s,
                   std::vector<std::array<uint8_t, 16>>& v6s, bool* is_local) {
  std::string h = raw_host;
  while (!h.empty() && h.back() == '.') h.pop_back();
  *is_local = false;
  if (h.empty()) return;

  if (strcasecmp(h.c_str(), "localhost") == 0) {
    *is_local = true;
    if (want_v4) v4s.push_back({127, 0, 0, 1});
    if (want_v6) {
      std::array<uint8_t, 16> lo6{};
      lo6[15] = 1;
      v6s.push_back(lo6);
    }
    return;
  }

  in_addr lit4{};
  if (inet_pton(AF_INET, h.c_str(), &lit4) == 1) {
    if (want_v4) {
      std::array<uint8_t, 4> a{};
      memcpy(a.data(), &lit4, 4);
      v4s.push_back(a);
      *is_local = (a[0] == 127);
    }
    return;
  }
  in6_addr lit6{};
  if (inet_pton(AF_INET6, h.c_str(), &lit6) == 1) {
    if (want_v6) {
      std::array<uint8_t, 16> a{};
      memcpy(a.data(), &lit6, 16);
      v6s.push_back(a);
      *is_local = IN6_IS_ADDR_LOOPBACK(&lit6);
    }
    return;
  }

  if (want_v4) {
    uint8_t buf[16 * 4];
    int n = trap::resolve_android_dns(h.c_str(), AF_INET, buf, 16);
    for (int i = 0; i < n; ++i) {
      std::array<uint8_t, 4> a{};
      memcpy(a.data(), buf + i * 4, 4);
      v4s.push_back(a);
    }
  }
  if (want_v6) {
    uint8_t buf[16 * 16];
    int n = trap::resolve_android_dns(h.c_str(), AF_INET6, buf, 16);
    for (int i = 0; i < n; ++i) {
      std::array<uint8_t, 16> a{};
      memcpy(a.data(), buf + i * 16, 16);
      v6s.push_back(a);
    }
  }
}

void handle_addrinfo(int fd, const IpcHdr& req, const uint8_t* data, size_t len) {
  const uint8_t* p = data;
  const uint8_t* end = data + len;
  uint32_t flags = 0, ifindex = 0, proto = 0;
  std::string host;
  if (!get_u32(&p, end, &flags) || !get_u32(&p, end, &ifindex) ||
      !get_u32(&p, end, &proto) || !get_cstr(&p, end, &host)) {
    return;
  }
  (void)flags;
  bool want_v4 = (proto == 0) || ((proto & 1u) != 0);
  bool want_v6 = (proto == 0) || ((proto & 2u) != 0);
  std::vector<std::array<uint8_t, 4>> v4s;
  std::vector<std::array<uint8_t, 16>> v6s;
  bool is_local = false;
  resolve_names(host, want_v4, want_v6, v4s, v6s, &is_local);

  if (g_log_hits.fetch_add(1, std::memory_order_relaxed) < 16) {
    logf("ikernel: mdns addrinfo host=\"%s\" proto=%u -> v4=%zu v6=%zu",
         host.c_str(), proto, v4s.size(), v6s.size());
  }

  struct Frame {
    int32_t err;
    uint16_t rrtype;
    std::vector<uint8_t> rdata;
    uint32_t ttl;
  };
  std::vector<Frame> frames;
  for (const auto& a : v4s) {
    frames.push_back({kErrNoError, 1, std::vector<uint8_t>(a.begin(), a.end()), 60});
  }
  if (want_v4 && v4s.empty()) {
    frames.push_back({kErrNoSuchRecord, 1, {}, 0});
  }
  for (const auto& a : v6s) {
    frames.push_back({kErrNoError, 28, std::vector<uint8_t>(a.begin(), a.end()), 60});
  }
  if (want_v6 && v6s.empty()) {
    frames.push_back({kErrNoSuchRecord, 28, {}, 0});
  }

  uint32_t out_if = ifindex ? ifindex : (is_local ? 1u : 4u);
  for (size_t i = 0; i < frames.size(); ++i) {
    uint32_t cb_flags = kFlagAdd | ((i + 1 < frames.size()) ? kFlagMoreComing : 0u);
    const auto& fr = frames[i];
    if (!send_reply_record(fd, kReplyAddrInfo, req.client_ctx, req.reg_index, cb_flags, out_if,
                           fr.err, host, fr.rrtype, 1, fr.rdata.data(),
                           static_cast<uint16_t>(fr.rdata.size()), fr.ttl)) {
      break;
    }
  }
}

void handle_query(int fd, const IpcHdr& req, const uint8_t* data, size_t len) {
  const uint8_t* p = data;
  const uint8_t* end = data + len;
  uint32_t flags = 0, ifindex = 0;
  std::string name;
  uint16_t rrtype = 0, rrclass = 1;
  if (!get_u32(&p, end, &flags) || !get_u32(&p, end, &ifindex) ||
      !get_cstr(&p, end, &name) || !get_u16(&p, end, &rrtype) || !get_u16(&p, end, &rrclass)) {
    return;
  }
  (void)flags;
  std::vector<std::array<uint8_t, 4>> v4s;
  std::vector<std::array<uint8_t, 16>> v6s;
  bool is_local = false;
  if (rrtype == 1) resolve_names(name, true, false, v4s, v6s, &is_local);
  else if (rrtype == 28) resolve_names(name, false, true, v4s, v6s, &is_local);

  uint32_t out_if = ifindex ? ifindex : (is_local ? 1u : 4u);
  if (rrtype == 1 && !v4s.empty()) {
    for (size_t i = 0; i < v4s.size(); ++i) {
      uint32_t cb_flags = kFlagAdd | ((i + 1 < v4s.size()) ? kFlagMoreComing : 0u);
      send_reply_record(fd, kReplyQuery, req.client_ctx, req.reg_index, cb_flags, out_if,
                        kErrNoError, name, rrtype, rrclass, v4s[i].data(), 4, 60);
    }
  } else if (rrtype == 28 && !v6s.empty()) {
    for (size_t i = 0; i < v6s.size(); ++i) {
      uint32_t cb_flags = kFlagAdd | ((i + 1 < v6s.size()) ? kFlagMoreComing : 0u);
      send_reply_record(fd, kReplyQuery, req.client_ctx, req.reg_index, cb_flags, out_if,
                        kErrNoError, name, rrtype, rrclass, v6s[i].data(), 16, 60);
    }
  } else {
    send_reply_record(fd, kReplyQuery, req.client_ctx, req.reg_index, kFlagAdd, out_if,
                      kErrNoSuchRecord, name, rrtype, rrclass, nullptr, 0, 0);
  }
}

void* client_main(void* arg) {
  int fd = static_cast<int>(reinterpret_cast<intptr_t>(arg));
  while (true) {
    IpcHdr req{};
    int errsd = -1;
    if (!recv_all_rights(fd, reinterpret_cast<uint8_t*>(&req), sizeof req, &errsd)) {
      if (errsd >= 0) close(errsd);
      break;
    }
    uint32_t ver = ntohl(req.version);
    uint32_t datalen = ntohl(req.datalen);
    uint32_t ipc_flags = ntohl(req.ipc_flags);
    uint32_t op = ntohl(req.op);
    if (ver != kIpcVersion || datalen > 65536) {
      if (errsd >= 0) close(errsd);
      break;
    }
    std::vector<uint8_t> payload(datalen);
    if (datalen > 0 && !recv_all_rights(fd, payload.data(), datalen, &errsd)) {
      if (errsd >= 0) close(errsd);
      break;
    }

    auto ack = [&](int32_t code) {
      if (op == kReqCancel || (ipc_flags & kIpcFlagNoReply) || (ipc_flags & kIpcFlagNoErrSd)) {
        if (errsd >= 0) close(errsd);
        return true;
      }
      int target = errsd >= 0 ? errsd : fd;
      uint32_t be = htonl(static_cast<uint32_t>(code));
      bool ok = write_all(target, &be, 4);
      if (errsd >= 0) close(errsd);
      return ok;
    };

    if (op == kReqCancel) {
      if (errsd >= 0) close(errsd);
      continue;
    }
    if (op == kReqRelease) {
      if (errsd >= 0) close(errsd);
      break;
    }
    if (op == kReqConnection || op == kReqConnectionDelegate) {
      if (!ack(kErrNoError)) break;
      continue;
    }
    if (op == kReqGetProperty) {
      if (!ack(kErrNoError)) break;
      uint32_t resp[2] = {htonl(4u), htonl(0x0147a120u)};  // size=4, version=21471520
      write_all(fd, resp, sizeof resp);
      continue;
    }
    if (op == kReqAddrInfo) {
      if (!ack(kErrNoError)) break;
      handle_addrinfo(fd, req, payload.data(), payload.size());
      continue;
    }
    if (op == kReqQuery) {
      if (!ack(kErrNoError)) break;
      handle_query(fd, req, payload.data(), payload.size());
      continue;
    }

    ack(kErrUnsupported);
  }
  close(fd);
  return nullptr;
}

void* listen_main(void*) {
  int ls = -1;
  {
    std::lock_guard<std::mutex> hold(g_fd_lock);
    ls = g_listener;
  }
  while (ls >= 0) {
    int cfd = accept4(ls, nullptr, nullptr, SOCK_CLOEXEC);
    if (cfd < 0) {
      if (errno == EINTR) continue;
      break;
    }
    pthread_t t;
    pthread_attr_t attr;
    pthread_attr_init(&attr);
    pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
    if (create_host_thread(&t, &attr, client_main, reinterpret_cast<void*>(static_cast<intptr_t>(cfd))) != 0) {
      close(cfd);
    }
    pthread_attr_destroy(&attr);
  }
  return nullptr;
}

}  // namespace

bool start(const char* path) {
  if (!path || !*path) return false;
  sockaddr_un addr{};
  addr.sun_family = AF_UNIX;
  if (strlen(path) >= sizeof addr.sun_path) {
    logf("ikernel: mdns bridge: socket path too long");
    return false;
  }
  strcpy(addr.sun_path, path);

  char lock_path[sizeof addr.sun_path + 8];
  snprintf(lock_path, sizeof lock_path, "%s.lock", path);
  int lock = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
  if (lock >= 0) flock(lock, LOCK_EX);

  unlink(path);
  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  bool ok = fd >= 0 && bind(fd, reinterpret_cast<sockaddr*>(&addr), sizeof addr) == 0 &&
            listen(fd, 64) == 0;
  int saved = errno;
  if (ok) chmod(path, 0666);
  if (lock >= 0) close(lock);

  if (!ok) {
    logf("ikernel: mdns bridge: cannot listen on %s: errno %d", path, saved);
    if (fd >= 0) close(fd);
    return false;
  }

  {
    std::lock_guard<std::mutex> hold(g_fd_lock);
    g_listener = fd;
  }
  pthread_t t;
  pthread_attr_t attr;
  pthread_attr_init(&attr);
  pthread_attr_setdetachstate(&attr, PTHREAD_CREATE_DETACHED);
  int err = create_host_thread(&t, &attr, listen_main, nullptr);
  pthread_attr_destroy(&attr);
  if (err != 0) {
    logf("ikernel: mdns bridge: cannot start thread: errno %d", err);
    std::lock_guard<std::mutex> hold(g_fd_lock);
    close(fd);
    g_listener = -1;
    unlink(path);
    return false;
  }
  logf("ikernel: mdns bridge listening on %s", path);
  return true;
}

void before_fork() { g_fd_lock.lock(); }

void after_fork(bool child) {
  if (child && g_listener >= 0) {
    close(g_listener);
    g_listener = -1;
  }
  g_fd_lock.unlock();
}

}  // namespace idroid::mdns
