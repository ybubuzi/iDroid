// SPDX-License-Identifier: GPL-3.0-or-later

// Darwin Internet sockets and Network.framework's network path queries.
#include <arpa/inet.h>
#include <ctype.h>
#include <fcntl.h>
#include <net/if.h>
#include <netinet/tcp.h>
#include <sys/eventfd.h>
#include <sys/ioctl.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "darwin.h"
#include "gen/trap_names.inc"
#include "kevent.h"
#include "log.h"
#include "mdns_bridge.h"
#include "memobj.h"
#include "path.h"
#include "trap.h"
#include "vm.h"
#include "wifi.h"

namespace idroid { extern char g_exe_path[1024]; }

namespace idroid::trap {
uint32_t probe_host_ipv4_addr();
namespace {
using namespace idroid::gen;
namespace d = idroid::darwin;

template <typename T>
T* gp(uint64_t addr) { return reinterpret_cast<T*>(addr); }
Sys host(long r) { return r < 0 ? Sys::fail(d::err(errno)) : Sys::ok(static_cast<uint64_t>(r)); }

constexpr uint32_t kInterfaceIndex = 4;
constexpr int kIpOutIf = 0x25e0;

#ifndef SO_COOKIE
#define SO_COOKIE 57
#endif

// Tracks inert PF_SYSTEM control socketpairs so blocking sends cannot hang if their
// unread peer buffer fills.
constexpr int kInertBits = 1024;
std::atomic<uint64_t> g_inert_ctl[kInertBits / 64];

std::mutex g_so_err_lock;
std::unordered_map<uint64_t, int> g_saved_so_error;  // key: SO_COOKIE (fallback: fd | (1ULL << 63))

uint64_t so_err_key(int fd) {
  if (fd < 0) return 0;
  uint64_t cookie = 0;
  socklen_t len = sizeof cookie;
  if (getsockopt(fd, SOL_SOCKET, SO_COOKIE, &cookie, &len) == 0 && cookie != 0) return cookie;
  return (uint64_t{1} << 63) | static_cast<uint32_t>(fd);
}

int peek_or_save_so_error(int fd) {
  int err = 0;
  socklen_t elen = sizeof err;
  int darwin_err = (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) == 0 && err) ? d::err(err) : 0;
  uint64_t key = so_err_key(fd);
  std::lock_guard<std::mutex> hold(g_so_err_lock);
  auto it = g_saved_so_error.find(key);
  if (it != g_saved_so_error.end() && it->second != 0) {
    if (darwin_err != 0) it->second = darwin_err;
    return it->second;
  }
  if (darwin_err != 0 && key != 0) {
    if (g_saved_so_error.size() >= 4096) g_saved_so_error.clear();
    g_saved_so_error[key] = darwin_err;
  }
  return darwin_err;
}

int pop_saved_so_error(int fd) {
  uint64_t key = so_err_key(fd);
  {
    std::lock_guard<std::mutex> hold(g_so_err_lock);
    auto it = g_saved_so_error.find(key);
    if (it != g_saved_so_error.end()) {
      int v = it->second;
      g_saved_so_error.erase(it);
      if (v != 0) return v;
    }
  }
  int value = 0;
  socklen_t len = sizeof value;
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &value, &len) < 0) return -1;
  return value ? d::err(value) : 0;
}

void set_inert_ctl(int fd, bool v) {
  if (fd < 0 || fd >= kInertBits) return;
  uint64_t bit = 1ull << (fd & 63);
  if (v) g_inert_ctl[fd >> 6].fetch_or(bit, std::memory_order_relaxed);
  else g_inert_ctl[fd >> 6].fetch_and(~bit, std::memory_order_relaxed);
}

bool is_inert_ctl(int fd) {
  return fd >= 0 && fd < kInertBits &&
         (g_inert_ctl[fd >> 6].load(std::memory_order_relaxed) & (1ull << (fd & 63))) != 0;
}

// Local datagram sockets. Darwin puts a datagram straight into its receiver's buffer: where
// that is full, the send fails at once with ENOBUFS, blocking socket or not (the datagram is
// dropped); Linux's blocks. launchd logs into the syslog socket it holds for logd before
// logd runs: on Linux it would wait there for ever. Asked of the socket itself, as a
// descriptor can be duplicated, passed or replaced in ways a table here would miss.
bool local_dgram(int fd) {
  int v = 0;
  socklen_t n = sizeof v;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &v, &n) != 0 || v != AF_UNIX) return false;
  n = sizeof v;
  return getsockopt(fd, SOL_SOCKET, SO_TYPE, &v, &n) == 0 && v == SOCK_DGRAM;
}

// A send's result: a full local datagram receiver is ENOBUFS (local_dgram()).
Sys sent(bool dgram, long r) {
  if (r < 0 && errno == EAGAIN && dgram) return Sys::fail(d::err(ENOBUFS));
  return host(r);
}

bool fill_random(uint8_t* dst, size_t n) {
  uint8_t tmp[16];
  if (n > sizeof tmp) return false;
  size_t got = 0;
  while (got < n) {
    ssize_t r = getrandom(tmp + got, n - got, 0);
    if (r < 0) {
      if (errno == EINTR) continue;
      return false;
    }
    got += static_cast<size_t>(r);
  }
  memcpy(dst, tmp, n);
  return true;
}

// Darwin's sockaddr_un: length and family bytes, then a path of up to 104 bytes.
constexpr uint32_t kDarwinUnixPath = 104;
constexpr uint32_t kDarwinUnixSize = 2 + kDarwinUnixPath;
// The largest address a guest buffer receives (sockaddr_un; sockaddr_in6 is 28 bytes).
constexpr uint32_t kAddressMax = kDarwinUnixSize;

// IPv4 and IPv6 have the same layout after Darwin's length and family bytes. A local
// (AF_UNIX) address names a guest path, which is the host path under the root.
struct Address {
  sockaddr_storage storage{};
  socklen_t len = sizeof storage;
  int dir = -1;  // a local address's directory, where its host path is too long (read_local)

  Address() = default;
  Address(const Address&) = delete;
  Address& operator=(const Address&) = delete;
  ~Address() {
    if (dir >= 0) close(dir);
  }

  sockaddr* ptr() { return reinterpret_cast<sockaddr*>(&storage); }

  // for_bind: the address a socket is bound to (a last symbolic link is not followed).
  int read(uint64_t addr, uint32_t size, bool for_bind = false) {
    if (size < 2) return d::EINVAL_;
    if (!vm::range_in_guest(addr, size)) return d::EFAULT_;
    auto* src = gp<uint8_t>(addr);
    if (src[1] == 1) return read_local(reinterpret_cast<const char*>(src + 2), size - 2, for_bind);
    int family = src[1] == 2 ? AF_INET : src[1] == 30 ? AF_INET6 : AF_UNSPEC;
    if (!family) return d::EAFNOSUPPORT_;
    len = family == AF_INET ? sizeof(sockaddr_in) : sizeof(sockaddr_in6);
    if (size < len) return d::EINVAL_;
    memcpy(&storage, src, len);
    storage.ss_family = family;
    return 0;
  }

  // The guest path, resolved inside the root (symbolic links included; unlike other paths,
  // never to one of the host's device nodes): connect and send follow a last link to the
  // socket, bind does not, as Darwin's. Where the host path does not fit Linux's sun_path
  // (108 bytes, of which the root takes its share), the address names the socket through
  // its directory, held open while the address lives: /proc/self/fd/N/name.
  int read_local(const char* guest, uint32_t room, bool for_bind) {
    auto& un = reinterpret_cast<sockaddr_un&>(storage);
    un.sun_family = AF_UNIX;
    room = std::min(room, kDarwinUnixPath);
    size_t n = strnlen(guest, room);
    if (n == 0) {  // unnamed
      len = offsetof(sockaddr_un, sun_path);
      return 0;
    }
    char name[kDarwinUnixPath + 1];
    memcpy(name, guest, n);
    name[n] = 0;
    std::string host;
    if (!for_bind && mdns::g_socket_path &&
        (!strcmp(name, "/var/run/mDNSResponder") || !strcmp(name, "/private/var/run/mDNSResponder"))) {
      host = mdns::g_socket_path;
    } else {
      char ignored[path::kMax], resolved[path::kMax];
      if (int e = path::resolve(name, !for_bind, ignored, resolved)) return e;
      if (!for_bind && mdns::g_socket_path &&
          (!strcmp(resolved, "/private/var/run/mDNSResponder") || !strcmp(resolved, "/var/run/mDNSResponder"))) {
        host = mdns::g_socket_path;
      } else {
        host.assign(path::root(), path::root_len());
        host += resolved;
      }
    }
    if (host.size() < sizeof un.sun_path) {
      memcpy(un.sun_path, host.c_str(), host.size() + 1);
      len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + host.size() + 1);
      return 0;
    }
    size_t slash = host.rfind('/');
    std::string parent = host.substr(0, slash ? slash : 1);
    dir = open(parent.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (dir < 0) return d::err(errno);
    int m = snprintf(un.sun_path, sizeof un.sun_path, "/proc/self/fd/%d/%s", dir,
                     host.c_str() + slash + 1);
    if (m < 0 || static_cast<size_t>(m) >= sizeof un.sun_path) return d::ENAMETOOLONG_;
    len = static_cast<socklen_t>(offsetof(sockaddr_un, sun_path) + m + 1);
    return 0;
  }

  void write(void* dst, uint32_t* size) {
    if (storage.ss_family == AF_UNIX) return write_local(dst, size);
    if (storage.ss_family != AF_INET && storage.ss_family != AF_INET6) {
      *size = 0;
      return;
    }
    uint8_t family = storage.ss_family == AF_INET ? 2 : 30;
    auto* bytes = reinterpret_cast<uint8_t*>(&storage);
    bytes[0] = len;
    bytes[1] = family;
    memcpy(dst, bytes, std::min(*size, len));
    *size = len;
  }

  // The guest's name for a host path under the root; outside it, unnamed, or named through
  // its directory (read_local), no path.
  void write_local(void* dst, uint32_t* size) {
    const auto& un = reinterpret_cast<const sockaddr_un&>(storage);
    uint8_t out[kDarwinUnixSize] = {};
    uint32_t n = 2;
    size_t have = len > offsetof(sockaddr_un, sun_path) ? len - offsetof(sockaddr_un, sun_path) : 0;
    std::string_view host(un.sun_path, strnlen(un.sun_path, have));
    std::string_view root(path::root(), path::root_len());
    if (!host.empty() && host.starts_with(root) &&
        (host.size() == root.size() || host[root.size()] == '/')) {
      std::string_view guest = host.substr(root.size());
      if (guest.empty()) guest = "/";
      if (guest.size() < kDarwinUnixPath) {
        memcpy(out + 2, guest.data(), guest.size());
        n = static_cast<uint32_t>(2 + guest.size() + 1);
      }
    }
    out[0] = static_cast<uint8_t>(n);
    out[1] = 1;
    memcpy(dst, out, std::min(*size, n));
    *size = n;
  }
};

int message_flags(uint32_t flags) {
  return ((flags & 2) ? MSG_PEEK : 0) | ((flags & 0x40) ? MSG_WAITALL : 0) |
         ((flags & 0x80) ? MSG_DONTWAIT : 0);
}

// Control messages: Darwin's header is 32-bit length, level, type (data at 12, each
// message 4-byte aligned); Linux's has a size_t length (data at 16, 8-byte aligned). Of
// them only descriptors (SOL_SOCKET 0xffff, SCM_RIGHTS 1) pass, as host descriptors are
// the guest's.
constexpr int kDarwinSolSocket = 0xffff;
constexpr uint32_t kDarwinCmsgHeader = 12;
constexpr uint32_t kMaxPassedFds = 253;  // Linux's SCM_MAX_FD
constexpr uint32_t darwin_cmsg_align(uint32_t n) { return (n + 3) & ~3u; }

// The guest's control messages as Linux's, into `out` (room for kMaxPassedFds). Returns
// 0 or a Darwin errno.
int control_to_host(uint64_t addr, uint32_t len, std::vector<uint8_t>& out) {
  if (!vm::range_in_guest(addr, len)) return d::EFAULT_;
  const uint8_t* p = gp<uint8_t>(addr);
  std::vector<int> fds;
  fds.reserve(kMaxPassedFds);
  for (uint32_t at = 0; at + kDarwinCmsgHeader <= len;) {
    uint32_t clen;
    int32_t level, type;
    memcpy(&clen, p + at, 4);
    memcpy(&level, p + at + 4, 4);
    memcpy(&type, p + at + 8, 4);
    if (clen < kDarwinCmsgHeader || clen > len - at) return d::EINVAL_;
    if (level != kDarwinSolSocket || type != SCM_RIGHTS) return d::ENOTSUP_;
    uint32_t count = (clen - kDarwinCmsgHeader) / 4;
    if (count > kMaxPassedFds - fds.size()) return d::EINVAL_;
    for (uint32_t i = 0; i < count; ++i) {
      int fd;
      memcpy(&fd, p + at + kDarwinCmsgHeader + 4 * i, 4);
      fds.push_back(fd);
    }
    at += darwin_cmsg_align(clen);
  }
  if (fds.empty()) return 0;
  out.assign(CMSG_SPACE(fds.size() * sizeof(int)), 0);
  auto* c = reinterpret_cast<cmsghdr*>(out.data());
  c->cmsg_len = CMSG_LEN(fds.size() * sizeof(int));
  c->cmsg_level = SOL_SOCKET;
  c->cmsg_type = SCM_RIGHTS;
  memcpy(CMSG_DATA(c), fds.data(), fds.size() * sizeof(int));
  return 0;
}

// Linux's received control messages into the guest's buffer as Darwin's; descriptors
// that do not fit are closed and the message marked truncated. Returns the bytes written.
uint32_t control_to_guest(msghdr& msg, uint8_t* dst, uint32_t room, bool* truncated) {
  uint32_t at = 0;
  for (cmsghdr* c = CMSG_FIRSTHDR(&msg); c; c = CMSG_NXTHDR(&msg, c)) {
    if (c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_RIGHTS) continue;
    size_t n = (c->cmsg_len - CMSG_LEN(0)) / sizeof(int);
    const int* fds = reinterpret_cast<const int*>(CMSG_DATA(c));
    size_t fit = room >= at + kDarwinCmsgHeader ? (room - at - kDarwinCmsgHeader) / 4 : 0;
    fit = std::min(fit, n);
    for (size_t i = fit; i < n; ++i) close(fds[i]);
    if (fit < n) *truncated = true;
    if (!fit) continue;
    uint32_t clen = static_cast<uint32_t>(kDarwinCmsgHeader + fit * 4);
    int32_t level = kDarwinSolSocket, type = SCM_RIGHTS;
    memcpy(dst + at, &clen, 4);
    memcpy(dst + at + 4, &level, 4);
    memcpy(dst + at + 8, &type, 4);
    memcpy(dst + at + kDarwinCmsgHeader, fds, fit * 4);
    for (size_t i = 0; i < fit; ++i) set_inert_ctl(fds[i], false);
    at = std::min(room, darwin_cmsg_align(clen) + at);
  }
  if (msg.msg_flags & MSG_CTRUNC) *truncated = true;
  return at;
}

// Darwin's msghdr has 32-bit vector and control lengths. The iovec array
// itself has the native arm64 layout.
Sys socket_message(int fd, uint64_t addr, int flags, bool receive) {
  struct Header {
    uint64_t name;
    uint32_t name_len;
    iovec* iov;
    int32_t count;
    uint64_t control;
    uint32_t control_len, flags;
  };
  if (!vm::range_in_guest(addr, sizeof(Header))) return Sys::fail(d::EFAULT_);
  auto& h = *gp<Header>(addr);
  if (h.count < 0 || h.count > 1024) return Sys::fail(d::EINVAL_);
  if (h.count > 0) {
    uint64_t iov_addr = reinterpret_cast<uint64_t>(h.iov);
    if (!vm::range_in_guest(iov_addr, static_cast<uint64_t>(h.count) * sizeof(iovec)))
      return Sys::fail(d::EFAULT_);
    for (int32_t i = 0; i < h.count; ++i) {
      uint64_t base = reinterpret_cast<uint64_t>(h.iov[i].iov_base);
      if (h.iov[i].iov_len && !vm::range_in_guest(base, h.iov[i].iov_len))
        return Sys::fail(d::EFAULT_);
    }
  }
  msghdr msg{};
  msg.msg_iov = h.iov;
  msg.msg_iovlen = h.count;
  Address peer;
  if (h.name) {
    if (receive) {
      if (!vm::range_in_guest(h.name, std::min(h.name_len, kAddressMax))) return Sys::fail(d::EFAULT_);
    } else if (int e = peer.read(h.name, h.name_len)) {
      return Sys::fail(e);
    }
    msg.msg_name = peer.ptr();
    msg.msg_namelen = peer.len;
  }
  std::vector<uint8_t> control;
  if (!receive) {
    if (h.control && h.control_len) {
      if (int e = control_to_host(h.control, h.control_len, control)) return Sys::fail(e);
      msg.msg_control = control.empty() ? nullptr : control.data();
      msg.msg_controllen = control.size();
    }
    bool dgram = local_dgram(fd);
    int sflags = flags | MSG_NOSIGNAL | (is_inert_ctl(fd) || dgram ? MSG_DONTWAIT : 0);
    return sent(dgram, sendmsg(fd, &msg, sflags));
  }
  uint32_t control_room = h.control ? h.control_len : 0;
  if (control_room) {
    if (!vm::range_in_guest(h.control, control_room)) return Sys::fail(d::EFAULT_);
    uint32_t fds = std::min(kMaxPassedFds, control_room / 4);
    control.assign(CMSG_SPACE(fds * sizeof(int)), 0);
    msg.msg_control = control.data();
    msg.msg_controllen = control.size();
  }
  ssize_t r = recvmsg(fd, &msg, flags);
  if (r < 0 && errno == EFAULT) {
    bool prepared = false;
    for (int32_t i = 0; i < h.count; ++i) {
      if (h.iov[i].iov_len &&
          memobj::prepare_write(reinterpret_cast<uint64_t>(h.iov[i].iov_base), h.iov[i].iov_len))
        prepared = true;
    }
    if (prepared) r = recvmsg(fd, &msg, flags);
  }
  if (r < 0) return Sys::fail(d::err(errno));
  if (h.name) {
    peer.len = msg.msg_namelen;
    peer.write(gp<void>(h.name), &h.name_len);
  }
  bool truncated = false;
  h.control_len = control_room ? control_to_guest(msg, gp<uint8_t>(h.control), control_room, &truncated) : 0;
  h.flags = ((msg.msg_flags & MSG_OOB) ? 0x1u : 0u) |
            ((msg.msg_flags & MSG_EOR) ? 0x8u : 0u) |
            ((msg.msg_flags & MSG_TRUNC) ? 0x10u : 0u) |
            (truncated ? 0x20u : 0u);
  return Sys::ok(r);
}

Sys open_socket(int domain, int type, int protocol) {
  if (domain == 2 || domain == 30) {
    if ((type != SOCK_STREAM && type != SOCK_DGRAM) ||
        (protocol && protocol != IPPROTO_TCP && protocol != IPPROTO_UDP))
      return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(domain == 2 ? AF_INET : AF_INET6, type, protocol);
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  // Local sockets: their addresses are paths under the root (Address).
  if (domain == 1) {
    if (type != SOCK_STREAM && type != SOCK_DGRAM && type != SOCK_SEQPACKET)
      return Sys::fail(d::err(EPROTOTYPE));
    if (protocol) return Sys::fail(d::EPROTONOSUPPORT_);
    int fd = socket(AF_UNIX, type, 0);
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  // PF_SYSTEM SYSPROTO_EVENT: backed by a datagram socketpair so wifid and configd
  // receive Darwin 802.11 and data-link kernel events via kqueue/recv.
  if (domain == 32 && protocol == 1) {
    int fd = wifi::open_kev_socket();
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  // PF_ROUTE (AF_ROUTE): loopback-echoing routing socket for configd / mDNSResponder.
  if (domain == 17) {
    int fd = wifi::open_route_socket();
    if (fd >= 0) set_inert_ctl(fd, false);
    return host(fd);
  }
  if (domain == 32 && protocol == 2) {
    // Keep the other end of the inert kernel control socket outside the guest's fd range.
    int pair[2];
    if (socketpair(AF_UNIX, SOCK_DGRAM | SOCK_CLOEXEC, 0, pair)) return Sys::fail(d::err(errno));
    int keep = fcntl(pair[1], F_DUPFD_CLOEXEC, 900);
    close(pair[1]);
    if (keep < 0) { close(pair[0]); return Sys::fail(d::EMFILE_); }
    set_inert_ctl(pair[0], true);
    return Sys::ok(pair[0]);
  }
  ILOG(kMissing, "socket domain %d type %d protocol %d (%s)", domain, type, protocol, g_exe_path);
  return Sys::fail(d::EAFNOSUPPORT_);
}

// Whether a connection's peer is this device itself: 127.0.0.0/8, ::1, or the former mapped
// into IPv6.
bool loopback(const sockaddr_storage& ss) {
  if (ss.ss_family == AF_INET)
    return (ntohl(reinterpret_cast<const sockaddr_in&>(ss).sin_addr.s_addr) >> 24) == 127;
  if (ss.ss_family == AF_INET6) {
    const in6_addr& a6 = reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr;
    return IN6_IS_ADDR_LOOPBACK(&a6) || (IN6_IS_ADDR_V4MAPPED(&a6) && a6.s6_addr[12] == 127);
  }
  return true;  // not an Internet socket: nothing arrives from outside
}

// Listening sockets take connections from inside the device only. The firmware's launchd
// listens for lockdownd (62078) and remote pairing on every interface; on the Android device
// that would put them on its Wi-Fi. Bound to the loopback interface where the host allows it
// (unprivileged since Linux 5.7), so that nothing from outside is even queued; accept_socket
// turns away what arrives where it does not.
Sys listen_socket(int fd, int backlog) {
  int domain = 0;
  socklen_t len = sizeof domain;
  if (!getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &len) && (domain == AF_INET || domain == AF_INET6) &&
      setsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, "lo", 3) != 0)
    ILOG(kMissing, "listen fd %d: not bound to the loopback interface (%s)", fd, strerror(errno));
  Sys res = host(listen(fd, backlog));
  if (!res.err) kevent::socket_listening(fd);
  return res;
}

// (fd, sockaddr* peer, socklen_t* len)
Sys accept_socket(int fd, uint64_t dst, uint64_t len) {
  if (dst && (!vm::range_in_guest(len, 4) || !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), kAddressMax))))
    return Sys::fail(d::EFAULT_);
  Address peer;
  int conn = accept(fd, peer.ptr(), &peer.len);
  if (conn < 0) return Sys::fail(d::err(errno));
  // Through the loopback interface everything is the device's own, whatever address it used.
  char dev[16] = {};
  socklen_t dev_len = sizeof dev;
  bool local = !getsockopt(fd, SOL_SOCKET, SO_BINDTODEVICE, dev, &dev_len) && !strcmp(dev, "lo");
  if (!local && !loopback(peer.storage)) {
    close(conn);
    return Sys::fail(d::err(ECONNABORTED));
  }
  set_inert_ctl(conn, false);
  {
    int cdom = 0, ctype = 0;
    socklen_t clen = sizeof cdom;
    if (getsockopt(conn, SOL_SOCKET, SO_DOMAIN, &cdom, &clen) == 0 &&
        (cdom == AF_INET || cdom == AF_INET6) &&
        (clen = sizeof ctype, getsockopt(conn, SOL_SOCKET, SO_TYPE, &ctype, &clen) == 0) &&
        ctype == SOCK_STREAM) {
      kevent::socket_connecting(conn);
    }
  }
  // Darwin's new socket has the listener's O_NONBLOCK; Linux's starts without.
  int flags = fcntl(fd, F_GETFL);
  if (flags >= 0 && (flags & O_NONBLOCK)) fcntl(conn, F_SETFL, fcntl(conn, F_GETFL) | O_NONBLOCK);
  if (dst) peer.write(gp<void>(dst), gp<uint32_t>(len));
  return Sys::ok(static_cast<uint64_t>(conn));
}

Sys connect_socket(int fd, Address& dst) {
  Sys result = host(connect(fd, dst.ptr(), dst.len));
  if (!result.err || result.err == d::EINPROGRESS_) kevent::socket_connecting(fd);
  return result;
}

Sys advisory_option(const uint64_t* a, bool get) {
  if (!get) {
    if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (a[3] && a[4]) {
    if (!vm::range_in_guest(a[4], sizeof(uint32_t))) return Sys::fail(d::EFAULT_);
    uint32_t n = std::min(*gp<uint32_t>(a[4]), 4096u);
    if (n && !vm::range_in_guest(a[3], n)) return Sys::fail(d::EFAULT_);
    if (n) {
      memobj::prepare_write(a[3], n);
      memset(gp<void>(a[3]), 0, n);
    }
  }
  return Sys::ok();
}

#ifndef TCP_NOTSENT_LOWAT
#define TCP_NOTSENT_LOWAT 25
#endif

uint8_t darwin_tcp_state(uint8_t linux_state) {
  switch (linux_state) {
    case TCP_ESTABLISHED: return 4;
    case TCP_SYN_SENT: return 2;
    case TCP_SYN_RECV: return 3;
    case TCP_FIN_WAIT1: return 6;
    case TCP_FIN_WAIT2: return 9;
    case TCP_TIME_WAIT: return 10;
    case TCP_CLOSE: return 0;
    case TCP_CLOSE_WAIT: return 5;
    case TCP_LAST_ACK: return 8;
    case TCP_LISTEN: return 1;
    case TCP_CLOSING: return 7;
    default: return 0;
  }
}

uint32_t segs_to_bytes(uint32_t segs, uint32_t mss) {
  uint64_t bytes = static_cast<uint64_t>(segs) * (mss ? mss : 1460u);
  return static_cast<uint32_t>(std::min<uint64_t>(0xffffffffu, bytes));
}

// Darwin IPPROTO_TCP TCP_CONNECTION_INFO (0x106, XNU bsd/netinet/tcp.h struct tcp_connection_info, 112B).
Sys tcp_connection_info(int fd, const uint64_t* a) {
  if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
  auto* len = gp<socklen_t>(a[4]);
  if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
  struct tcp_info ti{};
  socklen_t tilen = sizeof ti;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tilen) < 0) return Sys::fail(d::err(errno));
  struct DarwinTcpConnectionInfo {
    uint8_t tcpi_state;
    uint8_t tcpi_wscale;  // snd_wscale:4 | rcv_wscale:4
    uint8_t pad1;
    uint8_t tcpi_options;
    uint32_t tcpi_flags;
    uint32_t tcpi_rto;
    uint32_t tcpi_maxseg;
    uint32_t tcpi_snd_ssthresh;
    uint32_t tcpi_snd_cwnd;
    uint32_t tcpi_snd_wnd;
    uint32_t tcpi_snd_sbbytes;
    uint32_t tcpi_rcv_wnd;
    uint32_t tcpi_rttcur;
    uint32_t tcpi_srtt;
    uint32_t tcpi_rttvar;
    uint32_t tcpi_tfo_bits;
    uint64_t tcpi_txpackets;
    uint64_t tcpi_txbytes;
    uint64_t tcpi_txretransmitbytes;
    uint64_t tcpi_rxpackets;
    uint64_t tcpi_rxbytes;
    uint64_t tcpi_rxoutoforderbytes;
    uint64_t tcpi_txretransmitpackets;
  } info{};
  static_assert(sizeof(DarwinTcpConnectionInfo) == 112);
  static_assert(offsetof(DarwinTcpConnectionInfo, tcpi_txpackets) == 56);
  static_assert(offsetof(DarwinTcpConnectionInfo, tcpi_rxpackets) == 80);

  info.tcpi_state = darwin_tcp_state(ti.tcpi_state);
  info.tcpi_wscale = static_cast<uint8_t>((ti.tcpi_snd_wscale & 0x0f) | ((ti.tcpi_rcv_wscale & 0x0f) << 4));
  info.tcpi_rto = ti.tcpi_rto / 1000;
  info.tcpi_maxseg = ti.tcpi_snd_mss;
  info.tcpi_snd_ssthresh = segs_to_bytes(ti.tcpi_snd_ssthresh, ti.tcpi_snd_mss);
  info.tcpi_snd_cwnd = segs_to_bytes(ti.tcpi_snd_cwnd, ti.tcpi_snd_mss);
  info.tcpi_rttcur = ti.tcpi_rtt / 1000;
  info.tcpi_srtt = ti.tcpi_rtt / 1000;
  info.tcpi_rttvar = ti.tcpi_rttvar / 1000;
  if constexpr (requires { ti.tcpi_segs_out; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_segs_out) + sizeof(ti.tcpi_segs_out))
      info.tcpi_txpackets = ti.tcpi_segs_out;
  }
  if constexpr (requires { ti.tcpi_segs_in; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_segs_in) + sizeof(ti.tcpi_segs_in))
      info.tcpi_rxpackets = ti.tcpi_segs_in;
  }
  if constexpr (requires { ti.tcpi_bytes_sent; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_bytes_sent) + sizeof(ti.tcpi_bytes_sent))
      info.tcpi_txbytes = ti.tcpi_bytes_sent;
  }
  if constexpr (requires { ti.tcpi_bytes_received; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_bytes_received) + sizeof(ti.tcpi_bytes_received))
      info.tcpi_rxbytes = ti.tcpi_bytes_received;
  }
  if constexpr (requires { ti.tcpi_total_retrans; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_total_retrans) + sizeof(ti.tcpi_total_retrans))
      info.tcpi_txretransmitpackets = ti.tcpi_total_retrans;
  }
  socklen_t n = std::min<socklen_t>(*len, sizeof info);
  if (n) {
    memobj::prepare_write(a[3], n);
    memcpy(gp<void>(a[3]), &info, n);
  }
  memobj::prepare_write(a[4], sizeof *len);
  *len = n;
  return Sys::ok();
}

// Darwin IPPROTO_TCP TCP_INFO (0x200, XNU bsd/netinet/tcp_private.h struct tcp_info, #pragma pack(4)).
Sys tcp_info_option(int fd, const uint64_t* a) {
  if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
  auto* len = gp<socklen_t>(a[4]);
  if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
  struct tcp_info ti{};
  socklen_t tilen = sizeof ti;
  if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &tilen) < 0) return Sys::fail(d::err(errno));
  #pragma pack(push, 4)
  struct DarwinTcpInfo {
    uint8_t tcpi_state;
    uint8_t tcpi_options;
    uint8_t tcpi_snd_wscale;
    uint8_t tcpi_rcv_wscale;
    uint32_t tcpi_flags;
    uint32_t tcpi_rto;
    uint32_t tcpi_snd_mss;
    uint32_t tcpi_rcv_mss;
    uint32_t tcpi_rttcur;
    uint32_t tcpi_srtt;
    uint32_t tcpi_rttvar;
    uint32_t tcpi_rttbest;
    uint32_t tcpi_snd_ssthresh;
    uint32_t tcpi_snd_cwnd;
    uint32_t tcpi_rcv_space;
    uint32_t tcpi_snd_wnd;
    uint32_t tcpi_snd_nxt;
    uint32_t tcpi_rcv_nxt;
    int32_t tcpi_last_outif;
    uint32_t tcpi_snd_sbbytes;
    uint64_t tcpi_txpackets;
    uint64_t tcpi_txbytes;
    uint64_t tcpi_txretransmitbytes;
    uint64_t tcpi_txunacked;
    uint64_t tcpi_rxpackets;
    uint64_t tcpi_rxbytes;
    uint64_t tcpi_rxduplicatebytes;
    uint64_t tcpi_rxoutoforderbytes;
    uint64_t tcpi_snd_bw;
    uint8_t tcpi_synrexmits;
    uint8_t tcpi_unused1;
    uint16_t tcpi_unused2;
    uint64_t tcpi_cell_rxpackets;
    uint64_t tcpi_cell_rxbytes;
    uint64_t tcpi_cell_txpackets;
    uint64_t tcpi_cell_txbytes;
    uint64_t tcpi_wifi_rxpackets;
    uint64_t tcpi_wifi_rxbytes;
    uint64_t tcpi_wifi_txpackets;
    uint64_t tcpi_wifi_txbytes;
    uint64_t tcpi_wired_rxpackets;
    uint64_t tcpi_wired_rxbytes;
    uint64_t tcpi_wired_txpackets;
    uint64_t tcpi_wired_txbytes;
    uint32_t tcpi_connstatus;
    uint16_t tcpi_tfo_bits;
    uint16_t tcpi_ecn_if_bits;
    uint32_t tcpi_ecn_recv_ce;
    uint32_t tcpi_ecn_recv_cwr;
    uint32_t tcpi_rcvoopack;
    uint32_t tcpi_pawsdrop;
    uint32_t tcpi_sack_recovery_episode;
    uint32_t tcpi_reordered_pkts;
    uint32_t tcpi_dsack_sent;
    uint32_t tcpi_dsack_recvd;
    uint32_t tcpi_flowhash;
    uint64_t tcpi_txretransmitpackets;
    uint32_t tcpi_rcv_srtt;
    uint32_t tcpi_client_accecn_state;
    uint32_t tcpi_server_accecn_state;
    uint64_t tcpi_ecn_capable_packets_sent;
    uint64_t tcpi_ecn_capable_packets_acked;
    uint64_t tcpi_ecn_capable_packets_marked;
    uint64_t tcpi_ecn_capable_packets_lost;
    uint64_t tcpi_received_ce_packets;
    uint64_t tcpi_received_ect0_bytes;
    uint64_t tcpi_received_ect1_bytes;
    uint64_t tcpi_received_ce_bytes;
    uint64_t tcpi_delivered_ect0_bytes;
    uint64_t tcpi_delivered_ect1_bytes;
    uint64_t tcpi_delivered_ce_bytes;
    uint64_t tcpi_flow_control_total_time;
    uint64_t tcpi_rcvwnd_limited_total_time;
    uint64_t tcpi_pacing_rate;
    uint64_t tcpi_max_pacing_rate;
  } info{};
  #pragma pack(pop)
  static_assert(sizeof(DarwinTcpInfo) == 424);
  static_assert(offsetof(DarwinTcpInfo, tcpi_txpackets) == 68);
  static_assert(offsetof(DarwinTcpInfo, tcpi_ecn_if_bits) == 246);

  info.tcpi_state = darwin_tcp_state(ti.tcpi_state);
  info.tcpi_snd_wscale = ti.tcpi_snd_wscale;
  info.tcpi_rcv_wscale = ti.tcpi_rcv_wscale;
  info.tcpi_rto = ti.tcpi_rto / 1000;
  info.tcpi_snd_mss = ti.tcpi_snd_mss;
  info.tcpi_rcv_mss = ti.tcpi_rcv_mss;
  info.tcpi_rttcur = ti.tcpi_rtt / 1000;
  info.tcpi_srtt = ti.tcpi_rtt / 1000;
  info.tcpi_rttvar = ti.tcpi_rttvar / 1000;
  if constexpr (requires { ti.tcpi_min_rtt; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_min_rtt) + sizeof(ti.tcpi_min_rtt))
      info.tcpi_rttbest = ti.tcpi_min_rtt / 1000;
  }
  info.tcpi_snd_ssthresh = segs_to_bytes(ti.tcpi_snd_ssthresh, ti.tcpi_snd_mss);
  info.tcpi_snd_cwnd = segs_to_bytes(ti.tcpi_snd_cwnd, ti.tcpi_snd_mss);
  info.tcpi_last_outif = kInterfaceIndex;
  info.tcpi_ecn_if_bits = (1u << 7) | (1u << 9);  // tcpi_if_wifi | tcpi_if_wifi_infra
  if constexpr (requires { ti.tcpi_segs_out; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_segs_out) + sizeof(ti.tcpi_segs_out))
      info.tcpi_txpackets = info.tcpi_wifi_txpackets = ti.tcpi_segs_out;
  }
  if constexpr (requires { ti.tcpi_segs_in; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_segs_in) + sizeof(ti.tcpi_segs_in))
      info.tcpi_rxpackets = info.tcpi_wifi_rxpackets = ti.tcpi_segs_in;
  }
  if constexpr (requires { ti.tcpi_bytes_sent; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_bytes_sent) + sizeof(ti.tcpi_bytes_sent))
      info.tcpi_txbytes = info.tcpi_wifi_txbytes = ti.tcpi_bytes_sent;
  }
  if constexpr (requires { ti.tcpi_bytes_received; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_bytes_received) + sizeof(ti.tcpi_bytes_received))
      info.tcpi_rxbytes = info.tcpi_wifi_rxbytes = ti.tcpi_bytes_received;
  }
  if constexpr (requires { ti.tcpi_total_retrans; }) {
    if (tilen >= offsetof(struct tcp_info, tcpi_total_retrans) + sizeof(ti.tcpi_total_retrans))
      info.tcpi_txretransmitpackets = ti.tcpi_total_retrans;
  }
  socklen_t n = std::min<socklen_t>(*len, sizeof info);
  if (n) {
    memobj::prepare_write(a[3], n);
    memcpy(gp<void>(a[3]), &info, n);
  }
  memobj::prepare_write(a[4], sizeof *len);
  *len = n;
  return Sys::ok();
}

Sys socket_option(int fd, const uint64_t* a, bool get) {
  const int raw_level = static_cast<int>(a[1]), raw_opt = static_cast<int>(a[2]);
  int level = raw_level, opt = raw_opt;
  int domain;
  socklen_t domain_len = sizeof domain;
  if (getsockopt(fd, SOL_SOCKET, SO_DOMAIN, &domain, &domain_len) < 0) {
    if (errno == EBADF) return Sys::fail(d::EBADF_);
    return advisory_option(a, get);
  }
  if (domain != AF_INET && domain != AF_INET6) {
    return advisory_option(a, get);
  }
  const bool out_if = get && level == IPPROTO_IP && opt == kIpOutIf;
  bool nosigpipe = false;
  bool policy = false;
  bool nread = false;
  bool is_timeval = false;
  bool is_linger_ticks = false;
  if (level == 0xffff) {
    level = SOL_SOCKET;
    switch (opt) {
      case 4: opt = SO_REUSEADDR; break;
      case 8: opt = SO_KEEPALIVE; break;
      case 0x20: opt = SO_BROADCAST; break;
      case 0x80: opt = SO_LINGER; is_linger_ticks = true; break;
      case 0x1080: opt = SO_LINGER; break;
      case 0x200: opt = SO_REUSEPORT; break;
      case 0x1001: opt = SO_SNDBUF; break;
      case 0x1002: opt = SO_RCVBUF; break;
      case 0x1004: opt = SO_RCVLOWAT; break;
      case 0x1005: opt = SO_SNDTIMEO; is_timeval = true; break;
      case 0x1006: opt = SO_RCVTIMEO; is_timeval = true; break;
      case 0x1007: opt = SO_ERROR; break;
      case 0x1008: opt = SO_TYPE; break;
      case 0x1020:
        if (!get) {
          ILOG(kMissing, "setsockopt fd %d level %#x opt %#x", fd, raw_level, raw_opt);
          return Sys::fail(d::ENOPROTOOPT_);
        }
        nread = true;
        break;
      case 0x1022:
        if (!get) return Sys::ok();  // send uses MSG_NOSIGNAL
        nosigpipe = true;
        break;
      case 0x1081: case 0x1102:
        if (!get) return Sys::ok();
        policy = true;
        break;
      case 0x0001:  // SO_DEBUG
      case 0x0010:  // SO_DONTROUTE
      case 0x0400:  // SO_TIMESTAMP
      case 0x0800:  // SO_TIMESTAMP_MONOTONIC
      case 0x1003:  // SO_SNDLOWAT
      case 0x1021:  // SO_NKE
      case 0x1023:  // SO_NOADDRERR
      case 0x1024:  // SO_NWRITE
      case 0x1025:  // SO_REUSESHAREUID
      case 0x1026:  // SO_NOTIFYCONFLICT
      case 0x1082:  // SO_RANDOMPORT
      case 0x1083:  // SO_NP_EXTENSIONS
      case 0x1085:  // SO_EXECPATH
      case 0x1086:  // SO_TRAFFIC_CLASS
      case 0x1087:  // SO_RECV_TRAFFIC_CLASS
      case 0x1090:  // SO_PRIVILEGED_TRAFFIC_CLASS
      case 0x1104:  // SO_RECV_ANYIF
      case 0x1105:  // SO_TRAFFIC_MGT_BACKGROUND
      case 0x1106:  // SO_FLOW_DIVERT_TOKEN
      case 0x1107:  // SO_DELEGATED
      case 0x1108:  // SO_DELEGATED_UUID
      case 0x1109:  // SO_NECP_ATTRIBUTES
      case 0x1110:  // SO_CFIL_SOCK_ID
      case 0x1111:  // SO_NECP_CLIENTUUID
      case 0x1112:  // SO_NUMRCVPKT
      case 0x1113:  // SO_NECP_LISTENUUID
      case 0x1114:  // SO_EXTENDED_BK_IDLE
      case 0x1115:  // SO_NETSVC_MARKING_LEVEL
      case 0x1116:  // SO_NET_SERVICE_TYPE
      case 0x1118:  // SO_INTCOPROC_ALLOW
      case 0x1119:  // SO_MARK_WAKE_PKT
      case 0x1120:  // SO_RECV_WAKE_PKT
      case 0x1121:  // SO_TRAFFIC_CLASS_STATS
      case 0x1122:  // SO_POLICY_FAIL_MSG
      case 0x1123:
      case 0x1124:
      case 0x1125:
      case 0x1126:
      case 0x1130:  // SO_FALLBACK_MODE
      case 0x1132:  // SO_MARK_CELLFALLBACK_UUID
      case 0x1133:  // SO_APPLICATION_ID
      case 0x1135:  // SO_MARK_DOMAIN_INFO_SILENT
      case 0x1136:  // SO_MAX_PACING_RATE
      case 0x1137:  // SO_CONNECTION_IDLE
      case 0x10000: // SO_NOWAKEFROMSLEEP
      case 0x20000: // SO_NOAPNFALLBK
        return advisory_option(a, get);
      default:
        ILOG(kMissing, "%s fd %d level %#x opt %#x", get ? "getsockopt" : "setsockopt", fd, raw_level, raw_opt);
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_IP) {
    switch (opt) {
      case 1: opt = IP_OPTIONS; break;
      case 2: opt = IP_HDRINCL; break;
      case 3: opt = IP_TOS; break;
      case 4: opt = IP_TTL; break;
      case 25:  // IP_BOUND_IF
      case 28:  // IP_DONTFRAG
      case 36:  // IP_TRAFFIC_CLASS
        return advisory_option(a, get);
      case kIpOutIf:
        if (!out_if) {
          ILOG(kMissing, "setsockopt fd %d level %#x opt %#x", fd, raw_level, raw_opt);
          return Sys::fail(d::ENOPROTOOPT_);
        }
        break;
      default:
        ILOG(kMissing, "%s fd %d level %#x opt %#x", get ? "getsockopt" : "setsockopt", fd, raw_level, raw_opt);
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_IPV6) {
    switch (opt) {
      case 4: opt = IPV6_UNICAST_HOPS; break;
      case 27: opt = IPV6_V6ONLY; break;
      case 36: opt = IPV6_TCLASS; break;
      case 62:   // IPV6_DONTFRAG
      case 63:   // IPV6_PREFER_TEMPADDR
      case 125:  // IPV6_BOUND_IF
        return advisory_option(a, get);
      default:
        ILOG(kMissing, "%s fd %d level %#x opt %#x", get ? "getsockopt" : "setsockopt", fd, raw_level, raw_opt);
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_TCP) {
    switch (opt) {
      case 1: opt = TCP_NODELAY; break;
      case 2: opt = TCP_MAXSEG; break;
      case 0x10: opt = TCP_KEEPIDLE; break;
      case 0x101: opt = TCP_KEEPINTVL; break;
      case 0x102: opt = TCP_KEEPCNT; break;
      case 0x201: opt = TCP_NOTSENT_LOWAT; break;
      case 0x106:  // TCP_CONNECTION_INFO
        if (!get) return Sys::ok();
        return tcp_connection_info(fd, a);
      case 0x200:  // TCP_INFO
        if (!get) return Sys::fail(d::ENOPROTOOPT_);
        return tcp_info_option(fd, a);
      case 0x20:   // TCP_CONNECTIONTIMEOUT
      case 0x80:   // TCP_RXT_CONNDROPTIME
      case 0x100:  // TCP_RXT_FINDROP
      case 0x103:  // TCP_SENDMOREACKS
      case 0x104:  // TCP_ENABLE_ECN
      case 0x105:  // TCP_FASTOPEN
      case 0x205:  // TCP_ADAPTIVE_READ_TIMEOUT
      case 0x207:  // TCP_ADAPTIVE_WRITE_TIMEOUT
      case 0x210:  // TCP_ECN_MODE
        return advisory_option(a, get);
      default:
        ILOG(kMissing, "%s fd %d level %#x opt %#x", get ? "getsockopt" : "setsockopt", fd, raw_level, raw_opt);
        return Sys::fail(d::ENOPROTOOPT_);
    }
  } else if (level == IPPROTO_UDP && (opt == 1 || opt == 2)) {
    return advisory_option(a, get);
  } else {
    ILOG(kMissing, "%s fd %d level %#x opt %#x", get ? "getsockopt" : "setsockopt", fd, raw_level, raw_opt);
    return Sys::fail(d::ENOPROTOOPT_);
  }
  if (is_linger_ticks) {
    if (!get) {
      if (a[4] != sizeof(linger)) return Sys::fail(d::EINVAL_);
      if (!vm::range_in_guest(a[3], sizeof(linger))) return Sys::fail(d::EFAULT_);
      linger l{};
      memcpy(&l, gp<void>(a[3]), sizeof l);
      if (l.l_linger > 0) l.l_linger = (l.l_linger + 99) / 100;
      return host(setsockopt(fd, level, opt, &l, sizeof l));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(linger)) return Sys::fail(d::EINVAL_);
    if (!vm::range_in_guest(a[3], sizeof(linger))) return Sys::fail(d::EFAULT_);
    linger l{};
    socklen_t llen = sizeof l;
    if (getsockopt(fd, level, opt, &l, &llen) < 0) return Sys::fail(d::err(errno));
    l.l_linger *= 100;
    memcpy(gp<void>(a[3]), &l, sizeof l);
    *len = sizeof l;
    return Sys::ok();
  }
  // Darwin arm64 struct timeval has 32-bit tv_usec + 4-byte padding; Linux uses 64-bit tv_usec.
  struct DarwinTimeval { int64_t sec; int32_t usec; int32_t pad; };
  static_assert(sizeof(DarwinTimeval) == 16);
  if (is_timeval) {
    if (!get) {
      if (a[4] != sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
      if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
      DarwinTimeval dtv;
      memcpy(&dtv, gp<void>(a[3]), sizeof dtv);
      timeval ltv{dtv.sec, dtv.usec};
      return host(setsockopt(fd, level, opt, &ltv, sizeof ltv));
    }
    if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
    auto* len = gp<socklen_t>(a[4]);
    if (*len < sizeof(DarwinTimeval)) return Sys::fail(d::EINVAL_);
    if (!vm::range_in_guest(a[3], sizeof(DarwinTimeval))) return Sys::fail(d::EFAULT_);
    timeval ltv{};
    socklen_t llen = sizeof ltv;
    if (getsockopt(fd, level, opt, &ltv, &llen) < 0) return Sys::fail(d::err(errno));
    DarwinTimeval dtv{ltv.tv_sec, static_cast<int32_t>(ltv.tv_usec), 0};
    memcpy(gp<void>(a[3]), &dtv, sizeof dtv);
    *len = sizeof dtv;
    return Sys::ok();
  }
  if (!get) {
    if (a[4] && !vm::range_in_guest(a[3], a[4])) return Sys::fail(d::EFAULT_);
    return host(setsockopt(fd, level, opt, gp<void>(a[3]), a[4]));
  }
  if (!vm::range_in_guest(a[4], sizeof(socklen_t))) return Sys::fail(d::EFAULT_);
  auto* len = gp<socklen_t>(a[4]);
  if (out_if || nosigpipe || policy || nread || (level == SOL_SOCKET && opt == SO_ERROR)) {
    if (!vm::range_in_guest(a[3], sizeof(int))) return Sys::fail(d::EFAULT_);
    if (*len < sizeof(int)) return Sys::fail(d::EINVAL_);
    int value = 0;
    *len = sizeof value;
    if (nosigpipe) {
      value = 1;
    } else if (policy) {
      value = 0;
    } else if (nread) {
      if (ioctl(fd, FIONREAD, &value) < 0) return Sys::fail(d::err(errno));
    } else if (out_if) {
      sockaddr_storage peer{};
      socklen_t size = sizeof peer;
      if (!getpeername(fd, reinterpret_cast<sockaddr*>(&peer), &size)) value = kInterfaceIndex;
      else if (errno != ENOTCONN) return Sys::fail(d::err(errno));
    } else {
      int popped = pop_saved_so_error(fd);
      if (popped < 0) return Sys::fail(d::err(errno));
      value = popped;
    }
    *gp<int>(a[3]) = value;
    return Sys::ok();
  }
  if (*len && !vm::range_in_guest(a[3], *len)) return Sys::fail(d::EFAULT_);
  return host(getsockopt(fd, level, opt, gp<void>(a[3]), len));
}

// UDP connect selects a route without sending any packets; probes public + TEST-NET-1 IPs
// so VPN split-routing / Clash TUN bogon rules do not cause false offline detection.
bool any_route() {
  if (probe_host_ipv4_addr() != 0) return true;
  int fd = socket(AF_INET6, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd >= 0) {
    sockaddr_in6 dst6{};
    dst6.sin6_family = AF_INET6;
    dst6.sin6_port = htons(53);
    inet_pton(AF_INET6, "2606:4700:4700::1111", &dst6.sin6_addr);
    bool ok = connect(fd, reinterpret_cast<sockaddr*>(&dst6), sizeof dst6) == 0;
    close(fd);
    if (ok) return true;
  }
  return false;
}

Sys necp_action(const uint64_t* a) {
  if (fcntl(static_cast<int>(a[0]), F_GETFD) < 0) return Sys::fail(d::EBADF_);
  auto* id = gp<uint8_t>(a[2]);
  auto* buf = gp<uint8_t>(a[4]);
  size_t size = a[5];
  if (a[3] && !vm::range_in_guest(a[2], a[3])) return Sys::fail(d::EFAULT_);
  if (size && !vm::range_in_guest(a[4], size)) return Sys::fail(d::EFAULT_);
  if (a[1] == 9) {  // COPY_INTERFACE
    struct Interface {
      char name[16];
      uint32_t index, generation, type, delegate, flags, mtu;
    };
    if (a[3] != 4 || size < sizeof(Interface)) return Sys::fail(d::EINVAL_);
    uint32_t req_index = 0;
    memcpy(&req_index, id, sizeof req_index);
    Interface iface{};
    if (req_index == kInterfaceIndex) iface = {"en0", kInterfaceIndex, 1, 3, 0, 0x1400, 1500};
    else if (req_index == 1) iface = {"lo0", 1, 1, 1, 0, 0, 16384};
    else return Sys::fail(d::ENOENT_);
    memset(buf, 0, size);
    memcpy(buf, &iface, sizeof iface);
    return Sys::ok();
  }
  if (a[3] != 16) return Sys::fail(d::EINVAL_);
  switch (a[1]) {
    case 1:  // ADD
      if (!fill_random(id, 16)) return Sys::fail(d::EIO_);
      id[9] &= ~1;
      return Sys::ok();
    case 2: case 18: return Sys::ok();
    case 4: case 16: case 26: {
      static constexpr uint8_t empty[16]{};
      if (!memcmp(id, empty, 16)) return Sys::fail(d::ENOENT_);
      // NECP results use packed TLVs with a one-byte type and a native 32-bit length.
      struct __attribute__((packed)) Field { uint8_t type; uint32_t length, value; };
      bool up = any_route();
      Field result[] = {{7, 4, up ? 0x24u : 0u}, {2, 4, 1}, {5, 4, kInterfaceIndex}, {10, 4, 1500}};
      if (size < sizeof result) return Sys::fail(d::ERANGE_);
      memcpy(buf, result, sizeof result);
      return Sys::ok(sizeof result);
    }
    case 17:  // ADD_FLOW
      if (size < 36) return Sys::fail(d::EINVAL_);
      if (!fill_random(buf + 16, 16)) return Sys::fail(d::EIO_);
      buf[25] |= 1;
      return Sys::ok();
    default: return Sys::fail(d::ENOTSUP_);
  }
}
// Minimal RFC 1035 IPv4 A-record resolver against /etc/resolv.conf for plain Linux hosts
// (where Android's /dev/socket/dnsproxyd does not exist and static glibc NSS is unavailable).
void resolve_linux_dns(const char* name, size_t name_len, int linux_family, uint8_t* out,
                       size_t cap, size_t* len) {
  const size_t addr_sz = (linux_family == AF_INET6) ? 16 : 4;
  if (cap < addr_sz || name_len == 0 || name_len > 253) return;
  char host[256];
  memcpy(host, name, name_len);
  host[name_len] = 0;
  if (linux_family == AF_INET) {
    in_addr literal{};
    if (inet_pton(AF_INET, host, &literal) == 1) {
      memcpy(out, &literal, 4);
      *len = 4;
      return;
    }
  } else {
    in6_addr literal6{};
    if (inet_pton(AF_INET6, host, &literal6) == 1) {
      memcpy(out, &literal6, 16);
      *len = 16;
      return;
    }
  }

  struct Nameserver {
    sockaddr_storage addr{};
    socklen_t len = 0;
    int family = AF_UNSPEC;
  };
  Nameserver servers[4];
  int nservers = 0;
  if (FILE* f = fopen("/etc/resolv.conf", "r")) {
    char line[256];
    while (nservers < 4 && fgets(line, sizeof line, f)) {
      char ip[96];
      if (sscanf(line, " nameserver %95s", ip) != 1) continue;
      in_addr v4{};
      if (inet_pton(AF_INET, ip, &v4) == 1) {
        auto* sa = reinterpret_cast<sockaddr_in*>(&servers[nservers].addr);
        sa->sin_family = AF_INET;
        sa->sin_port = htons(53);
        sa->sin_addr = v4;
        servers[nservers].len = sizeof(sockaddr_in);
        servers[nservers].family = AF_INET;
        ++nservers;
        continue;
      }
      uint32_t scope = 0;
      if (char* pct = strchr(ip, '%')) {
        *pct = 0;
        scope = if_nametoindex(pct + 1);
        if (!scope) continue;
      }
      in6_addr v6{};
      if (inet_pton(AF_INET6, ip, &v6) == 1) {
        auto* sa6 = reinterpret_cast<sockaddr_in6*>(&servers[nservers].addr);
        sa6->sin6_family = AF_INET6;
        sa6->sin6_port = htons(53);
        sa6->sin6_addr = v6;
        sa6->sin6_scope_id = scope;
        servers[nservers].len = sizeof(sockaddr_in6);
        servers[nservers].family = AF_INET6;
        ++nservers;
      }
    }
    fclose(f);
  }
  if (nservers == 0) return;

  uint8_t pkt[512];
  uint16_t txid = 0;
  if (!fill_random(reinterpret_cast<uint8_t*>(&txid), sizeof txid)) return;
  memset(pkt, 0, 12);
  pkt[0] = static_cast<uint8_t>(txid >> 8);
  pkt[1] = static_cast<uint8_t>(txid & 0xff);
  pkt[2] = 0x01;  // RD = 1
  pkt[5] = 0x01;  // QDCOUNT = 1
  size_t qlen = 12;
  const char* p = host;
  while (*p) {
    const char* dot = strchr(p, '.');
    size_t l = dot ? static_cast<size_t>(dot - p) : strlen(p);
    if (l == 0) { if (!dot) break; p = dot + 1; continue; }
    if (l > 63 || qlen + 1 + l + 5 > sizeof pkt) return;
    pkt[qlen++] = static_cast<uint8_t>(l);
    memcpy(pkt + qlen, p, l);
    qlen += l;
    if (!dot) break;
    p = dot + 1;
  }
  pkt[qlen++] = 0;
  uint16_t qtype = (linux_family == AF_INET6) ? 28 : 1;
  pkt[qlen++] = static_cast<uint8_t>(qtype >> 8);
  pkt[qlen++] = static_cast<uint8_t>(qtype & 0xff);  // QTYPE = A / AAAA
  pkt[qlen++] = 0; pkt[qlen++] = 1;                  // QCLASS = IN

  auto skip_name = [](const uint8_t* buf, size_t blen, size_t off) -> size_t {
    for (int hops = 0; hops < 64 && off < blen; ++hops) {
      uint8_t b = buf[off];
      if (b == 0) return off + 1;
      if ((b & 0xc0) == 0xc0) return (off + 2 <= blen) ? off + 2 : blen + 1;
      off += 1 + b;
    }
    return blen + 1;
  };

  auto question_matches = [&](const uint8_t* resp, size_t rlen) -> bool {
    if (rlen < qlen) return false;
    // Compare QNAME labels case-insensitively and QTYPE/QCLASS exactly.
    size_t off = 12;
    while (off < qlen - 4) {
      uint8_t lbl = pkt[off];
      if (resp[off] != lbl) return false;
      ++off;
      if (lbl == 0) break;
      if (off + lbl > qlen - 4) return false;
      for (uint8_t k = 0; k < lbl; ++k) {
        if (tolower(static_cast<unsigned char>(resp[off + k])) !=
            tolower(static_cast<unsigned char>(pkt[off + k])))
          return false;
      }
      off += lbl;
    }
    return off == qlen - 4 && memcmp(resp + off, pkt + off, 4) == 0;
  };

  for (int s = 0; s < nservers && *len == 0; ++s) {
    int fd = socket(servers[s].family, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) continue;
    timeval tv{3, 0};
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
    uint8_t resp[512];
    ssize_t r = -1;
    if (connect(fd, reinterpret_cast<const sockaddr*>(&servers[s].addr), servers[s].len) == 0 &&
        send(fd, pkt, qlen, MSG_NOSIGNAL) == static_cast<ssize_t>(qlen)) {
      r = recv(fd, resp, sizeof resp, 0);
    }
    close(fd);
    if (r < 12) continue;
    size_t rlen = static_cast<size_t>(r);
    if (resp[0] != pkt[0] || resp[1] != pkt[1]) continue;
    if ((resp[2] & 0x80) == 0) continue;  // QR must be response (1)
    if ((resp[2] & 0x78) != 0) continue;  // OPCODE must be QUERY (0)
    if ((resp[2] & 0x02) != 0) continue;  // TC truncated
    if ((resp[3] & 0x0f) != 0) continue;  // RCODE != NOERROR
    uint16_t qd = static_cast<uint16_t>((resp[4] << 8) | resp[5]);
    uint16_t an = static_cast<uint16_t>((resp[6] << 8) | resp[7]);
    if (qd != 1 || !question_matches(resp, rlen)) continue;
    size_t off = qlen;
    for (uint16_t i = 0; i < an && off < rlen && *len + addr_sz <= cap; ++i) {
      off = skip_name(resp, rlen, off);
      if (off + 10 > rlen) break;
      uint16_t rtype = static_cast<uint16_t>((resp[off] << 8) | resp[off + 1]);
      uint16_t rclass = static_cast<uint16_t>((resp[off + 2] << 8) | resp[off + 3]);
      uint16_t rdlen = static_cast<uint16_t>((resp[off + 8] << 8) | resp[off + 9]);
      off += 10;
      if (off + rdlen > rlen) break;
      if (rtype == qtype && rclass == 1 && rdlen == addr_sz) {
        memcpy(out + *len, resp + off, addr_sz);
        *len += addr_sz;
      }
      off += rdlen;
    }
  }
}

int query_dns_addrs(const char* name, size_t name_len, int linux_family, uint8_t* out, int max_addrs) {
  const size_t addr_sz = (linux_family == AF_INET6) ? 16 : 4;
  if (!name || !name_len || name_len > 254 || max_addrs <= 0) return 0;
  for (size_t i = 0; i < name_len; ++i)
    if (static_cast<unsigned char>(name[i]) <= ' ') return 0;

  int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  timeval tv{5, 0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  sockaddr_un server{AF_UNIX, "/dev/socket/dnsproxyd"};
  char query[320];
  int n = snprintf(query, sizeof query, "getaddrinfo %.*s ^ 0 %d 1 6 0", int(name_len), name, linux_family) + 1;
  char status[4];
  bool used_android_dns = false;
  int count = 0;
  if (connect(fd, reinterpret_cast<sockaddr*>(&server), sizeof server) == 0) {
    used_android_dns = true;
    if (send(fd, query, n, MSG_NOSIGNAL) == n && recv(fd, status, 4, MSG_WAITALL) == 4 &&
        !memcmp(status, "222", 4)) {
      uint32_t present = 0;
      while (recv(fd, &present, sizeof present, MSG_WAITALL) == sizeof present && present) {
        uint32_t header[5]{};
        if (recv(fd, header, sizeof header, MSG_WAITALL) != sizeof header) break;
        uint32_t alen = ntohl(header[4]);
        sockaddr_storage ss{};
        if (alen > sizeof ss) break;
        if (alen && recv(fd, &ss, alen, MSG_WAITALL) != static_cast<ssize_t>(alen)) break;
        uint32_t canon_len_raw = 0;
        if (recv(fd, &canon_len_raw, sizeof canon_len_raw, MSG_WAITALL) != sizeof canon_len_raw) break;
        uint32_t canon_len = ntohl(canon_len_raw);
        while (canon_len > 0) {
          char skip[128];
          uint32_t chunk = std::min<uint32_t>(canon_len, sizeof skip);
          ssize_t got = recv(fd, skip, chunk, MSG_WAITALL);
          if (got <= 0) break;
          canon_len -= static_cast<uint32_t>(got);
        }
        if (count >= max_addrs) continue;
        const uint8_t* addr_ptr = nullptr;
        if (linux_family == AF_INET && ss.ss_family == AF_INET && alen >= sizeof(sockaddr_in))
          addr_ptr = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in&>(ss).sin_addr);
        else if (linux_family == AF_INET6 && ss.ss_family == AF_INET6 && alen >= sizeof(sockaddr_in6))
          addr_ptr = reinterpret_cast<const uint8_t*>(&reinterpret_cast<const sockaddr_in6&>(ss).sin6_addr);
        if (addr_ptr) {
          bool dup = false;
          for (int k = 0; k < count && !dup; ++k)
            dup = memcmp(out + k * addr_sz, addr_ptr, addr_sz) == 0;
          if (!dup) {
            memcpy(out + count * addr_sz, addr_ptr, addr_sz);
            ++count;
          }
        }
      }
    }
  }
  close(fd);
  if (!used_android_dns) {
    size_t len = 0;
    resolve_linux_dns(name, name_len, linux_family, out, static_cast<size_t>(max_addrs) * addr_sz, &len);
    count = static_cast<int>(len / addr_sz);
  }
  return count;
}
}  // namespace

uint32_t probe_host_ipv4_addr() {
  static constexpr uint32_t kTargets[] = {0x01010101u, 0xdf050505u, 0x08080808u, 0xc0000201u};
  for (uint32_t target : kTargets) {
    int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    if (fd < 0) continue;
    sockaddr_in dst{};
    dst.sin_family = AF_INET;
    dst.sin_port = htons(53);
    dst.sin_addr.s_addr = htonl(target);
    sockaddr_in local{};
    socklen_t llen = sizeof local;
    uint32_t ip = 0;
    if (connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0 &&
        getsockname(fd, reinterpret_cast<sockaddr*>(&local), &llen) == 0 &&
        local.sin_family == AF_INET && local.sin_addr.s_addr != 0) {
      ip = local.sin_addr.s_addr;
    }
    close(fd);
    if (ip != 0) return ip;
  }
  return 0;
}

int resolve_android_dns(const char* host, int linux_family, uint8_t* out, int max_addrs) {
  if (!host) return 0;
  return query_dns_addrs(host, strlen(host), linux_family, out, max_addrs);
}

void net_fd_duped(int oldfd, int newfd) {
  wifi::on_fd_duped(oldfd, newfd);
}

void net_fd_closed(int fd) {
  set_inert_ctl(fd, false);
  wifi::on_fd_closed(fd);
  uint64_t fallback = (uint64_t{1} << 63) | static_cast<uint32_t>(fd);
  std::lock_guard<std::mutex> hold(g_so_err_lock);
  g_saved_so_error.erase(fallback);
}

bool net_ioctl(int fd, uint32_t cmd, uint64_t arg, Sys* out) {
  if (cmd == 0xc0407398u) {  // SIOCGCONNINFO64 (struct so_cinforeq64, 64 bytes)
    if (!arg || !vm::range_in_guest(arg, 64)) { *out = Sys::fail(d::EFAULT_); return true; }
    struct DarwinSoCinfoReq64 {
      uint32_t scir_cid;
      uint32_t scir_flags;
      uint32_t scir_ifindex;
      int32_t scir_error;
      uint64_t scir_src;
      uint32_t scir_src_len;
      uint32_t pad0;
      uint64_t scir_dst;
      uint32_t scir_dst_len;
      uint32_t scir_aux_type;
      uint64_t scir_aux_data;
      uint32_t scir_aux_len;
      uint32_t pad1;
    } req{};
    static_assert(sizeof(DarwinSoCinfoReq64) == 64);
    memcpy(&req, gp<void>(arg), sizeof req);
    Address src, dst;
    bool has_src = getsockname(fd, src.ptr(), &src.len) == 0 &&
                   (src.storage.ss_family == AF_INET || src.storage.ss_family == AF_INET6);
    bool has_dst = getpeername(fd, dst.ptr(), &dst.len) == 0 &&
                   (dst.storage.ss_family == AF_INET || dst.storage.ss_family == AF_INET6);
    if (!has_src && errno == EBADF) { *out = Sys::fail(d::EBADF_); return true; }
    req.scir_flags = has_dst ? (0x2u | 0x80u) : 0u;  // CIF_CONNECTED | CIF_PREFERRED
    req.scir_ifindex = has_dst ? (loopback(dst.storage) ? 1u : kInterfaceIndex) : 0u;
    req.scir_error = peek_or_save_so_error(fd);
    auto copy_addr = [&](Address& addr, bool have, uint64_t ptr, uint32_t* lenp) -> bool {
      if (!have) { *lenp = 0; return true; }
      if (!ptr || !*lenp) { *lenp = addr.len; return true; }
      uint32_t copy_len = std::min(*lenp, addr.len);
      if (!vm::range_in_guest(ptr, copy_len)) return false;
      memobj::prepare_write(ptr, copy_len);
      uint32_t out_len = *lenp;
      addr.write(gp<void>(ptr), &out_len);
      *lenp = out_len;
      return true;
    };
    if (!copy_addr(src, has_src, req.scir_src, &req.scir_src_len) ||
        !copy_addr(dst, has_dst, req.scir_dst, &req.scir_dst_len)) {
      *out = Sys::fail(d::EFAULT_);
      return true;
    }
    req.scir_aux_len = 0;
    memobj::prepare_write(arg, sizeof req);
    memcpy(gp<void>(arg), &req, sizeof req);
    *out = Sys::ok();
    return true;
  }
  return false;
}

// The static NDK resolver cannot query this phone's DNS. Use Android's resolver
// socket for AF_INET / SOCK_STREAM results, with the app's default network,
// falling back to /etc/resolv.conf UDP DNS queries on standard Linux hosts.
Sys resolve4(const uint64_t* a) {
  if (!a[5] || a[5] > 254) return Sys::fail(d::EINVAL_);
  if (!vm::range_in_guest(a[4], a[5]) || !vm::range_in_guest(a[3], sizeof(size_t)))
    return Sys::fail(d::EFAULT_);
  const char* name = gp<char>(a[4]);
  for (size_t i = 0; i < a[5]; ++i)
    if (static_cast<unsigned char>(name[i]) <= ' ') return Sys::fail(d::EINVAL_);
  auto* len = gp<size_t>(a[3]);
  size_t cap = *len;
  *len = 0;
  if (!cap) return Sys::ok();
  if (!vm::range_in_guest(a[2], cap)) return Sys::fail(d::EFAULT_);
  int max_addrs = static_cast<int>(cap / 4);
  int got = query_dns_addrs(name, a[5], AF_INET, gp<uint8_t>(a[2]), max_addrs);
  *len = static_cast<size_t>(got) * 4;
  return Sys::ok();
}

bool net_call(int n, const uint64_t* a, Sys* out) {
  int fd = a[0];
  switch (n) {
    case B_socket: *out = open_socket(a[0], a[1], a[2]); return true;
    case B_socketpair: {
      if (!vm::range_in_guest(a[3], sizeof(int[2]))) { *out = Sys::fail(d::EFAULT_); return true; }
      int pair[2];
      int domain = a[0] == 1 ? AF_UNIX : int(a[0]);
      *out = host(socketpair(domain, a[1], a[2], pair));
      if (!out->err) {
        set_inert_ctl(pair[0], false);
        set_inert_ctl(pair[1], false);
        memcpy(gp<void>(a[3]), pair, sizeof pair);
      }
      return true;
    }
    case B_connectx: {
      struct Endpoints {
        uint32_t srcif;
        uint64_t src;
        uint32_t src_len;
        uint64_t dst;
        uint32_t dst_len;
      };
      if (!vm::range_in_guest(a[1], sizeof(Endpoints))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[6] && !vm::range_in_guest(a[6], sizeof(size_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      if (a[7] && !vm::range_in_guest(a[7], sizeof(uint32_t))) { *out = Sys::fail(d::EFAULT_); return true; }
      Endpoints ep;
      memcpy(&ep, gp<void>(a[1]), sizeof ep);
      if (ep.srcif && ep.srcif != 1 && ep.srcif != kInterfaceIndex) {
        *out = Sys::fail(d::ENOTSUP_);
        return true;
      }
      Address dst, src;
      int e = dst.read(ep.dst, ep.dst_len);
      // WebKit retries QUIC path migration indefinitely without NECP flow
      // registrations. Let its TCP candidate win before it starts migrating.
      if (!e && dst.storage.ss_family == AF_INET &&
          reinterpret_cast<sockaddr_in*>(dst.ptr())->sin_port == htons(443) &&
          std::string_view(g_exe_path).ends_with("/com.apple.WebKit.Networking")) {
        int type;
        socklen_t length = sizeof type;
        if (!getsockopt(fd, SOL_SOCKET, SO_TYPE, &type, &length) && type == SOCK_DGRAM)
          e = d::err(ENETUNREACH);
      }
      if (!e && a[5]) e = d::ENOTSUP_;
      if (!e && ep.srcif == 1 && !loopback(dst.storage)) {
        e = d::err(ENETUNREACH);
      }
      if (!e && ep.src) {
        e = src.read(ep.src, ep.src_len, true);
        if (!e && bind(fd, src.ptr(), src.len) < 0) e = d::err(errno);
      }
      *out = e ? Sys::fail(e) : connect_socket(fd, dst);
      if (!out->err || out->err == d::EINPROGRESS_) {
        if (a[6]) *gp<size_t>(a[6]) = 0;
        if (a[7]) *gp<uint32_t>(a[7]) = 1;
      }
      return true;
    }
    case B_bind: case B_connect: case B_connect_nocancel: {
      Address addr;
      int e = addr.read(a[1], a[2], n == B_bind);
      if (e == d::EAFNOSUPPORT_ && n != B_bind && gp<uint8_t>(a[1])[1] == 32)
        *out = Sys::ok();  // PF_SYSTEM control socket
      else if (e) *out = Sys::fail(e);
      else *out = n == B_bind ? host(bind(fd, addr.ptr(), addr.len)) : connect_socket(fd, addr);
      return true;
    }
    case B_getsockname: case B_getpeername: case B_recvfrom: case B_recvfrom_nocancel: {
      bool recv = n == B_recvfrom || n == B_recvfrom_nocancel;
      uint64_t dst = a[recv ? 4 : 1], len = a[recv ? 5 : 2];
      if ((!recv || dst) && (!vm::range_in_guest(len, 4) ||
          !vm::range_in_guest(dst, std::min(*gp<uint32_t>(len), kAddressMax)))) {
        *out = Sys::fail(d::EFAULT_);
        return true;
      }
      Address addr;
      ssize_t r;
      if (recv) {
        auto receive = [&] {
          return recvfrom(fd, gp<void>(a[1]), a[2], message_flags(a[3]),
                          dst ? addr.ptr() : nullptr, dst ? &addr.len : nullptr);
        };
        r = receive();
        if (r < 0 && errno == EFAULT && memobj::prepare_write(a[1], a[2])) r = receive();
      } else {
        r = n == B_getpeername ? getpeername(fd, addr.ptr(), &addr.len)
                              : getsockname(fd, addr.ptr(), &addr.len);
      }
      if (r >= 0 && dst) addr.write(gp<void>(dst), gp<uint32_t>(len));
      *out = host(r);
      return true;
    }
    case B_sendto: case B_sendto_nocancel: {
      Address addr;
      int e = a[4] ? addr.read(a[4], a[5]) : 0;
      bool dgram = !e && local_dgram(fd);
      int sflags = MSG_NOSIGNAL | message_flags(a[3]) | (is_inert_ctl(fd) || dgram ? MSG_DONTWAIT : 0);
      *out = e ? Sys::fail(e) : sent(dgram, sendto(fd, gp<void>(a[1]), a[2], sflags,
                                                   a[4] ? addr.ptr() : nullptr, a[4] ? addr.len : 0));
      return true;
    }
    case B_sendmsg: case B_sendmsg_nocancel: case B_recvmsg: case B_recvmsg_nocancel:
      *out = socket_message(fd, a[1], message_flags(a[2]), n == B_recvmsg || n == B_recvmsg_nocancel);
      return true;
    case B_listen: *out = listen_socket(fd, static_cast<int>(a[1])); return true;
    case B_accept: case B_accept_nocancel: *out = accept_socket(fd, a[1], a[2]); return true;
    case B_shutdown: *out = host(shutdown(fd, a[1])); return true;
    case B_getsockopt: case B_setsockopt:
      *out = socket_option(fd, a, n == B_getsockopt);
      return true;
    case B_necp_open: *out = host(eventfd(0, EFD_CLOEXEC | EFD_NONBLOCK)); return true;
    case B_necp_client_action: *out = necp_action(a); return true;
    default: return false;
  }
}
}  // namespace idroid::trap
