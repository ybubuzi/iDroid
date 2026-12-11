// SPDX-License-Identifier: GPL-3.0-or-later

// Host mDNSResponder UDS bridge (/var/run/mDNSResponder -> Android dnsproxyd).
// Translates Apple dnssd_ipc binary requests (DNSServiceGetAddrInfo, DNSServiceQueryRecord,
// DNSServiceCreateConnection) so POSIX getaddrinfo() and third-party libraries work directly.
#pragma once

namespace idroid::mdns {

// Host Unix domain socket path beside the root (e.g. files/mdns.sock).
extern const char* g_socket_path;

// Starts the listener in the root process (launchd / first ikernel).
bool start(const char* path);

void before_fork();
void after_fork(bool child);

}  // namespace idroid::mdns
