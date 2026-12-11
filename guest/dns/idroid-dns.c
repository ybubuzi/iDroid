// SPDX-License-Identifier: GPL-3.0-or-later

// DNS-SD getaddrinfo requests from Network.framework. The Android resolver uses
// the active network's DNS settings, including Private DNS.
#include <dispatch/dispatch.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysctl.h>
#include <xpc/xpc.h>

extern xpc_connection_t mach_listener(const char*, dispatch_queue_t, uint64_t)
    __asm__("_xpc_connection_create_mach_service");

static void answer(xpc_connection_t peer, xpc_object_t request);

int main(void) {
  xpc_connection_t listener = mach_listener("com.apple.dnssd.service", NULL, XPC_CONNECTION_MACH_SERVICE_LISTENER);
  xpc_connection_set_event_handler(listener, ^(xpc_object_t peer) {
    if (xpc_get_type(peer) != XPC_TYPE_CONNECTION) return;
    xpc_connection_set_event_handler(peer, ^(xpc_object_t request) {
      xpc_type_t type = xpc_get_type(request);
      if (type == XPC_TYPE_DICTIONARY) answer(peer, request);
      else if (type == XPC_TYPE_ERROR) xpc_connection_cancel(peer);
    });
    xpc_connection_resume(peer);
  });
  xpc_connection_resume(listener);
  dispatch_main();
}

static void add_record(xpc_object_t results, const char* name, int type, const void* addr) {
  xpc_object_t rr = xpc_dictionary_create(NULL, NULL, 0);
  xpc_dictionary_set_uint64(rr, "flags", 2);
  xpc_dictionary_set_uint64(rr, "rclass", 1);
  xpc_dictionary_set_uint64(rr, "interface_index", 0);
  xpc_dictionary_set_int64(rr, "error", addr ? 0 : -65554);
  xpc_dictionary_set_data(rr, "rdata", addr ? addr : "", addr ? 4 : 0);
  xpc_dictionary_set_uint64(rr, "rtype", type);
  xpc_dictionary_set_string(rr, "rname", name);
  xpc_dictionary_set_uint64(rr, "rprotocol", 1);
  xpc_array_append_value(results, rr);
  xpc_release(rr);
}

struct LookupQuery {
  char host[256];
  char name[256];
  size_t host_len;
  uint64_t req_id;
  int want_svcb;
};

static void answer(xpc_connection_t peer, xpc_object_t request) {
  const char* command = xpc_dictionary_get_string(request, "command");
  xpc_object_t params = xpc_dictionary_get_value(request, "params");
  const char* host = params && xpc_get_type(params) == XPC_TYPE_DICTIONARY ?
      xpc_dictionary_get_string(params, "hostname") : NULL;
  size_t host_len = host ? strlen(host) : 0;
  int lookup = command && !strcmp(command, "getaddrinfo") && host_len && host_len <= 254;
  xpc_object_t reply = xpc_dictionary_create_reply(request);
  if (reply) {
    xpc_dictionary_set_int64(reply, "error", lookup || (command && !strcmp(command, "stop")) ? 0 : -65544);
    xpc_connection_send_message(peer, reply);
    xpc_release(reply);
  }
  if (!lookup) return;
  // Run the blocking Android resolver query concurrently so one slow lookup does not
  // head-of-line block other DNS requests on the same XPC connection.
  struct LookupQuery q;
  memcpy(q.host, host, host_len + 1);
  snprintf(q.name, sizeof q.name, "%s%s", q.host, q.host[host_len - 1] == '.' ? "" : ".");
  q.host_len = host_len;
  q.req_id = xpc_dictionary_get_uint64(request, "id");
  q.want_svcb = xpc_dictionary_get_value(params, "service_scheme") != NULL;
  xpc_retain(peer);
  dispatch_async(dispatch_get_global_queue(QOS_CLASS_USER_INITIATED, 0), ^{
    uint32_t addresses[16] = {0};
    size_t len = sizeof addresses;
    if (sysctlbyname("net.idroid.resolve4", addresses, &len, (void*)q.host, q.host_len) || len < 4)
      len = 0;
    xpc_object_t results = xpc_array_create(NULL, 0);
    if (q.want_svcb) add_record(results, q.name, 65, NULL);
    add_record(results, q.name, 28, NULL);
    if (!len) add_record(results, q.name, 1, NULL);
    for (size_t i = 0; i < len / 4; ++i) add_record(results, q.name, 1, &addresses[i]);
    xpc_object_t event = xpc_dictionary_create(NULL, NULL, 0);
    xpc_dictionary_set_uint64(event, "id", q.req_id);
    xpc_dictionary_set_value(event, "results", results);
    xpc_connection_send_message(peer, event);
    xpc_release(results);
    xpc_release(event);
    xpc_release(peer);
  });
}
