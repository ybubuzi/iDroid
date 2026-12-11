// SPDX-License-Identifier: GPL-3.0-or-later

// IOKit, as the kernel side of IOKitLib sees it: the registry (loaded from
// /System/Library/Caches/idroid/registry.bin, built by tools/fwprep/registry.go), matching,
// properties in binary and XML form, iterators and user-client connections.
#pragma once
#include "mig.h"

namespace idroid::iokit {

// Allocates the shared input queue before guest processes fork.
void init_input();

// Answers an IOKit MIG request (ids 2800..2899) sent to the main port or to an IOKit
// object. Returns false if the routine is not one handled here.
bool serve(mig::Kobj kind, const mig::Request& rq, mig::ReplySpec& out);

// devfs: is `name` ("disk0s1", or "rdisk0s1" for the raw device) the node of a disk in
// the registry (an IOMedia with that BSD name)? Gives its device number.
bool disk_node(const char* name, bool* raw, uint32_t* rdev);

// iokit_user_client_trap(connect, index, p1..p6): a[0] is the connection's name.
uint64_t user_client_trap(const uint64_t* a);

// Before the first fork: the latest device motion, which the process that takes the host's
// samples (backboardd) writes and the FastPath clients of every process (locationd) read.
void init();

// In a fork's child: the display's swaps are shown by a thread of the parent's.
void reset_after_fork();

}  // namespace idroid::iokit
