/* SPDX-License-Identifier: GPL-2.0-or-later
 * Private x86-64 ABI between the fence supervisor and the kernel. */
#pragma once
#include <linux/types.h>

#define FENCE_ROOT "/sys/fs/bpf/linura-storage"
#define FENCE_RECEIPT FENCE_ROOT "/pin"

/* One installation per empty controller. The serial is local to this
 * installation and never reused, even after abort. The correlator is the
 * Control reservation, not a credential. */
struct storage_window
{
    __u64 serial;
    __u64 until_boot_ns;
    __u64 diskseq;
    __u64 reservation[4];
    __u32 minor;
    __u32 used;
};

struct storage_pin_receipt
{
    struct storage_window window;
    __u64 thread;
};
