/* SPDX-License-Identifier: GPL-2.0-or-later
 * Private, single-threaded supervisor mechanism. No command, socket,
 * user-supplied path, policy decision, or permission to expose a device.
 * The trusted installation must prevent other tasks administering BPF,
 * entering this process or holding its map descriptors. */
#pragma once
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <sys/pidfd.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include "storage-fence.h"

#define FENCE_IMAGE "/usr/lib/linura/storage-fence.bpf.o"

static const char *const fence_programs[] = {
    "storage_open",   "storage_post", "storage_free",    "storage_ioctl",
    "storage_compat", "storage_io",   "storage_receive", "storage_map",
    "storage_inode",  "storage_exec", "storage_exit",
};
#define FENCE_SIZE (sizeof(fence_programs) / sizeof(*fence_programs))

struct storage_fence
{
    struct bpf_object *object;
    struct bpf_link *links[FENCE_SIZE];
    int windows, keepers, handlers, nodes, readers, receipt;
    int keeper, handler, node;
    pid_t supervisor;
    struct storage_window last;
    bool active, draining, failed;
};

static inline __u64 fence_now(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_BOOTTIME, &ts) || ts.tv_sec < 0)
        return 0;
    return (__u64)ts.tv_sec * 1000000000 + ts.tv_nsec;
}

static inline bool fence_intact(const struct storage_fence *f)
{
    if (f->failed || f->supervisor != getpid() || gettid() != getpid())
        return false;
    struct bpf_obj_get_opts opts = {.sz = sizeof(opts), .file_flags = BPF_F_RDONLY};
    int evidence = bpf_obj_get_opts(FENCE_RECEIPT, &opts);
    if (evidence < 0)
        return false;
    struct bpf_map_info installed = {0}, original = {0};
    __u32 length = sizeof(installed);
    int status = bpf_map_get_info_by_fd(evidence, &installed, &length);
    close(evidence);
    length = sizeof(original);
    if (status || bpf_map_get_info_by_fd(f->receipt, &original, &length) || !original.id ||
        original.id != installed.id)
        return false;
    for (size_t i = 0; i < FENCE_SIZE; ++i) {
        struct bpf_link_info held = {0}, pinned = {0};
        __u32 size = sizeof(held);
        int fd = bpf_obj_get(bpf_link__pin_path(f->links[i]));
        if (fd < 0)
            return false;
        int result = bpf_link_get_info_by_fd(fd, &pinned, &size);
        close(fd);
        struct bpf_program *prog = bpf_object__find_program_by_name(f->object, fence_programs[i]);
        struct bpf_prog_info loaded = {0};
        size = sizeof(loaded);
        if (!prog || bpf_prog_get_info_by_fd(bpf_program__fd(prog), &loaded, &size) ||
            loaded.id != pinned.prog_id)
            return false;
        size = sizeof(held);
        if (result || bpf_link_get_info_by_fd(bpf_link__fd(f->links[i]), &held, &size) ||
            !held.id || !held.prog_id || held.id != pinned.id || held.prog_id != pinned.prog_id)
            return false;
    }
    return true;
}

/* Once per boot before attachment. A partial installation must abort
 * startup. Never detach pinned links, even on failure or keeper death. */
static inline bool fence_install(struct storage_fence *f)
{
    *f = (struct storage_fence){.failed = true};
    if (geteuid() || gettid() != getpid() || mkdir(FENCE_ROOT, 0700))
        return false;
    f->object = bpf_object__open_file(FENCE_IMAGE, NULL);
    if (!f->object || bpf_object__load(f->object))
        return false;
    for (size_t i = 0; i < FENCE_SIZE; ++i) {
        char path[128];
        struct bpf_program *p = bpf_object__find_program_by_name(f->object, fence_programs[i]);
        int n = snprintf(path, sizeof(path), FENCE_ROOT "/%s", fence_programs[i]);
        if (!p || n <= 0 || (size_t)n >= sizeof(path))
            return false;
        f->links[i] = bpf_program__attach(p);
        if (!f->links[i] || bpf_link__pin(f->links[i], path))
            return false;
    }
    f->keeper = pidfd_open(getpid(), 0);
    f->supervisor = getpid();
    f->windows = bpf_object__find_map_fd_by_name(f->object, "windows");
    f->handlers = bpf_object__find_map_fd_by_name(f->object, "handlers");
    f->keepers = bpf_object__find_map_fd_by_name(f->object, "keepers");
    f->nodes = bpf_object__find_map_fd_by_name(f->object, "nodes");
    f->readers = bpf_object__find_map_fd_by_name(f->object, "readers");
    f->receipt = bpf_object__find_map_fd_by_name(f->object, "receipt");
    if (f->keeper < 0 || f->windows < 0 || f->handlers < 0 || f->keepers < 0 || f->nodes < 0 ||
        f->readers < 0 || f->receipt < 0 || bpf_map_freeze(f->readers) ||
        bpf_map_freeze(f->receipt) || bpf_obj_pin(f->receipt, FENCE_RECEIPT) ||
        chmod(FENCE_RECEIPT, 0400))
        return false;
    f->failed = false;
    return fence_intact(f);
}

static inline bool fence_empty(const struct storage_fence *f)
{
    __u32 key = 0;
    __u64 count;
    struct storage_pin_receipt proof;
    return !bpf_map_lookup_elem(f->readers, &key, &count) && !count &&
           bpf_map_lookup_elem(f->receipt, &key, &proof) && errno == ENOENT;
}

/* Input handles must already be authenticated by the supervisor. Duplicate
 * the originals, never reopen a numeric PID or an untrusted device path.
 * Each approved invocation gets at most one pin within its original cutoff.
 * The restricted pair admits one Mount pin followed by one Unmount pin. */
static inline bool fence_arm(struct storage_fence *f, int thread_pidfd, int devnode,
                             const struct storage_window *request)
{
    struct stat st, retained;
    int flags = fcntl(devnode, F_GETFL);
    __u64 now = fence_now();
    const __u64 *id = request->reservation;
    if (f->active || f->draining || !fence_intact(f) || !now || request->used ||
        request->serial != f->last.serial + 1 || request->serial > 2 || !request->diskseq ||
        !(id[0] | id[1] | id[2] | id[3]) ||
        !memcmp(id, f->last.reservation, sizeof(request->reservation)) ||
        request->until_boot_ns <= now || request->until_boot_ns - now > 2000000000ULL ||
        request->minor > 240 || (request->minor & 15) ||
        (f->last.serial &&
         (f->last.diskseq != request->diskseq || f->last.minor != request->minor)) ||
        fstat(devnode, &st) || !S_ISBLK(st.st_mode) || st.st_rdev != makedev(8, request->minor) ||
        flags < 0 || !(flags & O_PATH) || !fence_empty(f) ||
        (f->last.serial && (fstat(f->node, &retained) || st.st_ino != retained.st_ino ||
                            st.st_dev != retained.st_dev)))
        return false;
    f->failed = true;
    f->handler = fcntl(thread_pidfd, F_DUPFD_CLOEXEC, 3);
    if (!f->last.serial)
        f->node = fcntl(devnode, F_DUPFD_CLOEXEC, 3);
    if (f->handler < 0 || f->node < 0 ||
        bpf_map_update_elem(f->keepers, &f->keeper, &request->serial, BPF_NOEXIST) ||
        bpf_map_update_elem(f->handlers, &f->handler, &request->serial, BPF_NOEXIST) ||
        bpf_map_update_elem(f->nodes, &f->node, &request->serial, BPF_NOEXIST))
        return false;
    f->last = *request;
    now = fence_now();
    if (!now || now >= request->until_boot_ns ||
        bpf_map_update_elem(f->windows, &request->serial, request, BPF_NOEXIST))
        return false;
    f->failed = false;
    f->active = true;
    return true;
}

/* Close first, including on an expired window. Never delete another
 * attempt's restrictions. A positive result is not a drain acknowledgement. */
static inline bool fence_revoke(struct storage_fence *f, __u64 serial)
{
    if (!f->active || serial != f->last.serial || f->supervisor != getpid() || gettid() != getpid())
        return false;
    f->active = false;
    f->draining = true;
    if (bpf_map_delete_elem(f->windows, &serial))
        f->failed = true;
    return fence_intact(f);
}

/* This only drains the guarded provider pin. It cannot certify an unmount
 * or discharge kernel mount references. A failed drain retains the fence. */
static inline bool fence_drained(struct storage_fence *f, __u64 serial)
{
    if (!f->draining || serial != f->last.serial || !fence_intact(f) || !fence_empty(f))
        return false;
    if (bpf_map_delete_elem(f->keepers, &f->keeper) ||
        bpf_map_delete_elem(f->handlers, &f->handler) || bpf_map_delete_elem(f->nodes, &f->node)) {
        f->failed = true;
        return false;
    }
    close(f->handler);
    if (serial == 2)
        close(f->node);
    f->draining = false;
    return true;
}
