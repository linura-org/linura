/* SPDX-License-Identifier: GPL-2.0-or-later
 * Additional restriction for the provider's metadata pin. Install while
 * both hubs are empty. Never remove the USB/SG cgroup restrictions. Does
 * not authorize driver binding, filesystem probing, or a mount syscall. */
#include <stddef.h>
#include <linux/bpf.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>
#include "storage-fence.h"

char LICENSE[] SEC("license") = "GPL";

struct super_block
{
    __u32 s_dev;
} __attribute__((preserve_access_index));
struct inode
{
    __u16 i_mode;
    __u32 i_rdev;
    struct super_block *i_sb;
} __attribute__((preserve_access_index));
struct gendisk
{
    __u64 diskseq;
} __attribute__((preserve_access_index));
struct block_device
{
    struct gendisk *bd_disk;
    __u32 bd_dev;
} __attribute__((preserve_access_index));
struct bdev_inode
{
    struct block_device bdev;
    struct inode vfs_inode;
} __attribute__((preserve_access_index));
struct address_space
{
    struct inode *host;
} __attribute__((preserve_access_index));
struct file
{
    struct inode *f_inode;
    unsigned int f_mode;
    struct address_space *f_mapping;
} __attribute__((preserve_access_index));

/* PID reuse and a new devtmpfs inode at the same path cannot inherit the
 * window. The supervisor uses pidfds and O_PATH descriptors as map keys. */
struct
{
    __uint(type, BPF_MAP_TYPE_TASK_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, __u64);
} handlers SEC(".maps"), keepers SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_INODE_STORAGE);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, int);
    __type(value, __u64);
} nodes SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __uint(max_entries, 1);
    __type(key, __u64);
    __type(value, struct storage_window);
} windows SEC(".maps");

/* Count descriptions, not descriptor numbers. No file address is exported
 * to userspace. A full table, lost callback or unknown state fails shut. */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(map_flags, BPF_F_WRONLY);
    __uint(max_entries, 1);
    __type(key, __u64);
    __type(value, __u64);
} held SEC(".maps");

struct
{
    __uint(type, BPF_MAP_TYPE_ARRAY);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, __u64);
} readers SEC(".maps");

/* The provider can read only this projection. No mutable BPF object is
 * shared with the daemon. A receipt alone never proves continued access. */
struct
{
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 1);
    __type(key, __u32);
    __type(value, struct storage_pin_receipt);
} receipt SEC(".maps");

static __always_inline int scsi(__u32 dev)
{
    __u32 major = dev >> 20;
    return major == 8 || (major >= 65 && major <= 71) || (major >= 128 && major <= 135);
}

static __always_inline int disk(struct inode *node)
{
    return (node->i_mode & 0170000) == 0060000 && scsi(node->i_rdev);
}

static __always_inline struct storage_window *current_window(struct inode *node)
{
    __u64 *task = bpf_task_storage_get(&handlers, bpf_get_current_task_btf(), NULL, 0);
    __u64 *inode = bpf_inode_storage_get(&nodes, node, NULL, 0);
    if (!task || !inode || !*task || *task != *inode)
        return NULL;
    struct storage_window *w = bpf_map_lookup_elem(&windows, task);
    if (!w || w->serial != *task || w->minor > 240 || (w->minor & 15) ||
        node->i_rdev != ((8U << 20) | w->minor) || bpf_ktime_get_boot_ns() >= w->until_boot_ns)
        return NULL;
    return w;
}

SEC("lsm/file_open")
int BPF_PROG(storage_open, struct file *file, int ret)
{
    if (ret)
        return ret;
    struct inode *node = file->f_inode;
    if (scsi(node->i_sb->s_dev))
        return -EPERM;
    if (!disk(node))
        return 0;
    __u32 zero = 0;
    __u64 *count = bpf_map_lookup_elem(&readers, &zero);
    if (!count || (file->f_mode & 3) != 1)
        return -EPERM;
    /* Increment BEFORE consulting the revocable grant. The keeper removes
     * the grant BEFORE reading the counter. Only final file destruction
     * discharges a successful open, including a queued SCM_RIGHTS copy. */
    __sync_fetch_and_add(count, 1);
    struct storage_window *w = current_window(node);
    __u64 key = (__u64)file;
    if (w && __sync_val_compare_and_swap(&w->used, 0, 1) == 0 &&
        !bpf_map_update_elem(&held, &key, &w->serial, BPF_NOEXIST))
        return 0;
    __sync_fetch_and_sub(count, 1);
    return -EPERM;
}

/* After blkdev_open, f_mapping names the opened block device, independently
 * of the lookup path. Check its actual incarnation before returning the fd. */
SEC("lsm/file_post_open")
int BPF_PROG(storage_post, struct file *file, int mask, int ret)
{
    if (ret || !disk(file->f_inode))
        return ret;
    struct storage_window *w = current_window(file->f_inode);
    if (!w || !w->diskseq)
        return -EPERM;
    struct inode *host = file->f_mapping->host;
    struct bdev_inode *opened = (void *)host - bpf_core_field_offset(struct bdev_inode, vfs_inode);
    if (BPF_CORE_READ(opened, bdev.bd_dev) != file->f_inode->i_rdev ||
        BPF_CORE_READ(opened, bdev.bd_disk, diskseq) != w->diskseq)
        return -EPERM;
    __u32 zero = 0;
    struct storage_pin_receipt proof = {.window = *w, .thread = bpf_get_current_pid_tgid()};
    return bpf_map_update_elem(&receipt, &zero, &proof, BPF_NOEXIST) ? -EPERM : 0;
}

SEC("lsm/file_free_security")
int BPF_PROG(storage_free, struct file *file)
{
    __u64 key = (__u64)file;
    if (!bpf_map_delete_elem(&held, &key)) {
        __u32 zero = 0;
        bpf_map_delete_elem(&receipt, &zero);
        __u64 *count = bpf_map_lookup_elem(&readers, &zero);
        if (count)
            __sync_fetch_and_sub(count, 1);
    }
    return 0;
}

SEC("lsm/file_ioctl")
int BPF_PROG(storage_ioctl, struct file *file, unsigned int command, unsigned long arg, int ret)
{
    if (ret || !disk(file->f_inode))
        return ret;
    __u64 key = (__u64)file;
    __u64 *serial = bpf_map_lookup_elem(&held, &key);
    struct storage_window *w = current_window(file->f_inode);
    if (!w || !serial || w->serial != *serial ||
        (command != BLKGETDISKSEQ && command != BLKGETSIZE64 && command != BLKROGET))
        return -EPERM;
    return 0;
}

SEC("lsm/file_ioctl_compat")
int BPF_PROG(storage_compat, struct file *file, unsigned int cmd, unsigned long arg, int ret)
{
    return ret || !disk(file->f_inode) ? ret : -EPERM;
}

SEC("lsm/file_permission")
int BPF_PROG(storage_io, struct file *file, int mask, int ret)
{
    return ret || !disk(file->f_inode) ? ret : -EPERM;
}

SEC("lsm/file_receive")
int BPF_PROG(storage_receive, struct file *file, int ret)
{
    return ret || !disk(file->f_inode) ? ret : -EPERM;
}

SEC("lsm/mmap_file")
int BPF_PROG(storage_map, struct file *file, unsigned long req, unsigned long prot,
             unsigned long flags, int ret)
{
    return ret || !file || !disk(file->f_inode) ? ret : -EPERM;
}

/* Mounted content has no consumer grant in the metadata profile. */
SEC("lsm/inode_permission")
int BPF_PROG(storage_inode, struct inode *node, int mask, int ret)
{
    return ret || !scsi(node->i_sb->s_dev) ? ret : -EPERM;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(storage_exec, struct linux_binprm *bprm, int ret)
{
    struct task_struct *task = bpf_get_current_task_btf();
    if (ret)
        return ret;
    return bpf_task_storage_get(&handlers, task, NULL, 0) ||
                   bpf_task_storage_get(&keepers, task, NULL, 0)
               ? -EPERM
               : 0;
}

SEC("tp_btf/sched_process_exit")
int BPF_PROG(storage_exit, struct task_struct *task)
{
    __u64 *serial = bpf_task_storage_get(&keepers, task, NULL, 0);
    if (serial)
        bpf_map_delete_elem(&windows, serial);
    return 0;
}
