/* SPDX-License-Identifier: GPL-2.0-or-later
 * Local continuity checks inside the pinned UDisks2 process. No new
 * D-Bus field, persisted handle, caller option or source of authority.
 */
#pragma once
#include <fcntl.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <linux/bpf.h>
#include <linux/fs.h>
#include <poll.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/sysmacros.h>
#include <time.h>
#include <unistd.h>
#include "storage-fence.h"

static gboolean ingress_live(int pidfd)
{
    struct pollfd peer = {.fd = pidfd, .events = POLLIN};
    return pidfd >= 0 && poll(&peer, 1, 0) == 0;
}

static guint64 ingress_time(clockid_t clock)
{
    struct timespec time = {0};
    if (clock_gettime(clock, &time) != 0 || time.tv_sec <= 0 ||
        (guint64)time.tv_sec > G_MAXUINT64 / 1000 - 1)
        return 0;
    return (guint64)time.tv_sec * 1000 + (guint64)time.tv_nsec / 1000000;
}

static gboolean ingress_fresh(const char *text, guint64 start, guint64 now)
{
    guint64 end;
    return start && now >= start && text[0] >= '1' && text[0] <= '9' &&
           g_ascii_string_to_unsigned(text, 10, 1, G_MAXUINT64, &end, NULL) && end > now &&
           end - start <= 2000;
}

static gboolean ingress_reply(const char *packet, const char *expected, guint64 boot, guint64 wall)
{
    g_auto(GStrv) fields = g_strsplit(packet, " ", 4);
    return g_strv_length(fields) == 3 && !strcmp(fields[0], expected) &&
           ingress_fresh(fields[1], boot, ingress_time(CLOCK_BOOTTIME)) &&
           ingress_fresh(fields[2], wall, ingress_time(CLOCK_REALTIME));
}

/* Preserve both original pidfds across the queue and native Polkit work.
 * The object belongs to the exact incoming message. A copy, a reconstructed
 * invocation and a second execution all lack the one-use attachment. */
#define LINURA_PENDING "linura-storage-filesystem-v1"

typedef struct
{
    uid_t uid;
    int control;
    int worker;
    guint64 boot;
    guint64 wall;
    char *packet;
    char *bound;
    char *medium;
} LinuraPending;

static void linura_finish_filesystem(gpointer data)
{
    LinuraPending *pending = data;
    close(pending->control);
    close(pending->worker);
    g_free(pending->packet);
    g_free(pending->bound);
    g_free(pending->medium);
    g_free(pending);
}

static inline void linura_track_filesystem(GDBusMessage *msg, uid_t uid, int control, int worker,
                                           const char *packet, const char *bound,
                                           const char *medium, guint64 boot, guint64 wall)
{
    LinuraPending *p = g_new(LinuraPending, 1);
    *p = (LinuraPending){uid,  control,          worker,          boot,
                         wall, g_strdup(packet), g_strdup(bound), g_strdup(medium)};
    g_object_set_data_full(G_OBJECT(msg), LINURA_PENDING, p, linura_finish_filesystem);
}

static gboolean linura_live(const LinuraPending *p, uid_t caller)
{
    return p && caller && caller == p->uid && ingress_live(p->control) && ingress_live(p->worker) &&
           ingress_reply(p->packet, p->bound, p->boot, p->wall);
}

/* Read under GObject's data lock. No borrowed pending pointer escapes or
 * races the final steal on the authorization path. */
static gpointer linura_check_pending(gpointer data, gpointer caller)
{
    return GINT_TO_POINTER(linura_live(data, *(uid_t *)caller));
}

static inline gboolean linura_precheck(GDBusMethodInvocation *invocation, uid_t caller)
{
    GDBusMessage *msg = g_dbus_method_invocation_get_message(invocation);
    return g_object_dup_data(G_OBJECT(msg), LINURA_PENDING, linura_check_pending, &caller) != NULL;
}

static inline gboolean linura_take_filesystem(GDBusMessage *msg, uid_t caller, const char *method,
                                              const char *medium, GError **error)
{
    LinuraPending *p = g_object_steal_data(G_OBJECT(msg), LINURA_PENDING);
    gboolean ok = !g_strcmp0(method, g_dbus_message_get_member(msg)) && linura_live(p, caller) &&
                  medium && !g_strcmp0(medium, p->medium);
    if (p)
        linura_finish_filesystem(p);
    if (!ok)
        g_set_error_literal(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED,
                            "Storage invocation unavailable");
    return ok;
}

static inline char *linura_medium(guint64 device, guint64 sequence, guint64 size)
{
    static const char domain[] = "linura.storage.ext4.v1";
    const guint64 fields[] = {GUINT64_TO_BE(device), GUINT64_TO_BE(sequence), GUINT64_TO_BE(size)};
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    if (!device || !sequence || !size)
        return NULL;
    g_checksum_update(sum, (const guchar *)domain, sizeof(domain));
    g_checksum_update(sum, (const guchar *)fields, sizeof(fields));
    return g_strdup(g_checksum_get_string(sum));
}

/* Only the guarded provider opens a block description, after native policy.
 * The handler retains it across the library call. It is not an exclusive
 * lease and cannot prevent a competing path replacement on its own. */
static inline char *linura_pin_medium(const char *device, guint64 expected, guint64 size, int *pin)
{
    struct stat st, opened;
    guint64 sequence = 0, bytes = 0;
    g_autofd int node = -1;
    g_autofd int fd = -1;
    g_autofree char *path = NULL;
    int ro = 0;
    if (!device || !g_str_has_prefix(device, "/dev/sd") || !device[7] ||
        strspn(device + 7, "abcdefghijklmnopqrstuvwxyz") != strlen(device + 7))
        return NULL;
    node = open(device, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    if (node < 0 || fstat(node, &st) || !S_ISBLK(st.st_mode) || st.st_rdev != expected)
        return NULL;
    path = g_strdup_printf("/proc/self/fd/%d", node);
    fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0 || fstat(fd, &opened) || opened.st_dev != st.st_dev || opened.st_ino != st.st_ino ||
        !S_ISBLK(opened.st_mode) || opened.st_rdev != expected ||
        ioctl(fd, BLKGETDISKSEQ, &sequence) || ioctl(fd, BLKROGET, &ro) || ro != 1 ||
        ioctl(fd, BLKGETSIZE64, &bytes) || bytes != size)
        return NULL;
    *pin = fd;
    fd = -1;
    return linura_medium(expected, sequence, bytes);
}

/* Read only the kernel's projection for the current pin. Check the ABI
 * before BPF_MAP_LOOKUP_ELEM, which copies the map's entire value. Then
 * challenge the live file again so a stale receipt after revocation or
 * keeper loss cannot release a call. No map write or privileged fallback. */
static inline gboolean linura_fenced_pin(int pin, const char *method, const char *bound)
{
    struct storage_pin_receipt proof = {0};
    struct storage_window *w = &proof.window;
    struct bpf_map_info info = {0};
    struct stat st;
    guint64 sequence = 0;
    guint64 thread = ((guint64)getpid() << 32) | (guint32)gettid();
    guint64 serial = !g_strcmp0(method, "Mount") ? 1 : !g_strcmp0(method, "Unmount") ? 2 : 0;
    guint64 now;
    guint32 key = 0;
    const guint8 *bytes = (const guint8 *)w->reservation;
    const char digits[] = "0123456789abcdef";
    union bpf_attr attr = {.pathname = (guintptr)FENCE_RECEIPT, .file_flags = BPF_F_RDONLY};
    g_autofd int fd = -1;
    if (pin < 0 || !serial || !bound || strlen(bound) != 64 || fstat(pin, &st) ||
        !S_ISBLK(st.st_mode))
        return FALSE;
    fd = (int)syscall(SYS_bpf, BPF_OBJ_GET, &attr, sizeof(attr));
    if (fd < 0 || (fcntl(fd, F_GETFL) & O_ACCMODE) != O_RDONLY)
        return FALSE;
    attr = (union bpf_attr){
        .info = {.bpf_fd = (guint32)fd, .info_len = sizeof(info), .info = (guintptr)&info}};
    if (syscall(SYS_bpf, BPF_OBJ_GET_INFO_BY_FD, &attr, sizeof(attr)) ||
        info.type != BPF_MAP_TYPE_HASH || info.map_flags != 0 || info.key_size != sizeof(key) ||
        info.value_size != sizeof(proof) || info.max_entries != 1)
        return FALSE;
    attr =
        (union bpf_attr){.map_fd = (guint32)fd, .key = (guintptr)&key, .value = (guintptr)&proof};
    if (syscall(SYS_bpf, BPF_MAP_LOOKUP_ELEM, &attr, sizeof(attr)) || proof.thread != thread ||
        w->used != 1 || serial != w->serial || !w->diskseq || st.st_rdev != makedev(8, w->minor))
        return FALSE;
    for (gsize i = 0; i < sizeof(w->reservation); ++i)
        if (bound[2 * i] != digits[bytes[i] >> 4] || bound[2 * i + 1] != digits[bytes[i] & 15])
            return FALSE;
    if (ioctl(pin, BLKGETDISKSEQ, &sequence) || sequence != w->diskseq)
        return FALSE;
    now = ingress_time(CLOCK_BOOTTIME);
    return now && now < w->until_boot_ns / 1000000 && w->until_boot_ns / 1000000 - now <= 2000;
}

static gpointer linura_pin_binding(gpointer data, gpointer caller)
{
    LinuraPending *p = data;
    return linura_live(p, *(uid_t *)caller) ? g_strdup(p->bound) : NULL;
}

static inline gboolean linura_take_device(GDBusMethodInvocation *invocation, uid_t caller,
                                          const char *method, const char *device, guint64 number,
                                          guint64 size, int *pin, GError **error)
{
    GDBusMessage *msg = g_dbus_method_invocation_get_message(invocation);
    g_autofree char *bound =
        g_object_dup_data(G_OBJECT(msg), LINURA_PENDING, linura_pin_binding, &caller);
    g_autofree char *medium = NULL;
    if (bound)
        medium = linura_pin_medium(device, number, size, pin);
    if (medium && !linura_fenced_pin(*pin, method, bound))
        g_clear_pointer(&medium, g_free);
    return linura_take_filesystem(msg, caller, method, medium, error);
}

static inline gboolean linura_transient_point(const char *point)
{
    const char *prefix = "/run/media/";
    g_auto(GStrv) parts = NULL;
    if (!point || strlen(point) > 160 || !g_str_has_prefix(point, prefix) ||
        !g_utf8_validate(point, -1, NULL))
        return FALSE;
    parts = g_strsplit(point + strlen(prefix), "/", 3);
    if (g_strv_length(parts) != 2)
        return FALSE;
    for (char **s = parts; *s; ++s) {
        if (!**s || !strcmp(*s, ".") || !strcmp(*s, ".."))
            return FALSE;
        for (const char *c = *s; *c; c = g_utf8_next_char(c))
            if (g_unichar_iscntrl(g_utf8_get_char(c)))
                return FALSE;
    }
    return TRUE;
}

/* Retain the native defaults check below, then supply the sole supported
 * option set at the libblockdev call. No client-provided options, helper
 * fallback, write upgrade or journal replay on a read-only medium. */
#define LINURA_EXT4_OPTIONS "uhelper=udisks2,nodev,nosuid,errors=remount-ro,ro,noexec,noload"

static inline gboolean linura_read_only_ext4(gboolean read_only, const char *type)
{
    return read_only && !g_strcmp0(type, "ext4");
}

static inline gboolean linura_mount_target(const char *point, gboolean persistent, const char *type,
                                           const char *driver, const char *options)
{
    return !persistent && linura_transient_point(point) && !g_strcmp0(type, "ext4") &&
           !g_strcmp0(driver, type) &&
           !g_strcmp0(options, "uhelper=udisks2,nodev,nosuid,errors=remount-ro");
}

static inline gboolean linura_mounted_by(uid_t caller, uid_t owner, gboolean fstab,
                                         const char *record, const char *const *points)
{
    return caller && caller == owner && !fstab && linura_transient_point(record) && points &&
           points[0] && !points[1] && !strcmp(record, points[0]);
}
