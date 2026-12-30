/* SPDX-License-Identifier: GPL-2.0-or-later
 * Built into the opt-in UDisks2 provider before creation of the daemon.
 * No D-Bus proxy, identity forwarding, policy decision or dispatch retry.
 */
#pragma once
#include <fcntl.h>
#include <gio/gio.h>
#include <glib-unix.h>
#include <poll.h>
#include <pwd.h>
#include <stddef.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#include "linura-filesystem.h"

#define INGRESS "linura.storage.ingress.v1"
#define WORKER "linura.storage.worker.v1."
#define PACKET_SIZE 256
#define UDISKS "org.freedesktop.UDisks2"
#define CONTROL_IMAGE "/usr/lib/linura/linura-authorityd"
#define CONTROL_CGROUP "0::/system.slice/linura-authorityd.service\n"

static char *ingress_hash(const char *const fields[])
{
    g_autoptr(GChecksum) sum = g_checksum_new(G_CHECKSUM_SHA256);
    g_checksum_update(sum, (const guchar *)INGRESS, sizeof(INGRESS));
    for (; *fields; ++fields)
        g_checksum_update(sum, (const guchar *)*fields, (gssize)strlen(*fields) + 1);
    return g_strdup(g_checksum_get_string(sum));
}

/* The broker supplies sender. Only a direct call to this unique owner with
 * the worker's one fixed noninteractive option can reach the rendezvous. */
static char *ingress_request(const char *guid, const char *owner, GDBusMessage *msg)
{
    const char *sender = g_dbus_message_get_sender(msg);
    const char *path = g_dbus_message_get_path(msg);
    const char *interface = g_dbus_message_get_interface(msg);
    const char *method = g_dbus_message_get_member(msg);
    GVariant *body = g_dbus_message_get_body(msg);
    gboolean fs, drive, no_interaction = FALSE;
    g_autoptr(GVariant) options = NULL;
    if (!guid || !owner || !sender || !path || !interface || !method ||
        !g_dbus_is_unique_name(sender) || !g_dbus_is_unique_name(owner) ||
        g_strcmp0(owner, g_dbus_message_get_destination(msg)) ||
        g_dbus_message_get_message_type(msg) != G_DBUS_MESSAGE_TYPE_METHOD_CALL ||
        g_dbus_message_get_flags(msg) != G_DBUS_MESSAGE_FLAGS_NONE ||
        g_dbus_message_get_num_unix_fds(msg) || g_dbus_message_get_unix_fd_list(msg) || !body ||
        !g_variant_is_of_type(body, G_VARIANT_TYPE("(a{sv})")) || !g_variant_is_normal_form(body))
        return NULL;
    fs = !strcmp(interface, UDISKS ".Filesystem") &&
         (!strcmp(method, "Mount") || !strcmp(method, "Unmount")) &&
         g_str_has_prefix(path, "/org/freedesktop/UDisks2/block_devices/");
    drive = !strcmp(interface, UDISKS ".Drive") &&
            (!strcmp(method, "Eject") || !strcmp(method, "PowerOff")) &&
            g_str_has_prefix(path, "/org/freedesktop/UDisks2/drives/");
    options = g_variant_get_child_value(body, 0);
    if ((!fs && !drive) || g_variant_n_children(options) != 1 ||
        !g_variant_lookup(options, "auth.no_user_interaction", "b", &no_interaction) ||
        !no_interaction)
        return NULL;
    return ingress_hash((const char *[]){guid, owner, sender, path, interface, method, NULL});
}

/* The managed profile requires unified cgroup v2 with a nondelegated
 * system unit, protected image and systemd-owned state directory. */
static gboolean ingress_control(const struct ucred *peer, int pidfd)
{
    struct stat state, image, proc;
    g_autofree char *exe = g_strdup_printf("/proc/%d/exe", peer->pid);
    g_autofree char *group = g_strdup_printf("/proc/%d/cgroup", peer->pid);
    g_autofree char *content = NULL;
    gsize length = 0;
    if (!peer->uid || !peer->gid || peer->pid <= 1 || !ingress_live(pidfd))
        return FALSE;
    return lstat("/var/lib/linura-authority", &state) == 0 && S_ISDIR(state.st_mode) &&
           !(state.st_mode & 0077) && state.st_uid == peer->uid && state.st_gid == peer->gid &&
           lstat(CONTROL_IMAGE, &image) == 0 && S_ISREG(image.st_mode) && image.st_uid == 0 &&
           image.st_nlink == 1 && !(image.st_mode & 0022) && stat(exe, &proc) == 0 &&
           image.st_dev == proc.st_dev && image.st_ino == proc.st_ino &&
           g_file_get_contents(group, &content, &length, NULL) &&
           length == sizeof(CONTROL_CGROUP) - 1 && !memcmp(content, CONTROL_CGROUP, length) &&
           ingress_live(pidfd);
}

/* Credentials at connect time alone survive fork and descriptor passing.
 * Require the kernel's sender credentials on this specific datagram too. */
static gboolean ingress_receive(int fd, struct ucred peer, char data[PACKET_SIZE])
{
    union {
        struct cmsghdr header;
        char bytes[CMSG_SPACE(sizeof(peer))];
    } buffer = {0};
    struct pollfd channel = {.fd = fd, .events = POLLIN};
    struct iovec iov = {.iov_base = data, .iov_len = PACKET_SIZE - 1};
    struct msghdr msg = {
        .msg_iov = &iov, .msg_iovlen = 1, .msg_control = &buffer, .msg_controllen = sizeof(buffer)};
    ssize_t n = recvmsg(fd, &msg, MSG_CMSG_CLOEXEC | MSG_DONTWAIT);
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    if (n <= 0 || msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC) || memchr(data, 0, (size_t)n) || !c ||
        c->cmsg_level != SOL_SOCKET || c->cmsg_type != SCM_CREDENTIALS ||
        c->cmsg_len != CMSG_LEN(sizeof(peer)) || CMSG_NXTHDR(&msg, c) ||
        memcmp(CMSG_DATA(c), &peer, sizeof(peer)))
        return FALSE;
    data[n] = 0;
    return poll(&channel, 1, 0) == 0;
}

static char *ingress_binding(const char *call, const char *name, struct ucred worker)
{
    g_autofree char *uid = g_strdup_printf("%u", worker.uid);
    g_autofree char *pid = g_strdup_printf("%d", worker.pid);
    return ingress_hash((const char *[]){call, name, uid, pid, NULL});
}

/* A released worker publishes exactly one abstract listener. Its address
 * identifies the exchange, never the subject. Check the kernel credentials
 * captured at listen time against Control's independent broker binding. */
static char *ingress_worker(int fd, const char *packet, const char *call, guint64 boot,
                            guint64 wall, int *pidfd, uid_t *uid)
{
    struct ucred worker = {0};
    socklen_t len = sizeof(worker), size = sizeof(*pidfd);
    g_autofree char *bound = NULL;
    g_autofree char *name = NULL;
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    int n;
    if (fd < 0 || strspn(packet, "0123456789abcdef") != 64 || packet[64] != ' ')
        return NULL;
    name = g_strndup(packet, 64);
    n = g_snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, WORKER "%s", name);
    if (n != (int)sizeof(WORKER) - 1 + 64 ||
        connect(fd, (struct sockaddr *)&addr,
                (socklen_t)(offsetof(struct sockaddr_un, sun_path) + 1 + (size_t)n)))
        return NULL;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &worker, &len) || len != sizeof(worker) ||
        !worker.uid || !worker.gid || worker.pid <= 1 ||
        getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, pidfd, &size) || size != sizeof(*pidfd) ||
        !ingress_live(*pidfd))
        return NULL;
    bound = ingress_binding(call, name, worker);
    if (!ingress_reply(packet + 65, bound, boot, wall))
        return NULL;
    *uid = worker.uid;
    return g_steal_pointer(&bound);
}

/* The block commitment precedes the existing one-shot worker packet only
 * for filesystem methods. The worker independently computes this binding. */
static char *ingress_filesystem(char packet[PACKET_SIZE], const char *request)
{
    if (strspn(packet, "0123456789abcdef") != 64 || packet[64] != ' ')
        return NULL;
    packet[64] = 0;
    return ingress_hash((const char *[]){request, packet, NULL});
}

/* Consume a single connection even on mismatch or lost acknowledgement.
 * No cached method permission and no address derived from the caller. */
static gboolean ingress_exchange(int listener, const char *expected, GDBusMessage *msg)
{
    guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
    g_autofd int fd = accept4(listener, NULL, NULL, SOCK_CLOEXEC | SOCK_NONBLOCK);
    struct ucred peer = {0};
    socklen_t len = sizeof(peer);
    g_autofd int pidfd = -1;
    socklen_t size = sizeof(pidfd);
    char data[PACKET_SIZE] = {0};
    char *reservation = data;
    g_autofree char *scoped = NULL;
    g_autofd int worker = -1;
    uid_t uid = 0;
    g_autofd int worker_pidfd = -1;
    g_autofree char *bound = NULL;
    if (fd < 0 || getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &peer, &len) || len != sizeof(peer) ||
        getsockopt(fd, SOL_SOCKET, SO_PEERPIDFD, &pidfd, &size) || size != sizeof(pidfd) ||
        !ingress_control(&peer, pidfd))
        return FALSE;
    /* Never wait for Control on GDBus's I/O thread. The restricted
     * reservation packet must already precede the worker release. */
    if (!ingress_receive(fd, peer, data) || !ingress_control(&peer, pidfd))
        return FALSE;
    if (g_str_equal(g_dbus_message_get_interface(msg), UDISKS ".Filesystem")) {
        scoped = ingress_filesystem(data, expected);
        if (!scoped)
            return FALSE;
        reservation += 65;
        expected = scoped;
    }
    worker = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    bound = ingress_worker(worker, reservation, expected, boot, wall, &worker_pidfd, &uid);
    if (!bound || !ingress_live(pidfd) || !ingress_live(worker_pidfd) ||
        send(worker, bound, 64, MSG_NOSIGNAL) != 64 || send(fd, bound, 64, MSG_NOSIGNAL) != 64 ||
        !ingress_live(pidfd) || !ingress_live(worker_pidfd) ||
        !ingress_reply(reservation + 65, bound, boot, wall))
        return FALSE;
    if (g_str_equal(g_dbus_message_get_interface(msg), UDISKS ".Filesystem")) {
        linura_track_filesystem(msg, uid, pidfd, worker_pidfd, reservation + 65, bound, data, boot,
                                wall);
        pidfd = worker_pidfd = -1;
    }
    return TRUE;
}

static GDBusMessage *ingress_filter(GDBusConnection *bus, GDBusMessage *msg, gboolean incoming,
                                    gpointer listener)
{
    g_autofree char *request = NULL;
    if (!incoming || g_dbus_message_get_message_type(msg) != G_DBUS_MESSAGE_TYPE_METHOD_CALL)
        return msg;
    request = ingress_request(g_dbus_connection_get_guid(bus),
                              g_dbus_connection_get_unique_name(bus), msg);
    if (request && ingress_exchange(GPOINTER_TO_INT(listener), request, msg))
        return msg;
    /* Never execute even an unrecognized or newly added method by default. */
    if (!(g_dbus_message_get_flags(msg) & G_DBUS_MESSAGE_FLAGS_NO_REPLY_EXPECTED)) {
        g_autoptr(GDBusMessage) denial = g_dbus_message_new_method_error_literal(
            msg, "org.freedesktop.DBus.Error.AccessDenied", "Managed storage method unavailable");
        if (denial)
            g_dbus_connection_send_message(bus, denial, G_DBUS_SEND_MESSAGE_FLAGS_NONE, NULL, NULL);
    }
    g_object_unref(msg);
    return NULL;
}

static void ingress_destroy(gpointer listener)
{
    close(GPOINTER_TO_INT(listener));
}

/* A socket descriptor refers to sockfs. Pin its separate filesystem inode
 * under the protected parent before either metadata change. Never fall
 * back to following the name when the kernel lacks AT_EMPTY_PATH. */
static gboolean ingress_secure_node(int node, const char *path, gid_t group)
{
    struct stat mode, visible;
    return node >= 0 && !fstat(node, &mode) && S_ISSOCK(mode.st_mode) && mode.st_uid == geteuid() &&
           mode.st_nlink == 1 && !fchownat(node, "", (uid_t)-1, group, AT_EMPTY_PATH) &&
           !syscall(SYS_fchmodat2, node, "", 0660, AT_EMPTY_PATH) && !fstat(node, &mode) &&
           mode.st_uid == geteuid() && mode.st_gid == group && mode.st_nlink == 1 &&
           (mode.st_mode & 07777) == 0660 && !lstat(path, &visible) &&
           visible.st_dev == mode.st_dev && visible.st_ino == mode.st_ino;
}

static gboolean ingress_listen(GDBusConnection *bus, const char *path, gid_t group)
{
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    g_autofd int node = -1;
    int enabled = 1;
    g_autofd int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0 || g_strlcpy(addr.sun_path, path, sizeof(addr.sun_path)) >= sizeof(addr.sun_path) ||
        setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)) ||
        bind(fd, (struct sockaddr *)&addr, sizeof(addr)))
        return FALSE;
    /* Publish the socket for the private service group before listening.
     * Never replace an existing endpoint or accept an untrusted backlog. */
    node = open(path, O_PATH | O_NOFOLLOW | O_CLOEXEC);
    if (!ingress_secure_node(node, path, group) || listen(fd, 1) ||
        !g_dbus_connection_add_filter(bus, ingress_filter, GINT_TO_POINTER(fd), ingress_destroy))
        return FALSE;
    fd = -1;
    return TRUE;
}

static gboolean ingress_install(GDBusConnection *bus)
{
    const char *guid = g_dbus_connection_get_guid(bus);
    const char *owner = g_dbus_connection_get_unique_name(bus);
    struct passwd entry, *user = NULL;
    char data[16384];
    struct stat dir;
    g_autofree char *id = NULL;
    g_autofree char *path = NULL;
    if (!guid || !owner || !g_dbus_is_guid(guid) || !g_dbus_is_unique_name(owner) ||
        geteuid() != 0 || getegid() != 0 || lstat("/run", &dir) || !S_ISDIR(dir.st_mode) ||
        dir.st_uid || (dir.st_mode & 0022) ||
        getpwnam_r("linura-authority", &entry, data, sizeof(data), &user) || !user ||
        !user->pw_uid || !user->pw_gid)
        return FALSE;
    id = ingress_hash((const char *[]){guid, owner, NULL});
    path = g_strdup_printf("/run/linura.storage.ingress.v2.%s", id);
    return ingress_listen(bus, path, user->pw_gid);
}
