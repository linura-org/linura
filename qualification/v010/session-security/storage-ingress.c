/* Private session bus only. Exercise the exact native ingress filter without
 * installing a system service or giving the test an authority credential. */
#define _GNU_SOURCE
#include <stdio.h>
#include <sys/wait.h>
#include "../../../packaging/udisks2/linura-ingress.h"

#define PATH "/org/freedesktop/UDisks2/block_devices/sda1"
#define FS UDISKS ".Filesystem"
#define GUID "0123456789abcdef0123456789abcdef"
#define VECTOR "e790aaed53798abcb1e0f489f24c503ec78d47f064b3f266768ff23b14fcca91"

static GUnixConnection *transfer_socket(int fd)
{
    g_autoptr(GSocket) socket = g_socket_new_from_fd(fd, NULL);
    g_assert_nonnull(socket);
    return G_UNIX_CONNECTION(g_socket_connection_factory_create_connection(socket));
}

/* Test the actual receiver before GDBus starts any threads. Keep the
 * connecting process alive with its endpoint open in every case. */
static void sender_credentials(gboolean forwarded, gboolean transferred)
{
    int channel[2];
    g_assert_cmpint(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, channel), ==, 0);
    g_autofd int sender = channel[0];
    g_autofd int receiver = channel[1];
    int enabled = 1;
    g_assert_cmpint(setsockopt(receiver, SOL_SOCKET, SO_PASSCRED, &enabled, sizeof(enabled)), ==,
                    0);
    struct ucred peer = {0};
    socklen_t len = sizeof(peer);
    g_assert_cmpint(getsockopt(receiver, SOL_SOCKET, SO_PEERCRED, &peer, &len), ==, 0);
    g_assert_cmpint(peer.pid, ==, getpid());
    guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
    g_autofree char *reservation = g_strdup_printf(
        VECTOR " %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT, boot + 1900, wall + 1900);
    size_t length = strlen(reservation);
    if (forwarded) {
        int pass[2];
        g_assert_cmpint(socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pass), ==, 0);
        pid_t child = fork();
        g_assert_cmpint(child, >=, 0);
        if (child == 0) {
            close(receiver);
            close(pass[0]);
            int fd = sender;
            if (transferred) {
                close(sender);
                fd = g_unix_connection_receive_fd(transfer_socket(pass[1]), NULL, NULL);
            }
            _exit(send(fd, reservation, length, MSG_NOSIGNAL) == (ssize_t)length ? 0 : 1);
        }
        close(pass[1]);
        g_autoptr(GUnixConnection) relay = transfer_socket(pass[0]);
        if (transferred)
            g_assert_true(g_unix_connection_send_fd(relay, sender, NULL, NULL));
        int status = -1;
        g_assert_cmpint(waitpid(child, &status, 0), ==, child);
        g_assert_cmpint(status, ==, 0);
    } else {
        g_assert_cmpint(send(sender, reservation, length, MSG_NOSIGNAL), ==, (ssize_t)length);
    }
    char data[PACKET_SIZE] = {0};
    g_assert_cmpint(ingress_receive(receiver, peer, data), ==, !forwarded);
    if (!forwarded)
        g_assert_true(ingress_reply(data, VECTOR, boot, wall));
    g_assert_false(ingress_receive(receiver, peer, data));
}

static void worker_endpoint(gboolean substitute, gboolean filesystem)
{
    g_autofree char *medium = linura_medium(2049, 3, 1048576);
    g_autofree char *call =
        filesystem ? ingress_hash((const char *[]){VECTOR, medium, NULL}) : g_strdup(VECTOR);
    g_autofree char *nonce = g_uuid_string_random();
    g_autofree char *name = ingress_hash((const char *[]){"worker", nonce, NULL});
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    g_snprintf(addr.sun_path + 1, sizeof(addr.sun_path) - 1, WORKER "%s", name);
    int pair[2];
    g_assert_cmpint(socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair), ==, 0);
    pid_t child = fork();
    g_assert_cmpint(child, >=, 0);
    if (child == 0) {
        close(pair[0]);
        int listener = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
        int on = 1;
        socklen_t len = (socklen_t)(offsetof(struct sockaddr_un, sun_path) + sizeof(WORKER) + 64);
        if (setsockopt(listener, SOL_SOCKET, SO_PASSCRED, &on, sizeof(on)) ||
            bind(listener, (struct sockaddr *)&addr, len) || listen(listener, 1) ||
            send(pair[1], "!", 1, MSG_NOSIGNAL) != 1)
            _exit(1);
        int peer = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        char data[PACKET_SIZE] = {0};
        struct ucred actual = {.uid = getuid(), .gid = getgid(), .pid = getpid()};
        struct ucred provider = {.uid = getuid(), .gid = getgid(), .pid = getppid()};
        char *expected = ingress_binding(call, name, actual);
        if (peer < 0 || recv(pair[1], data, 1, 0) != 1)
            _exit(2);
        gboolean received = ingress_receive(peer, provider, data);
        _exit(substitute ? received : (!received || strcmp(expected, data)));
    }
    close(pair[1]);
    g_autofd int sync_fd = pair[0];
    char ready = 0;
    g_assert_cmpint(recv(sync_fd, &ready, 1, 0), ==, 1);
    struct ucred wanted = {.uid = getuid(), .gid = getgid(), .pid = substitute ? getpid() : child};
    g_autofree char *bound = ingress_binding(call, name, wanted);
    guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
    g_autofree char *packet = g_strdup_printf("%s %s %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT,
                                              name, bound, boot + 1900, wall + 1900);
    g_autofd int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    g_autofd int pidfd = -1;
    uid_t uid = 0;
    char frame[PACKET_SIZE] = {0};
    g_autofree char *scoped = NULL;
    if (filesystem) {
        int n = g_snprintf(frame, sizeof(frame), "%s %s", medium, packet);
        g_assert_cmpint(n, >, 65);
        g_assert_cmpuint((gsize)n, <, sizeof(frame));
        scoped = ingress_filesystem(frame, VECTOR);
        g_assert_cmpstr(scoped, ==, call);
        g_assert_cmpstr(frame, ==, medium);
    }
    g_autofree char *match = ingress_worker(fd, filesystem ? frame + 65 : packet,
                                            filesystem ? scoped : VECTOR, boot, wall, &pidfd, &uid);
    g_assert_true(ingress_live(pidfd));
    if (substitute)
        g_assert_null(match);
    else {
        g_assert_cmpuint(uid, ==, getuid());
        g_assert_cmpstr(match, ==, bound);
        g_assert_cmpint(send(fd, match, 64, MSG_NOSIGNAL), ==, 64);
    }
    g_assert_cmpint(send(sync_fd, "!", 1, MSG_NOSIGNAL), ==, 1);
    int status = -1;
    g_assert_cmpint(waitpid(child, &status, 0), ==, child);
    g_assert_cmpint(status, ==, 0);
    g_assert_false(ingress_live(pidfd));
}

static GVariant *options(int count, gboolean value)
{
    GVariantBuilder b;
    g_variant_builder_init(&b, G_VARIANT_TYPE_VARDICT);
    for (int i = 0; i < count; ++i)
        g_variant_builder_add(&b, "{sv}", "auth.no_user_interaction", g_variant_new_boolean(value));
    return g_variant_new("(a{sv})", &b);
}

static void encoding(void)
{
    struct ucred worker = {.uid = 1000, .pid = 12345};
    g_autofree char *bound = ingress_binding(
        VECTOR, "d70af503078a41e8806c2621c7be27a28441479c8e7edd9ee74b9be934340eb4", worker);
    g_assert_cmpstr(bound, ==, "62e3f64a10fafca4ff590a45cdc16ae6d798c82b7af73d5ced4b994f8bd7cb1c");
    g_autoptr(GDBusMessage) m = g_dbus_message_new_method_call(":1.63", PATH, FS, "Mount");
    g_dbus_message_set_sender(m, ":1.72");
    g_dbus_message_set_body(m, options(1, TRUE));
    g_autofree char *value = ingress_request(GUID, ":1.63", m);
    g_assert_cmpstr(value, ==, VECTOR);
    g_assert_null(ingress_request(GUID, ":1.64", m));
    g_dbus_message_set_sender(m, ":1.73");
    g_autofree char *second = ingress_request(GUID, ":1.63", m);
    g_assert_nonnull(second);
    g_assert_cmpstr(second, !=, VECTOR);
    g_dbus_message_set_sender(m, ":1.72");
    g_dbus_message_set_member(m, "Unmount");
    g_autofree char *other = ingress_request(GUID, ":1.63", m);
    g_assert_nonnull(other);
    g_assert_cmpstr(other, !=, VECTOR);
    g_dbus_message_set_member(m, "PowerOff");
    g_assert_null(ingress_request(GUID, ":1.63", m));
    g_dbus_message_set_member(m, "Mount");
    g_dbus_message_set_flags(m, G_DBUS_MESSAGE_FLAGS_ALLOW_INTERACTIVE_AUTHORIZATION);
    g_assert_null(ingress_request(GUID, ":1.63", m));
    g_dbus_message_set_flags(m, G_DBUS_MESSAGE_FLAGS_NONE);
    for (int i = 0; i < 3; ++i) {
        g_dbus_message_set_body(m, options(i, i != 1));
        g_assert_null(ingress_request(GUID, ":1.63", m));
    }
    g_dbus_message_set_body(m, options(1, TRUE));
    g_dbus_message_set_num_unix_fds(m, 1);
    g_assert_null(ingress_request(GUID, ":1.63", m));
    guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
    g_autofree char *reply = g_strdup_printf("%s %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT, value,
                                             boot + 1000, wall + 1000);
    g_assert_true(ingress_reply(reply, value, boot, wall));
    g_assert_false(ingress_reply(reply, second, boot, wall));
    g_assert_false(ingress_reply(reply, value, boot + 2000, wall));
    g_assert_false(ingress_reply(reply, value, boot, wall + 2000));
    g_assert_false(ingress_fresh("100", 10, 100));
    g_assert_false(ingress_fresh("2001", 1, 0));
    g_assert_false(ingress_fresh("2002", 1, 10));
    g_assert_false(ingress_fresh("015", 1, 10));
    g_assert_false(ingress_fresh("+15", 1, 10));
    g_assert_false(ingress_fresh("15 ", 1, 10));
}

static GDBusConnection *connect_test(GTestDBus *bus)
{
    GDBusConnection *c =
        g_dbus_connection_new_for_address_sync(g_test_dbus_get_bus_address(bus),
                                               G_DBUS_CONNECTION_FLAGS_AUTHENTICATION_CLIENT |
                                                   G_DBUS_CONNECTION_FLAGS_MESSAGE_BUS_CONNECTION,
                                               NULL, NULL, NULL);
    g_assert_nonnull(c);
    return c;
}

typedef struct
{
    GAsyncQueue *requests;
    gint reached;
} Probe;

static GDBusMessage *observe(GDBusConnection *bus, GDBusMessage *msg, gboolean incoming,
                             gpointer data)
{
    if (incoming && g_dbus_message_get_message_type(msg) == G_DBUS_MESSAGE_TYPE_METHOD_CALL) {
        char *key = ingress_request(g_dbus_connection_get_guid(bus),
                                    g_dbus_connection_get_unique_name(bus), msg);
        g_assert_nonnull(key);
        g_async_queue_push(((Probe *)data)->requests, key);
    }
    return msg;
}

static GDBusMessage *after(GDBusConnection *bus, GDBusMessage *msg, gboolean incoming,
                           gpointer data)
{
    (void)bus;
    if (incoming && g_dbus_message_get_message_type(msg) == G_DBUS_MESSAGE_TYPE_METHOD_CALL)
        g_atomic_int_inc(&((Probe *)data)->reached);
    return msg;
}

static void replaced_socket(void)
{
    g_autofree char *dir = g_dir_make_tmp("linura-ingress-XXXXXX", NULL);
    g_assert_nonnull(dir);
    g_autofree char *path = g_build_filename(dir, "gate", NULL);
    g_autofree char *old = g_build_filename(dir, "old", NULL);
    g_autofree char *file = g_build_filename(dir, "file", NULL);
    g_autofd int data = open(file, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    g_assert_cmpint(data, >=, 0);
    g_autofd int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    g_assert_cmpuint(g_strlcpy(addr.sun_path, path, sizeof(addr.sun_path)), <,
                     sizeof(addr.sun_path));
    g_assert_cmpint(bind(fd, (struct sockaddr *)&addr, sizeof(addr)), ==, 0);
    g_autofd int node = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    g_assert_cmpint(node, >=, 0);
    g_assert_cmpint(rename(path, old), ==, 0);
    g_assert_cmpint(symlink(file, path), ==, 0);
    g_assert_false(ingress_secure_node(node, path, getegid()));
    g_autofd int link = open(path, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    g_assert_false(ingress_secure_node(link, path, getegid()));
    g_assert_false(ingress_secure_node(data, file, getegid()));
    struct stat mode;
    g_assert_cmpint(fstat(data, &mode), ==, 0);
    g_assert_cmpuint(mode.st_mode & 07777, ==, 0600);
    g_assert_cmpint(unlink(path), ==, 0);
    g_assert_cmpint(unlink(old), ==, 0);
    g_assert_cmpint(unlink(file), ==, 0);
    g_assert_cmpint(rmdir(dir), ==, 0);
}

static void same_uid(void)
{
    g_autoptr(GTestDBus) bus = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(bus);
    g_autoptr(GDBusConnection) provider = connect_test(bus);
    g_autoptr(GDBusConnection) first = connect_test(bus);
    g_autoptr(GDBusConnection) second = connect_test(bus);
    g_autoptr(GAsyncQueue) queue = g_async_queue_new_full(g_free);
    Probe probe = {.requests = queue};
    guint pre = g_dbus_connection_add_filter(provider, observe, &probe, NULL);
    g_assert_cmpuint(geteuid(), !=, 0);
    g_assert_false(ingress_install(provider));
    g_autofree char *dir = g_dir_make_tmp("linura-storage-XXXXXX", NULL);
    g_assert_nonnull(dir);
    g_autofree char *path = g_build_filename(dir, "gate", NULL);
    g_assert_true(ingress_listen(provider, path, getegid()));
    g_assert_false(ingress_listen(provider, path, getegid()));
    guint post = g_dbus_connection_add_filter(provider, after, &probe, NULL);
    const char *owner = g_dbus_connection_get_unique_name(provider);
    GDBusConnection *senders[] = {first, second, first};
    for (size_t i = 0; i < G_N_ELEMENTS(senders); i++) {
        g_autoptr(GError) error = NULL;
        GVariant *result =
            g_dbus_connection_call_sync(senders[i], owner, PATH, FS, "Mount", options(1, TRUE),
                                        NULL, G_DBUS_CALL_FLAGS_NONE, 250, NULL, &error);
        g_assert_null(result);
        g_assert_error(error, G_DBUS_ERROR, G_DBUS_ERROR_ACCESS_DENIED);
        g_autofree char *actual = g_async_queue_timeout_pop(queue, 250000);
        g_autofree char *expected = ingress_hash((const char *[]){
            g_dbus_connection_get_guid(provider), owner,
            g_dbus_connection_get_unique_name(senders[i]), PATH, FS, "Mount", NULL});
        g_assert_cmpstr(actual, ==, expected);
    }
    g_assert_cmpint(g_atomic_int_get(&probe.reached), ==, 0);
    g_dbus_connection_remove_filter(provider, post);
    g_dbus_connection_remove_filter(provider, pre);
    g_assert_true(g_dbus_connection_close_sync(provider, NULL, NULL));
    g_assert_true(g_dbus_connection_close_sync(first, NULL, NULL));
    g_assert_true(g_dbus_connection_close_sync(second, NULL, NULL));
    g_test_dbus_down(bus);
    g_assert_cmpint(unlink(path), ==, 0);
    g_assert_cmpint(rmdir(dir), ==, 0);
}

static int current_pidfd(void)
{
    int fd = (int)syscall(SYS_pidfd_open, getpid(), 0);
    g_assert_cmpint(fd, >=, 0);
    return fd;
}

static int exited_pidfd(void)
{
    pid_t pid = fork();
    g_assert_cmpint(pid, >=, 0);
    if (!pid)
        _exit(0);
    int fd = (int)syscall(SYS_pidfd_open, pid, 0);
    int status;
    g_assert_cmpint(fd, >=, 0);
    g_assert_cmpint(waitpid(pid, &status, 0), ==, pid);
    g_assert_true(WIFEXITED(status));
    g_assert_false(ingress_live(fd));
    return fd;
}

static void filesystem_continuity(void)
{
    const char *point = "/run/media/user/drive";
    const char *options = "uhelper=udisks2,nodev,nosuid,errors=remount-ro";
    const char *points[] = {point, NULL};
    const char *extra[] = {point, point, NULL};
    const char *foreign[] = {"/run/media/user/other", NULL};
    g_assert_true(linura_read_only_ext4(TRUE, "ext4"));
    g_assert_false(linura_read_only_ext4(FALSE, "ext4"));
    g_assert_false(linura_read_only_ext4(TRUE, "ext3"));
    g_assert_false(linura_read_only_ext4(TRUE, NULL));
    g_assert_cmpstr(LINURA_EXT4_OPTIONS, ==,
                    "uhelper=udisks2,nodev,nosuid,errors=remount-ro,ro,noexec,noload");
    g_assert_true(linura_mount_target(point, FALSE, "ext4", "ext4", options));
    g_assert_false(linura_mount_target(point, TRUE, "ext4", "ext4", options));
    g_assert_false(linura_mount_target(point, FALSE, "ext4", "ext2", options));
    g_assert_false(linura_mount_target(point, FALSE, "ext4", "ext4", "nodev,nosuid,suid"));
    g_assert_true(linura_mounted_by(1000, 1000, FALSE, point, points));
    g_assert_false(linura_mounted_by(1000, 1000, TRUE, point, points));
    g_assert_false(linura_mounted_by(1000, 1001, FALSE, point, points));
    g_assert_false(linura_mounted_by(0, 0, FALSE, point, points));
    g_assert_false(linura_mounted_by(1000, 1000, FALSE, point, extra));
    g_assert_false(linura_mounted_by(1000, 1000, FALSE, point, foreign));
    g_assert_false(linura_mounted_by(1000, 1000, FALSE, NULL, points));
    const char *bad[] = {"/media/test",      "/run/media/user/..",  "/run/media/user",
                         "/run/media//disk", "/run/media/root/x/y", "/run/media/u/a\nb"};
    for (size_t i = 0; i < G_N_ELEMENTS(bad); i++)
        g_assert_false(linura_transient_point(bad[i]));

    g_autofree char *medium = linura_medium(2049, 3, 1048576);
    g_assert_cmpstr(medium, ==, "2a582d5de70ae1c4c60641e8111bd30cd36e63f296c0ab50e1ceef451f6565b1");
    g_autofree char *scoped = ingress_hash((const char *[]){VECTOR, medium, NULL});
    g_assert_cmpstr(scoped, ==, "1c324c7d518ee7ede36ab9a224906ca7dd26afcafec5f376aa944f593237a75a");
    int pin = -1;
    g_assert_null(linura_pin_medium("/dev/null", 2049, 1048576, &pin));
    g_assert_null(linura_pin_medium("/dev/sd-invalid1", 2049, 1048576, &pin));
    g_assert_cmpint(pin, ==, -1);
    g_autofree char *replaced = linura_medium(2049, 4, 1048576);
    g_assert_null(linura_medium(2049, 0, 1048576));
    for (int fault = 0; fault <= 8; ++fault) {
        g_autoptr(GDBusMessage) m = g_dbus_message_new_method_call(":1.63", PATH, FS, "Mount");
        guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
        g_autofree char *packet =
            g_strdup_printf("%s %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT, VECTOR,
                            boot + (fault == 1 ? 0u : 1500u), wall + (fault == 2 ? 0u : 1500u));
        g_dbus_message_lock(m);
        linura_track_filesystem(m, getuid(), fault == 3 ? exited_pidfd() : current_pidfd(),
                                fault == 4 ? exited_pidfd() : current_pidfd(), packet, VECTOR,
                                medium, boot, wall);
        g_autoptr(GDBusMessage) copy = g_dbus_message_copy(m, NULL);
        g_assert_nonnull(copy);
        g_assert_false(linura_take_filesystem(copy, getuid(), "Mount", medium, NULL));
        g_autoptr(GError) error = NULL;
        gboolean accepted =
            linura_take_filesystem(m, fault == 5 ? 0 : getuid(), fault == 6 ? "Unmount" : "Mount",
                                   fault == 7   ? replaced
                                   : fault == 8 ? NULL
                                                : medium,
                                   &error);
        g_assert_cmpint(accepted, ==, fault == 0);
        if (fault)
            g_assert_error(error, G_IO_ERROR, G_IO_ERROR_PERMISSION_DENIED);
        g_assert_false(linura_take_filesystem(m, getuid(), "Mount", medium, NULL));
    }
}

/* GDBus dispatch must retain the exact filtered message across threads.
 * This exercises queueing only. No authorization or system bus is involved. */
static GDBusMessage *queue_probe(GDBusConnection *bus, GDBusMessage *msg, gboolean incoming,
                                 gpointer data)
{
    (void)data;
    if (incoming && g_dbus_message_get_message_type(msg) == G_DBUS_MESSAGE_TYPE_METHOD_CALL) {
        g_autofree char *bound = ingress_request(g_dbus_connection_get_guid(bus),
                                                 g_dbus_connection_get_unique_name(bus), msg);
        g_assert_nonnull(bound);
        guint64 boot = ingress_time(CLOCK_BOOTTIME), wall = ingress_time(CLOCK_REALTIME);
        g_autofree char *packet = g_strdup_printf("%s %" G_GUINT64_FORMAT " %" G_GUINT64_FORMAT,
                                                  bound, boot + 1900, wall + 1900);
        linura_track_filesystem(msg, getuid(), current_pidfd(), current_pidfd(), packet, bound,
                                VECTOR, boot, wall);
    }
    return msg;
}

static void delivered(GDBusConnection *connection, const char *sender, const char *path,
                      const char *interface, const char *method, GVariant *args,
                      GDBusMethodInvocation *invocation, gpointer data)
{
    (void)connection;
    (void)sender;
    (void)path;
    (void)interface;
    (void)args;
    GDBusMessage *msg = g_dbus_method_invocation_get_message(invocation);
    g_assert_true(linura_precheck(invocation, getuid()));
    g_assert_false(linura_precheck(invocation, 0));
    g_assert_true(linura_take_filesystem(msg, getuid(), method, VECTOR, NULL));
    g_assert_false(linura_precheck(invocation, getuid()));
    g_assert_false(linura_take_filesystem(msg, getuid(), method, VECTOR, NULL));
    g_dbus_method_invocation_return_value(invocation, NULL);
    g_main_loop_quit(data);
}

static void queued_delivery(void)
{
    const GDBusInterfaceVTable table = {.method_call = delivered};
    g_autoptr(GMainLoop) loop = g_main_loop_new(NULL, FALSE);
    g_autoptr(GTestDBus) bus = g_test_dbus_new(G_TEST_DBUS_NONE);
    g_test_dbus_up(bus);
    g_autoptr(GDBusConnection) provider = connect_test(bus);
    g_autoptr(GDBusConnection) client = connect_test(bus);
    g_autoptr(GDBusNodeInfo) node = g_dbus_node_info_new_for_xml(
        "<node><interface name='" FS
        "'><method name='Unmount'><arg type='a{sv}' direction='in'/></method></interface></node>",
        NULL);
    g_assert_nonnull(node);
    guint object = g_dbus_connection_register_object(provider, PATH, node->interfaces[0], &table,
                                                     loop, NULL, NULL);
    g_assert_cmpuint(object, >, 0);
    guint filter = g_dbus_connection_add_filter(provider, queue_probe, NULL, NULL);
    g_autoptr(GDBusMessage) m = g_dbus_message_new_method_call(
        g_dbus_connection_get_unique_name(provider), PATH, FS, "Unmount");
    g_dbus_message_set_body(m, options(1, TRUE));
    g_assert_true(
        g_dbus_connection_send_message(client, m, G_DBUS_SEND_MESSAGE_FLAGS_NONE, NULL, NULL));
    g_main_loop_run(loop);
    g_dbus_connection_remove_filter(provider, filter);
    g_assert_true(g_dbus_connection_unregister_object(provider, object));
    g_assert_true(g_dbus_connection_close_sync(provider, NULL, NULL));
    g_assert_true(g_dbus_connection_close_sync(client, NULL, NULL));
    g_test_dbus_down(bus);
}

int main(void)
{
    filesystem_continuity();
    worker_endpoint(FALSE, FALSE);
    worker_endpoint(TRUE, FALSE);
    worker_endpoint(FALSE, TRUE);
    worker_endpoint(TRUE, TRUE);
    sender_credentials(FALSE, FALSE);
    sender_credentials(TRUE, FALSE);
    sender_credentials(TRUE, TRUE);
    encoding();
    replaced_socket();
    same_uid();
    queued_delivery();
    return 0;
}
