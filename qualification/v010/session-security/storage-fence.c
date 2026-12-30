/* Disposable Arch guest only. Tests the actual provider pin and kernel
 * fence. No caller, Polkit, USB admission or Level A authority. */
#define _GNU_SOURCE
#include <pthread.h>
#include <signal.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include "../../../packaging/udisks2/storage-supervisor.h"
#include "../../../packaging/udisks2/linura-filesystem.h"
#define CHECK(expr)                                                                                \
    do {                                                                                           \
        if (!(expr)) {                                                                             \
            fprintf(stderr, "fence failed at %d: %s (%d)\n", __LINE__, #expr, errno);              \
            exit(1);                                                                               \
        }                                                                                          \
    } while (0)
#define DISK "/dev/sda"
#define FIRST "0100000000000000000000000000000000000000000000000000000000000000"
#define SECOND "0200000000000000000000000000000000000000000000000000000000000000"

static void *competitor(void *unused)
{
    CHECK(open(DISK, O_RDONLY) < 0 && errno == EPERM);
    return unused;
}

static int provider_pin(__u64 sequence)
{
    int pin = -1;
    g_autofree char *medium = linura_pin_medium(DISK, makedev(8, 0), 64U << 20, &pin);
    g_autofree char *expected = linura_medium(makedev(8, 0), sequence, 64U << 20);
    CHECK(medium && !strcmp(medium, expected) && pin >= 0);
    return pin;
}

static void queue_and_drain(struct storage_fence *f, int pin)
{
    int sockets[2];
    CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sockets));
    union {
        struct cmsghdr align;
        char bytes[CMSG_SPACE(sizeof(int))];
    } buf = {0};
    char byte = 0;
    struct iovec payload = {&byte, 1};
    struct msghdr msg = {
        .msg_iov = &payload, .msg_iovlen = 1, .msg_control = &buf, .msg_controllen = sizeof(buf)};
    struct cmsghdr *c = CMSG_FIRSTHDR(&msg);
    c->cmsg_level = SOL_SOCKET;
    c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(c), &pin, sizeof(pin));
    CHECK(sendmsg(sockets[0], &msg, MSG_NOSIGNAL) == 1);
    CHECK(!close(pin));
    CHECK(!fence_drained(f, 1));
    CHECK(recvmsg(sockets[1], &msg, MSG_CMSG_CLOEXEC) == 1);
    CHECK((msg.msg_flags & MSG_CTRUNC) && CMSG_FIRSTHDR(&msg) == NULL);
    close(sockets[0]);
    close(sockets[1]);
    CHECK(fence_drained(f, 1));
    CHECK(!fence_drained(f, 1));
}

static void keeper_loss(struct storage_fence *f, int dev, struct storage_window w)
{
    int pair[2];
    CHECK(!socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, pair));
    int keeper = pidfd_open(getpid(), 0);
    CHECK(keeper >= 0);
    pid_t child = fork();
    CHECK(child >= 0);
    if (!child) {
        close(pair[0]);
        CHECK(!close_range(3, pair[1] - 1, 0));
        CHECK(keeper == pair[1] + 1);
        CHECK(!close_range(keeper + 1, ~0U, 0));
        CHECK(read(pair[1], &w, sizeof(w)) == sizeof(w));
        int pin = provider_pin(w.diskseq);
        CHECK(linura_fenced_pin(pin, "Mount", FIRST));
        CHECK(!pidfd_send_signal(keeper, SIGKILL, NULL, 0));
        char c;
        CHECK(read(pair[1], &c, 1) == 0);
        int ro = 0;
        CHECK(ioctl(pin, BLKROGET, &ro) < 0 && errno == EPERM);
        CHECK(!linura_fenced_pin(pin, "Mount", FIRST));
        CHECK(fence_now() < w.until_boot_ns);
        CHECK(!close(pin));
        puts("FENCE-KEEPER-LOSS");
        _exit(0);
    }
    close(pair[1]);
    int pidfd = pidfd_open(child, PIDFD_THREAD);
    w.until_boot_ns = fence_now() + 1900000000;
    CHECK(pidfd >= 0 && fence_arm(f, pidfd, dev, &w));
    CHECK(write(pair[0], &w, sizeof(w)) == sizeof(w));
    sleep(3);
    CHECK(false);
}

int main(int argc, char **argv)
{
    struct storage_fence f;
    setbuf(stdout, NULL);
    CHECK(getpid() > 1 && getppid() == 1 && !access("/run/linura-disposable-fence", F_OK));
    CHECK(argc == 2 &&
          (!strcmp(argv[1], "pin") || !strcmp(argv[1], "keeper") || !strcmp(argv[1], "replaced")));
    CHECK(fence_install(&f));
    __u32 key = 0;
    struct storage_pin_receipt invalid = {0};
    CHECK(bpf_map_update_elem(f.receipt, &key, &invalid, BPF_ANY) < 0 && errno == EPERM);
    puts("FENCE-ARMED");
    for (int i = 0; i < 200 && access(DISK, F_OK); ++i)
        usleep(100000);
    int dev = open(DISK, O_PATH | O_CLOEXEC | O_NOFOLLOW);
    CHECK(dev >= 0);
    int self = pidfd_open(getpid(), PIDFD_THREAD);
    CHECK(self >= 0);
    FILE *seq = fopen("/sys/block/sda/diskseq", "re");
    struct storage_window w = {.serial = 1, .reservation = {1}};
    CHECK(seq && fscanf(seq, "%llu", &w.diskseq) == 1);
    fclose(seq);
    CHECK(open(DISK, O_RDONLY) < 0 && errno == EPERM);
    if (!strcmp(argv[1], "keeper"))
        keeper_loss(&f, dev, w);
    if (!strcmp(argv[1], "replaced")) {
        w.diskseq++;
        w.until_boot_ns = fence_now() + 1900000000;
        CHECK(fence_arm(&f, self, dev, &w));
        CHECK(open(DISK, O_RDONLY | O_NONBLOCK) < 0 && errno == EPERM);
        CHECK(fence_now() < w.until_boot_ns);
        CHECK(fence_revoke(&f, 1) && fence_drained(&f, 1));
        puts("FENCE-WRONG-DISKSEQ");
        return 0;
    }
    w.until_boot_ns = fence_now();
    CHECK(!fence_arm(&f, self, dev, &w));
    w.until_boot_ns = fence_now() + 3000000000;
    CHECK(!fence_arm(&f, self, dev, &w));
    w.until_boot_ns = fence_now() + 1900000000;
    CHECK(fence_arm(&f, self, dev, &w));
    CHECK(!fence_arm(&f, self, dev, &w));
    pthread_t thread;
    CHECK(!pthread_create(&thread, NULL, competitor, NULL));
    CHECK(!pthread_join(thread, NULL));
    CHECK(execl("/bin/busybox", "busybox", "false", NULL) < 0 && errno == EPERM);
    int pin = provider_pin(w.diskseq);
    CHECK(linura_fenced_pin(pin, "Mount", FIRST));
    CHECK(!linura_fenced_pin(pin, "Mount", SECOND));
    CHECK(!linura_fenced_pin(pin, "Unmount", FIRST));
    char byte;
    CHECK(read(pin, &byte, 1) < 0 && errno == EPERM);
    CHECK(mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, pin, 0) == MAP_FAILED && errno == EPERM);
    CHECK(open(DISK, O_RDONLY) < 0 && errno == EPERM);
    CHECK(!fence_revoke(&f, 2));
    CHECK(fence_revoke(&f, 1));
    CHECK(!linura_fenced_pin(pin, "Mount", FIRST));
    CHECK(!fence_drained(&f, 1));
    int ro = 0;
    CHECK(ioctl(pin, BLKROGET, &ro) < 0 && errno == EPERM);
    queue_and_drain(&f, pin);
    CHECK(!fence_arm(&f, self, dev, &w));
    w.serial = 2;
    CHECK(!fence_arm(&f, self, dev, &w));
    w.reservation[0] = 2;
    w.until_boot_ns = fence_now() + 500000000;
    CHECK(fence_arm(&f, self, dev, &w));
    CHECK(!fence_revoke(&f, 1));
    pin = provider_pin(w.diskseq);
    CHECK(linura_fenced_pin(pin, "Unmount", SECOND));
    CHECK(!linura_fenced_pin(pin, "Mount", SECOND));
    CHECK(!usleep(600000));
    CHECK(ioctl(pin, BLKROGET, &ro) < 0 && errno == EPERM);
    CHECK(!linura_fenced_pin(pin, "Unmount", SECOND));
    CHECK(fence_revoke(&f, 2) && !fence_drained(&f, 2));
    CHECK(!close(pin) && fence_drained(&f, 2));
    puts("FENCE-PIN-DRAIN-EXPIRY");
    return 0;
}
