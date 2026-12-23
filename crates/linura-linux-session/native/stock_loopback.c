// SPDX-License-Identifier: Apache-2.0
// One-shot loader. No arguments, communication endpoints or external program
// bytes. The kernel holds both links only until the disposable guest exits.
#define _GNU_SOURCE
#include <linux/capability.h>
#include <linux/magic.h>
#include <openssl/sha.h>
#include <stdbool.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>
#include "stock_loopback_program.h"

#if !defined(__x86_64__) || __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__
#error This observer is specific to the pinned Arch x86-64 kernel
#endif

#define DIRECTORY "/sys/fs/bpf/linura_s21_loopback_v1"
#define ANCHOR DIRECTORY "/broadcast"
#define ITERATOR DIRECTORY "/sequences"

static void require(bool condition, const char *stage)
{
    if (!condition) {
        fprintf(stderr, "S21 stock continuity refused at %s\n", stage);
        exit(EXIT_FAILURE);
    }
}

static int command(enum bpf_cmd op, union bpf_attr *args)
{
    return (int)syscall(SYS_bpf, op, args, sizeof(*args));
}

static void check_platform(void)
{
    struct utsname identity;
    struct __user_cap_header_struct h = {_LINUX_CAPABILITY_VERSION_3, 0};
    struct __user_cap_data_struct caps[2] = {0};
    const uint32_t needed = (1u << (CAP_BPF - 32)) | (1u << (CAP_PERFMON - 32));
    require(geteuid() == 0 && prctl(PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0) == 1 &&
                syscall(SYS_capget, &h, caps) == 0 && !caps[0].permitted && !caps[0].inheritable &&
                !caps[1].inheritable && caps[1].permitted == needed && caps[1].effective == needed,
            "capabilities");
    require(uname(&identity) == 0 && !strcmp(identity.release, "7.2.6-arch2-1") &&
                !strcmp(identity.machine, "x86_64"),
            "kernel release");
    struct stat ns;
    require(stat("/proc/self/ns/net", &ns) == 0 && ns.st_ino == 4026531833u, "initial namespace");
    // The pinned ELF ends its 476-byte .notes section with this GNU build ID.
    // Other notes contain relocatable addresses, so do not hash those.
    static const unsigned char build_note[] = {
        4,    0,    0,    0,    20,   0,    0,    0,    3,    0,    0,    0,
        'G',  'N',  'U',  0,    0x42, 0x24, 0x1b, 0x64, 0x5e, 0x9f, 0x70, 0x0d,
        0x41, 0xf2, 0x1d, 0x00, 0x2e, 0x7a, 0xac, 0x62, 0x23, 0xdc, 0xf1, 0x25};
    unsigned char notes[477];
    struct statfs fs;
    FILE *build = fopen("/sys/kernel/notes", "re");
    require(build && fstatfs(fileno(build), &fs) == 0 && fs.f_type == SYSFS_MAGIC &&
                fread(notes, 1, sizeof(notes), build) == 476 && feof(build) && !ferror(build) &&
                fclose(build) == 0 && !memcmp(notes + 440, build_note, sizeof(build_note)),
            "kernel build");
    // All function IDs and field offsets are valid only for this exact BTF.
    static unsigned char btf[6541082 + 1];
    static const unsigned char expected[SHA256_DIGEST_LENGTH] = {
        0x49, 0x20, 0x91, 0x08, 0xe2, 0x40, 0xcf, 0x39, 0x97, 0xe8, 0x05,
        0xed, 0x37, 0xbc, 0x2a, 0xeb, 0x9c, 0xca, 0x85, 0xcf, 0x30, 0x74,
        0xbe, 0x39, 0x93, 0xab, 0x4d, 0x5d, 0x4b, 0xf8, 0x0d, 0xb1};
    unsigned char digest[SHA256_DIGEST_LENGTH];
    FILE *source = fopen("/sys/kernel/btf/vmlinux", "re");
    require(source && fstatfs(fileno(source), &fs) == 0 && fs.f_type == SYSFS_MAGIC &&
                fread(btf, 1, sizeof(btf), source) == sizeof(btf) - 1 && feof(source) &&
                !ferror(source) && fclose(source) == 0 && SHA256(btf, sizeof(btf) - 1, digest) &&
                memcmp(expected, digest, sizeof(digest)) == 0,
            "kernel BTF");
    require(statfs("/sys/fs/bpf", &fs) == 0 && fs.f_type == BPF_FS_MAGIC, "bpffs");
}

static int load(const struct program *program, enum bpf_attach_type type, uint32_t btf_id)
{
    union bpf_attr attr = {
        .prog_type = BPF_PROG_TYPE_TRACING,
        .insn_cnt = program->count,
        .insns = (uintptr_t)program->code,
        .license = (uintptr_t) "GPL",
        .expected_attach_type = type,
        .attach_btf_id = btf_id,
    };
    return command(BPF_PROG_LOAD, &attr);
}

static bool pin(int link, const char *name)
{
    union bpf_attr attr = {.bpf_fd = (uint32_t)link, .pathname = (uintptr_t)name};
    return command(BPF_OBJ_PIN, &attr) == 0;
}

int main(int argc, char **argv)
{
    (void)argv;
    require(argc == 1, "arguments");
    check_platform();
    umask(0077);
    union bpf_attr storage = {.map_type = BPF_MAP_TYPE_ARRAY,
                              .key_size = 4,
                              .value_size = 8,
                              .max_entries = SLOTS * 2,
                              .map_flags = BPF_F_RDONLY};
    int map = command(BPF_MAP_CREATE, &storage);
    require(map >= 0, "read-only sequence map");
    struct program listener = {0}, reader = {0};
    make_listener(&listener, map);
    make_iterator(&reader);
    int observe = load(&listener, BPF_TRACE_FENTRY, BROADCAST_BTF_ID);
    require(observe >= 0, "broadcast observer");
    int iterate = load(&reader, BPF_TRACE_ITER, MAP_ITER_BTF_ID);
    require(iterate >= 0, "sequence iterator");
    union bpf_attr entry = {
        .link_create = {.prog_fd = (uint32_t)observe, .attach_type = BPF_TRACE_FENTRY}};
    int anchor = command(BPF_LINK_CREATE, &entry);
    require(anchor >= 0, "broadcast link");
    union bpf_iter_link_info info = {.map.map_fd = (uint32_t)map};
    union bpf_attr output = {.link_create = {.prog_fd = (uint32_t)iterate,
                                             .attach_type = BPF_TRACE_ITER,
                                             .iter_info = (uintptr_t)&info,
                                             .iter_info_len = sizeof(info)}};
    int iterator = command(BPF_LINK_CREATE, &output);
    require(iterator >= 0, "sequence link");
    // Never adopt, replace or detach an existing publisher. A partial install
    // has no reader and the guest must be discarded.
    require(mkdir(DIRECTORY, 0700) == 0, "fresh pin directory");
    require(pin(anchor, ANCHOR), "broadcast pin");
    require(pin(iterator, ITERATOR), "sequence pin");
    return EXIT_SUCCESS;
}
