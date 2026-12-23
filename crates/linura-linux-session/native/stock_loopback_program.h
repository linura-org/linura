// SPDX-License-Identifier: Apache-2.0 OR GPL-2.0-only
// The two in-kernel programs are offered to Linux under GPL-2.0-only.
// Fixed instructions for one exact Arch x86-64 BTF. No bytecode, offsets,
// filters, addresses or map descriptors are supplied by a caller.
#pragma once

#include <linux/bpf.h>
#include <linux/netlink.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

enum {
    BROADCAST_BTF_ID = 116873,
    MAP_ITER_BTF_ID = 81030,
    SLOTS = 64,
    SOCK_NET = 48,
    SOCK_PROTOCOL = 548,
    NET_INUM = 280,
    NET_UEVENT = 600,
    UEVENT_SK = 16,
    SKB_CB_PORT = 52,
    SKB_CB_SK = 64,
    SKB_LEN = 112,
    SKB_DATA_LEN = 116,
    SKB_DATA = 208,
    PACKET = -160,
    SCRATCH = -16,
    KEY = -4,
    // Forward branches outside the range of any actual instruction displacement.
    REJECT = 30000,
    NEXT_ROW = 29999,
    MATCH = 29998,
    STORE = 29997,
    INITIAL_NET = 29996,
};

#define COUNT(a) (sizeof(a) / sizeof((a)[0]))
#define INS(C, D, S, O, I)                                                                         \
    ((struct bpf_insn){.code = (C), .dst_reg = (D), .src_reg = (S), .off = (O), .imm = (I)})
#define LOAD(W, D, S, O) INS(BPF_LDX | BPF_MEM | BPF_##W, D, S, O, 0)
#define SAVE(W, D, S, O) INS(BPF_STX | BPF_MEM | BPF_##W, D, S, O, 0)
#define MOV(D, S) INS(BPF_ALU64 | BPF_MOV | BPF_X, D, S, 0, 0)
#define IMM(D, I) INS(BPF_ALU64 | BPF_MOV | BPF_K, D, 0, 0, I)
#define ADD(D, I) INS(BPF_ALU64 | BPF_ADD | BPF_K, D, 0, 0, I)
#define CALL(F) INS(BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_##F)
#define BRANCH(C, D, I, L) INS(BPF_JMP | BPF_##C | BPF_K, D, 0, L, I)
#define FAILIF(C, D, I) BRANCH(C, D, I, REJECT)
#define JUMP(L) INS(BPF_JMP | BPF_JA, 0, 0, L, 0)
#define ZERO(O) INS(BPF_ST | BPF_MEM | BPF_DW, 10, 0, O, 0)
#define FETCH(W, D, S, O, L)                                                                       \
    MOV(3, S), ADD(3, O), MOV(1, 10), ADD(1, SCRATCH), IMM(2, L), CALL(probe_read_kernel),         \
        FAILIF(JNE, 0, 0), LOAD(W, D, 10, SCRATCH)
#define MAPFD(F) INS(BPF_LD | BPF_DW | BPF_IMM, 1, BPF_PSEUDO_MAP_FD, 0, F), INS(0, 0, 0, 0, 0)
#define EXIT_ZERO IMM(0, 0), INS(BPF_EXIT | BPF_JMP, 0, 0, 0, 0)
#define EMIT(...)                                                                                  \
    do {                                                                                           \
        const struct bpf_insn part[] = {__VA_ARGS__};                                              \
        append(p, part, COUNT(part));                                                              \
    } while (0)

struct program
{
    struct bpf_insn code[1408];
    unsigned count;
};

static void append(struct program *p, const struct bpf_insn *ins, unsigned count)
{
    if (count > COUNT(p->code) - p->count)
        exit(EXIT_FAILURE);
    memcpy(p->code + p->count, ins, count * sizeof(*ins));
    p->count += count;
}

static void resolve(struct program *p, int label)
{
    for (unsigned i = 0; i < p->count; i++)
        if (p->code[i].off == label)
            p->code[i].off = (int16_t)(p->count - i - 1);
}

#define LOOPBACK "/devices/virtual/net/lo"
#define ROW(PATH, BODY) "add@" PATH "\0ACTION=add\0DEVPATH=" PATH "\0SUBSYSTEM=" BODY "\0SEQNUM="
#define QUEUE(DIR) ROW(LOOPBACK "/queues/" DIR "-0", "queues")
#define NETDEV ROW(LOOPBACK, "net\0INTERFACE=lo\0IFINDEX=1")
enum { QUEUE_BYTES = sizeof(QUEUE("rx")) - 1, NET_BYTES = sizeof(NETDEV) - 1 };
_Static_assert(QUEUE_BYTES == 119 && NET_BYTES == 115, "unexpected loopback event format");

// Compare ALL bytes including embedded NULs. The last field must hold 1..19
// digits and a final NUL. No suffix, duplicate, optional or synthetic fields.
static void match_prefix(struct program *p, const char *prefix, int length)
{
    EMIT(BRANCH(JLT, 8, length + 2, NEXT_ROW), BRANCH(JGT, 8, length + 20, NEXT_ROW));
    int offset = 0;
    for (; offset + 4 <= length; offset += 4) {
        int32_t word;
        memcpy(&word, prefix + offset, 4);
        EMIT(LOAD(W, 1, 10, PACKET + offset), BRANCH(JNE, 1, word, NEXT_ROW));
    }
    for (; offset < length; offset++)
        EMIT(LOAD(B, 1, 10, PACKET + offset), BRANCH(JNE, 1, prefix[offset], NEXT_ROW));
    EMIT(ADD(8, -length));
    // Align the decimal tail to the same stack location for both row sizes.
    if (length == NET_BYTES) {
        for (int i = 132; i >= 112; i -= 4)
            EMIT(LOAD(W, 1, 10, PACKET + i), SAVE(W, 10, 1, PACKET + i + 4));
    }
    EMIT(JUMP(MATCH));
    resolve(p, NEXT_ROW);
}

static void require_bytes(struct program *p, int offset, const char *bytes, int size)
{
    for (int i = 0; i < size; i++)
        EMIT(LOAD(B, 1, 10, offset + i), FAILIF(JNE, 1, bytes[i]));
}

// A change on a session switch can be an ACL refresh. Record the emitting
// task for that exact kernel broadcast, never a permission or a missing
// sequence. The reader must independently authenticate the retained login1
// owner and pidfd. The comm check only limits collection, it is not identity.
static void observe_change(struct program *p, int map)
{
    enum { TAIL = 24, PID_BITS = 22 };
    // R6 is the source socket, R7 the skb and R9 the initial network namespace.
    EMIT(FETCH(DW, 9, 9, NET_UEVENT, 8), FAILIF(JEQ, 9, 0), FETCH(DW, 9, 9, UEVENT_SK, 8),
         INS(BPF_JMP | BPF_JNE | BPF_X, 9, 6, REJECT, 0), FETCH(W, 8, 7, SKB_LEN, 4),
         FAILIF(JGT, 8, 8192), FAILIF(JLT, 8, TAIL + 8), FETCH(W, 9, 7, SKB_DATA_LEN, 4),
         FAILIF(JNE, 9, 0), FETCH(W, 9, 7, SKB_CB_PORT, 4), FAILIF(JNE, 9, 0),
         FETCH(DW, 9, 7, SKB_CB_SK, 8), FAILIF(JNE, 9, 0), FETCH(DW, 9, 7, SKB_DATA, 8),
         FAILIF(JEQ, 9, 0), CALL(get_current_uid_gid),
         INS(BPF_JMP32 | BPF_JNE | BPF_K, 0, 0, REJECT, 0), MOV(1, 10), ADD(1, PACKET), IMM(2, 16),
         CALL(get_current_comm), FAILIF(JNE, 0, 0));
    require_bytes(p, PACKET, "systemd-logind", sizeof("systemd-logind"));
    EMIT(MOV(1, 10), ADD(1, PACKET), IMM(2, 8), MOV(3, 9), CALL(probe_read_kernel),
         FAILIF(JNE, 0, 0));
    require_bytes(p, PACKET, "change@/", 8);
    // Only the canonical final NUL-delimited SEQNUM field can select a slot.
    EMIT(MOV(3, 9), INS(BPF_ALU64 | BPF_ADD | BPF_X, 3, 8, 0, 0), ADD(3, -TAIL), MOV(1, 10),
         ADD(1, PACKET), IMM(2, TAIL), CALL(probe_read_kernel), FAILIF(JNE, 0, 0),
         LOAD(B, 1, 10, PACKET + TAIL - 1), FAILIF(JNE, 1, 0), IMM(6, 0), IMM(7, 1));
    for (int i = 0; i < 13; i++) {
        const int offset = PACKET + TAIL - 2 - i;
        EMIT(LOAD(B, 1, 10, offset), FAILIF(JLT, 1, '0'), FAILIF(JGT, 1, '9'), ADD(1, -'0'),
             MOV(2, 1), INS(BPF_ALU64 | BPF_MUL | BPF_X, 2, 7, 0, 0),
             INS(BPF_ALU64 | BPF_ADD | BPF_X, 6, 2, 0, 0),
             INS(BPF_ALU64 | BPF_MUL | BPF_K, 7, 0, 0, 10), LOAD(B, 2, 10, offset - 1),
             BRANCH(JNE, 2, '=', NEXT_ROW), FAILIF(JEQ, 1, 0));
        require_bytes(p, offset - 8, "\0SEQNUM=", 8);
        EMIT(JUMP(STORE));
        resolve(p, NEXT_ROW);
    }
    EMIT(JUMP(REJECT));
    resolve(p, STORE);
    // A single atomic word binds sequence and TGID. Never truncate either.
    // The second bank cannot fill a gap in the foreign loopback stream.
    EMIT(MOV(1, 6), INS(BPF_ALU64 | BPF_RSH | BPF_K, 1, 0, 0, 64 - PID_BITS), FAILIF(JNE, 1, 0),
         MOV(1, 6), INS(BPF_ALU64 | BPF_AND | BPF_K, 1, 0, 0, SLOTS - 1), ADD(1, SLOTS),
         SAVE(W, 10, 1, KEY), CALL(get_current_pid_tgid),
         INS(BPF_ALU64 | BPF_RSH | BPF_K, 0, 0, 0, 32), FAILIF(JLE, 0, 1),
         FAILIF(JGE, 0, 1 << PID_BITS), INS(BPF_ALU64 | BPF_LSH | BPF_K, 6, 0, 0, PID_BITS),
         INS(BPF_ALU64 | BPF_OR | BPF_X, 6, 0, 0, 0), MAPFD(map), MOV(2, 10), ADD(2, KEY),
         CALL(map_lookup_elem), FAILIF(JEQ, 0, 0),
         INS(BPF_STX | BPF_ATOMIC | BPF_DW, 0, 6, 0, BPF_XCHG));
    resolve(p, REJECT);
    EMIT(EXIT_ZERO);
}

static void make_listener(struct program *p, int map)
{
    // netlink_broadcast(sk, skb, portid, group, allocation). Verify the
    // namespace's own kernel socket, never just the multicast sender address.
    EMIT(LOAD(DW, 6, 1, 0), LOAD(DW, 7, 1, 8), LOAD(W, 8, 1, 16), FAILIF(JNE, 8, 0),
         LOAD(W, 8, 1, 24), FAILIF(JNE, 8, 1), FETCH(H, 8, 6, SOCK_PROTOCOL, 2),
         FAILIF(JNE, 8, NETLINK_KOBJECT_UEVENT), FETCH(DW, 9, 6, SOCK_NET, 8), FAILIF(JEQ, 9, 0),
         FETCH(W, 8, 9, NET_INUM, 4), FAILIF(JEQ, 8, 0),
         INS(BPF_JMP32 | BPF_JEQ | BPF_K, 8, 0, INITIAL_NET, (int32_t)4026531833u),
         FETCH(DW, 9, 9, NET_UEVENT, 8), FAILIF(JEQ, 9, 0), FETCH(DW, 9, 9, UEVENT_SK, 8),
         INS(BPF_JMP | BPF_JNE | BPF_X, 9, 6, REJECT, 0));
    // A user relay resets portid but carries its originating socket in cb.
    // Accept only a linear, kernel-originated datagram of the bounded size.
    EMIT(FETCH(W, 8, 7, SKB_LEN, 4), FAILIF(JGT, 8, QUEUE_BYTES + 20),
         FAILIF(JLT, 8, NET_BYTES + 2), FETCH(W, 9, 7, SKB_DATA_LEN, 4), FAILIF(JNE, 9, 0),
         FETCH(W, 9, 7, SKB_CB_PORT, 4), FAILIF(JNE, 9, 0), FETCH(DW, 9, 7, SKB_CB_SK, 8),
         FAILIF(JNE, 9, 0), FETCH(DW, 9, 7, SKB_DATA, 8));
    for (int i = PACKET; i < SCRATCH; i += 8)
        EMIT(ZERO(i));
    EMIT(MOV(1, 10), ADD(1, PACKET), MOV(2, 8), MOV(3, 9), CALL(probe_read_kernel),
         FAILIF(JNE, 0, 0));
    match_prefix(p, QUEUE("rx"), QUEUE_BYTES);
    match_prefix(p, QUEUE("tx"), QUEUE_BYTES);
    match_prefix(p, NETDEV, NET_BYTES);
    EMIT(JUMP(REJECT));
    resolve(p, MATCH);

    // r8 is the exact remaining length. All 19-digit values fit in u64.
    EMIT(IMM(6, 0));
    for (int i = 0; i < 19; i++) {
        EMIT(LOAD(B, 1, 10, PACKET + QUEUE_BYTES + i), FAILIF(JLT, 1, i ? '0' : '1'),
             FAILIF(JGT, 1, '9'), ADD(1, -'0'), INS(BPF_ALU64 | BPF_MUL | BPF_K, 6, 0, 0, 10),
             INS(BPF_ALU64 | BPF_ADD | BPF_X, 6, 1, 0, 0), BRANCH(JNE, 8, i + 2, 3),
             LOAD(B, 1, 10, PACKET + QUEUE_BYTES + i + 1), FAILIF(JNE, 1, 0), JUMP(STORE));
    }
    EMIT(JUMP(REJECT));
    resolve(p, STORE);
    // Atomic positive membership only. Overwrites lose proof, never fill a hole.
    EMIT(MOV(1, 6), INS(BPF_ALU64 | BPF_AND | BPF_K, 1, 0, 0, SLOTS - 1), SAVE(W, 10, 1, KEY),
         MAPFD(map), MOV(2, 10), ADD(2, KEY), CALL(map_lookup_elem), FAILIF(JEQ, 0, 0),
         INS(BPF_STX | BPF_ATOMIC | BPF_DW, 0, 6, 0, BPF_XCHG));
    resolve(p, REJECT);
    EMIT(EXIT_ZERO);
    resolve(p, INITIAL_NET);
    observe_change(p, map);
}

// The bpffs iterator exports just one aligned sequence per slot. seq_write
// failure yields a short stream, which the reader must reject.
static void make_iterator(struct program *p)
{
    EMIT(LOAD(DW, 2, 1, 24), FAILIF(JEQ, 2, 0), LOAD(DW, 1, 1, 0), LOAD(DW, 1, 1, 0),
         LOAD(DW, 3, 2, 0), SAVE(DW, 10, 3, -8), MOV(2, 10), ADD(2, -8), IMM(3, 8),
         CALL(seq_write));
    resolve(p, REJECT);
    EMIT(EXIT_ZERO);
}
