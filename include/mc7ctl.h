/* mc7ctl.h - vPLC CPU control block, shared memory (mmap'd file), C ABI.
 *
 * One writer per side: the HOST (zOMSp bridge, a test, any language) writes cmd/payload/req_seq; the CPU (mc7cpu --ctl FILE) writes
 * everything else.  Data (I/Q/M/T/C/DB) is not in here: it is the z7 shm (s7_plc_shm: I@0 Q@65536 M@131072 T@196608 C@262144
 * DB n @327680 + n*65536, big-endian), shared by mc7cpu, z7 and any client.
 *
 * Request protocol (lock-free, one request in flight):
 *   host: wait ack_seq == req_seq; write payload[0..payload_len], payload_len, cmd; release-store req_seq = req_seq + 1
 *   cpu : at the start of every cycle (and every poll_us while stopped) acquire-load req_seq; if != ack_seq: execute,
 *         write result, release-store ack_seq = req_seq
 * Layout: this header (MC7CTL_HEADER_SIZE bytes), then payload_capacity bytes of payload.  All integers native-endian (same host).
 */
#ifndef MC7CTL_H
#define MC7CTL_H
#include <stdint.h>

#define MC7CTL_MAGIC 0x4C54434Du /* "MCTL" little-endian */
#define MC7CTL_VERSION 1u
#define MC7CTL_HEADER_SIZE 4096u
#define MC7CTL_DIAG 64u

enum mc7ctl_cmd {
    MC7CTL_NONE = 0,
    MC7CTL_INSTALL = 1,       /* payload = OMS objects: flash commit + install (passive, not compiled)   result = objects   */
    MC7CTL_ACTIVATE = 2,      /* compile what is not compiled (FC, FB, OB), lay out new DBs               result = rejected  */
    MC7CTL_DOWNLOAD = 3,      /* INSTALL + ACTIVATE in one request (what a zOMSp program upload does)     result = rejected  */
    MC7CTL_RUN = 4,           /* STOP -> RUN                                                                                  */
    MC7CTL_STOP = 5,          /* RUN -> STOP (no cycles; outputs keep their last value)                                       */
    MC7CTL_SAVE_RETAIN = 6,   /* write RData/retain.o now                                                                     */
    MC7CTL_WARM_RESTART = 7,  /* re-lay out every DB from start values + retain.o                                             */
    MC7CTL_COLD_RESTART = 8,  /* re-lay out every DB from start values only                                                   */
    MC7CTL_SHUTDOWN = 9,      /* power off: retain.o, then mc7cpu exits                                                       */
    MC7CTL_CYCLE = 10,        /* (test hook, not a PLC function) in STOP: run exactly one scan now        result = faults    */
    MC7CTL_REPLACE = 11       /* DOWNLOAD that replaces the whole program: blocks, DBs and types not in   result = rejected  */
                              /* the payload are gone, flash included (an AX SwLoader / TIA full load)                     */
};
enum mc7ctl_state { MC7CTL_BOOT = 0, MC7CTL_STATE_STOP = 1, MC7CTL_STATE_RUN = 2, MC7CTL_STATE_OFF = 3 };

typedef struct mc7ctl {
    uint32_t magic;            /*   0 */
    uint32_t version;          /*   4 */
    uint32_t header_size;      /*   8 = MC7CTL_HEADER_SIZE */
    uint32_t payload_capacity; /*  12 */
    uint32_t req_seq;          /*  16 host */
    uint32_t ack_seq;          /*  20 cpu  */
    uint32_t cmd;              /*  24 host: enum mc7ctl_cmd */
    int32_t result;            /*  28 cpu: >= 0 ok (see cmd), < 0 error */
    uint32_t payload_len;      /*  32 host */
    uint32_t state;            /*  36 cpu: enum mc7ctl_state */
    uint32_t cycle_us;         /*  40 cpu: configured cycle time (0 = free running) */
    uint32_t last_cycle_us;    /*  44 cpu: duration of the last cycle */
    uint64_t cycles;           /*  48 cpu */
    uint64_t steps;            /*  56 cpu: VM steps (all cycles) */
    uint32_t blocks[4];        /*  64 cpu: loaded OB, DB, FC, FB */
    uint32_t rejected;         /*  80 cpu: blocks the compiler rejected (they report diag 8206) */
    uint32_t faults;           /*  84 cpu: VM faults (all cycles) */
    uint32_t diag_count;       /*  88 cpu: entries written so far; ring index = n % MC7CTL_DIAG */
    uint32_t cpu_pid;          /*  92 cpu */
    uint32_t diag[MC7CTL_DIAG];/*  96 cpu: code << 16 | kind << 14 | number (kind: OB 0, DB 1, FC 2, FB 3) */
} mc7ctl;                      /* 352 bytes used of MC7CTL_HEADER_SIZE */

/* Program_Alarm (SFB 108) event ring, written by the CPU inside the header page (after the 352-byte block):
 *   u32 count at MC7CTL_ALARM_RING (entries written so far, little-endian host order), then MC7CTL_ALARM_N records of 3 x u32
 *   {key = instance byte offset in the z7 image, state (1 coming / 0 going), ms tick}; record i at index count % MC7CTL_ALARM_N. */
#define MC7CTL_ALARM_RING 1024u
#define MC7CTL_ALARM_N 128u

#define MC7CTL_PAYLOAD(ctl) ((uint8_t *)(ctl) + MC7CTL_HEADER_SIZE)

/* Framing of a program upload carried over zOMSp (the stream length is fixed per registration, so the payload is padded):
 *   "MC7VPLC1" | u32 LE payload length | u32 LE cmd (normally MC7CTL_DOWNLOAD) | payload | zero padding */
#define MC7CTL_FRAME_MAGIC "MC7VPLC1"
#define MC7CTL_FRAME_HEADER 16u

#endif
