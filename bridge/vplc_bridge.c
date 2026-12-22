#define _GNU_SOURCE
#include "vplc_bridge.h"
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
typedef CRITICAL_SECTION bridge_lock;
#define LOCK_INIT(l) InitializeCriticalSection(l)
#define LOCK(l) EnterCriticalSection(l)
#define UNLOCK(l) LeaveCriticalSection(l)
static void nap(void) { Sleep(1); }
static uint64_t now_ms(void) { return GetTickCount64(); }
/* map the control file, grown to `least` bytes; the size mapped goes to *len */
static void *map_file(const char *path, size_t least, size_t *len) {
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f == INVALID_HANDLE_VALUE) return NULL;
    LARGE_INTEGER have;
    void *p = NULL;
    if (GetFileSizeEx(f, &have)) {
        *len = (size_t)have.QuadPart > least ? (size_t)have.QuadPart : least;
        HANDLE m = CreateFileMappingA(f, NULL, PAGE_READWRITE, (DWORD)((uint64_t)*len >> 32), (DWORD)*len, NULL); /* grows the file */
        if (m) { p = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, *len); CloseHandle(m); }
    }
    CloseHandle(f);
    return p;
}
static void unmap_file(void *p, size_t len) { (void)len; UnmapViewOfFile(p); }
#else
#include <fcntl.h>
#include <pthread.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
typedef pthread_mutex_t bridge_lock;
#define LOCK_INIT(l) pthread_mutex_init(l, NULL)
#define LOCK(l) pthread_mutex_lock(l)
#define UNLOCK(l) pthread_mutex_unlock(l)
static void nap(void) { usleep(200); }
static uint64_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void *map_file(const char *path, size_t least, size_t *len) {
    int fd = open(path, O_RDWR | O_CREAT, 0666);
    if (fd < 0) return NULL;
    off_t have = lseek(fd, 0, SEEK_END);
    if ((size_t)have < least && ftruncate(fd, (off_t)least) != 0) { close(fd); return NULL; }
    *len = (size_t)have > least ? (size_t)have : least;
    void *p = mmap(NULL, *len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return p == MAP_FAILED ? NULL : p;
}
static void unmap_file(void *p, size_t len) { munmap(p, len); }
#endif

/* from zomsp.h (kept local so this compiles without the z7 tree; the ABI is the one libzomsp exports) */
typedef struct zomsp_invocation zomsp_invocation;
typedef struct zomsp_buffer zomsp_buffer;
typedef uint64_t (*zomsp_stream_validator)(void *, const zomsp_invocation *, const uint8_t *, size_t);
typedef void (*zomsp_stream_complete)(void *, const zomsp_invocation *, zomsp_buffer *);
extern int32_t zomsp_stream(struct zomsp_context *, uint32_t, uint32_t, uint32_t, zomsp_stream_validator, zomsp_stream_complete, void *);
extern int32_t zomsp_object(struct zomsp_context *, uint32_t, uint32_t, uint32_t);
extern int32_t zomsp_transactions(struct zomsp_context *, uint8_t);
extern size_t zomsp_buffer_size(const zomsp_buffer *);
extern intptr_t zomsp_buffer_read(const zomsp_buffer *, size_t, uint8_t *, size_t);

struct vplc_bridge {
    mc7ctl *ctl;
    size_t map_len;
    bridge_lock lock;
    uint32_t uploads;
    int32_t last;
};

vplc_bridge *vplc_bridge_open(const char *path, uint32_t cap) {
    size_t len = 0;
    void *p = map_file(path, MC7CTL_HEADER_SIZE + (size_t)cap, &len);
    if (!p) return NULL;
    vplc_bridge *b = calloc(1, sizeof *b);
    b->ctl = p;
    b->map_len = len;
    LOCK_INIT(&b->lock);
    return b;
}
void vplc_bridge_close(vplc_bridge *b) { if (b) { unmap_file(b->ctl, b->map_len); free(b); } }
mc7ctl *vplc_bridge_ctl(vplc_bridge *b) { return b->ctl; }
uint32_t vplc_bridge_uploads(const vplc_bridge *b) { return b->uploads; }
int32_t vplc_bridge_last_result(const vplc_bridge *b) { return b->last; }


int32_t vplc_bridge_post(vplc_bridge *b, uint32_t cmd, const uint8_t *data, uint32_t len, uint32_t timeout_ms) {
    mc7ctl *k = b->ctl;
    if (__atomic_load_n(&k->magic, __ATOMIC_ACQUIRE) != MC7CTL_MAGIC) return -1002;
    if (len > k->payload_capacity || MC7CTL_HEADER_SIZE + (size_t)len > b->map_len) return -1001;
    LOCK(&b->lock);
    uint64_t t0 = now_ms();
    int32_t r = -1000;
    /* previous request still in flight? */
    while (__atomic_load_n(&k->ack_seq, __ATOMIC_ACQUIRE) != k->req_seq)
        if (now_ms() - t0 > timeout_ms) goto out; else nap();
    if (len) memcpy(MC7CTL_PAYLOAD(k), data, len);
    k->payload_len = len;
    k->cmd = cmd;
    uint32_t seq = k->req_seq + 1;
    __atomic_store_n(&k->req_seq, seq, __ATOMIC_RELEASE);
    while (__atomic_load_n(&k->ack_seq, __ATOMIC_ACQUIRE) != seq)
        if (now_ms() - t0 > timeout_ms) goto out; else nap();
    r = k->result;
out:
    UNLOCK(&b->lock);
    return r;
}

static uint64_t validate(void *u, const zomsp_invocation *c, const uint8_t *d, size_t n) { (void)u; (void)c; (void)d; (void)n; return 0; }

static void complete(void *u, const zomsp_invocation *c, zomsp_buffer *buf) {
    (void)c;
    vplc_bridge *b = u;
    size_t n = zomsp_buffer_size(buf);
    uint8_t *img = malloc(n ? n : 1);
    if (!img) return;
    zomsp_buffer_read(buf, 0, img, n);
    b->uploads++;
    if (n < MC7CTL_FRAME_HEADER || memcmp(img, MC7CTL_FRAME_MAGIC, 8) != 0) { b->last = -1003; free(img); return; }
    uint32_t len, cmd;
    memcpy(&len, img + 8, 4); /* LE host */
    memcpy(&cmd, img + 12, 4);
    if (MC7CTL_FRAME_HEADER + (size_t)len > n) { b->last = -1004; free(img); return; }
    b->last = vplc_bridge_post(b, cmd, img + MC7CTL_FRAME_HEADER, len, 10000);
    free(img);
}

int32_t vplc_bridge_attach(vplc_bridge *b, struct zomsp_context *ctx, uint32_t rid, uint32_t aid, uint32_t length) {
    int32_t r = zomsp_object(ctx, rid, 201, 9001);
    if (r != 0) return r;
    r = zomsp_transactions(ctx, 1);
    if (r != 0) return r;
    return zomsp_stream(ctx, rid, aid, length, validate, complete, b);
}
