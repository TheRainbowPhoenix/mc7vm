#define _GNU_SOURCE
#include "vplc_bridge.h"
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#include <pthread.h>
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
#ifdef _WIN32
    CRITICAL_SECTION lock;
#else
    pthread_mutex_t lock;
#endif
    uint32_t uploads;
    int32_t last;
};

#ifdef _WIN32
/* atomic helpers: the ctl block is shared with mc7cpu, keep acquire/release semantics */
static uint32_t ctl_load32(const uint32_t *p) { return (uint32_t)InterlockedOr((volatile LONG *)p, 0); }
static void ctl_store32(uint32_t *p, uint32_t v) { InterlockedExchange((volatile LONG *)p, (LONG)v); }
#else
static uint32_t ctl_load32(const uint32_t *p) { return __atomic_load_n(p, __ATOMIC_ACQUIRE); }
static void ctl_store32(uint32_t *p, uint32_t v) { __atomic_store_n(p, v, __ATOMIC_RELEASE); }
#endif

vplc_bridge *vplc_bridge_open(const char *path, uint32_t cap) {
#ifdef _WIN32
    WCHAR wpath[MAX_PATH];
    if (!MultiByteToWideChar(CP_UTF8, 0, path, -1, wpath, MAX_PATH)) return NULL;
    HANDLE fd = CreateFileW(wpath, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                            NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (fd == INVALID_HANDLE_VALUE) return NULL;
    size_t len = MC7CTL_HEADER_SIZE + (size_t)cap;
    LARGE_INTEGER have;
    if (!GetFileSizeEx(fd, &have)) { CloseHandle(fd); return NULL; }
    if ((size_t)have.QuadPart < len && SetFilePointer(fd, (LONG)len, NULL, FILE_BEGIN) == INVALID_SET_FILE_POINTER
        && !SetEndOfFile(fd)) { CloseHandle(fd); return NULL; }
    if ((size_t)have.QuadPart > len) len = (size_t)have.QuadPart;
    HANDLE map = CreateFileMappingW(fd, NULL, PAGE_READWRITE, 0, 0, NULL);
    CloseHandle(fd);
    if (!map) return NULL;
    void *p = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    CloseHandle(map);
    if (!p) return NULL;
    vplc_bridge *b = calloc(1, sizeof *b);
    b->ctl = p;
    b->map_len = len;
    InitializeCriticalSection(&b->lock);
    return b;
#else
    int fd = open(path, O_RDWR | O_CREAT, 0666);
    if (fd < 0) return NULL;
    off_t have = lseek(fd, 0, SEEK_END);
    size_t len = MC7CTL_HEADER_SIZE + (size_t)cap;
    if ((size_t)have < len && ftruncate(fd, (off_t)len) != 0) { close(fd); return NULL; }
    if ((size_t)have > len) len = (size_t)have;
    void *p = mmap(NULL, len, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (p == MAP_FAILED) return NULL;
    vplc_bridge *b = calloc(1, sizeof *b);
    b->ctl = p;
    b->map_len = len;
    pthread_mutex_init(&b->lock, NULL);
    return b;
#endif
}
void vplc_bridge_close(vplc_bridge *b) {
    if (!b) return;
#ifdef _WIN32
    UnmapViewOfFile(b->ctl);
    DeleteCriticalSection(&b->lock);
#else
    munmap(b->ctl, b->map_len);
#endif
    free(b);
}
mc7ctl *vplc_bridge_ctl(vplc_bridge *b) { return b->ctl; }
uint32_t vplc_bridge_uploads(const vplc_bridge *b) { return b->uploads; }
int32_t vplc_bridge_last_result(const vplc_bridge *b) { return b->last; }

#ifdef _WIN32
static uint64_t now_ms(void) { LARGE_INTEGER f, t; QueryPerformanceCounter(&t); QueryPerformanceFrequency(&f); return (uint64_t)(t.QuadPart * 1000 / f.QuadPart); }
static void ctl_sleep(void) { Sleep(1); }
#else
static uint64_t now_ms(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return (uint64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000; }
static void ctl_sleep(void) { usleep(200); }
#endif

int32_t vplc_bridge_post(vplc_bridge *b, uint32_t cmd, const uint8_t *data, uint32_t len, uint32_t timeout_ms) {
    mc7ctl *k = b->ctl;
    if (ctl_load32(&k->magic) != MC7CTL_MAGIC) return -1002;
    if (len > k->payload_capacity || MC7CTL_HEADER_SIZE + (size_t)len > b->map_len) return -1001;
#ifdef _WIN32
    EnterCriticalSection(&b->lock);
#else
    pthread_mutex_lock(&b->lock);
#endif
    uint64_t t0 = now_ms();
    int32_t r = -1000;
    /* previous request still in flight? */
    while (ctl_load32(&k->ack_seq) != k->req_seq)
        if (now_ms() - t0 > timeout_ms) goto out; else ctl_sleep();
    if (len) memcpy(MC7CTL_PAYLOAD(k), data, len);
    k->payload_len = len;
    k->cmd = cmd;
    uint32_t seq = k->req_seq + 1;
    ctl_store32(&k->req_seq, seq);
    while (ctl_load32(&k->ack_seq) != seq)
        if (now_ms() - t0 > timeout_ms) goto out; else ctl_sleep();
    r = k->result;
out:
#ifdef _WIN32
    LeaveCriticalSection(&b->lock);
#else
    pthread_mutex_unlock(&b->lock);
#endif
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
