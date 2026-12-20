/* vplc_bridge.h - zOMSp <-> mc7cpu over the shared-memory control block (include/mc7ctl.h).  C ABI, no callbacks to the host.
 *   vplc_bridge_open(ctl_path)      map the control file (created by mc7cpu --ctl, or created here and adopted by mc7cpu)
 *   vplc_bridge_attach(b, ctx, rid, aid, length)
 *                                   register a zOMSp stream object: every committed upload of `length` bytes ("MC7VPLC1" framed
 *                                   OMS image) is copied into the control block and posted as a request; the commit waits for ack
 *   vplc_bridge_post(b, cmd, data, len, timeout_ms)  any request from the host side (RUN/STOP/restarts/...); returns result
 * Direct-call alternative (same process, no shm): libmc7cpu.so mc7cpu_* functions. */
#ifndef VPLC_BRIDGE_H
#define VPLC_BRIDGE_H
#include <stddef.h>
#include <stdint.h>
#include "mc7ctl.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct vplc_bridge vplc_bridge;
struct zomsp_context;
vplc_bridge *vplc_bridge_open(const char *ctl_path, uint32_t payload_capacity);
void vplc_bridge_close(vplc_bridge *);
mc7ctl *vplc_bridge_ctl(vplc_bridge *);
/* result >= 0 ok; -1000 timeout; -1001 payload too large; -1002 no cpu (magic) */
int32_t vplc_bridge_post(vplc_bridge *, uint32_t cmd, const uint8_t *data, uint32_t len, uint32_t timeout_ms);
int32_t vplc_bridge_attach(vplc_bridge *, struct zomsp_context *, uint32_t rid, uint32_t aid, uint32_t length);
/* uploads seen / last upload result (for the host UI) */
uint32_t vplc_bridge_uploads(const vplc_bridge *);
int32_t vplc_bridge_last_result(const vplc_bridge *);
#ifdef __cplusplus
}
#endif
#endif
