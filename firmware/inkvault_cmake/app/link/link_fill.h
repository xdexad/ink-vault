/* Companion link v4: FILL_BEGIN / FILL_FIELD / FILL_END.
 * The host agent asks the device to type an entry into the focused
 * fields; the device checks the request against its own policy, asks the owner
 * and types the values itself through the USB keyboard. Called by link.c. */
#ifndef LINK_FILL_H
#define LINK_FILL_H

#include <stdbool.h>
#include <stdint.h>

/* FILL_BEGIN / FILL_FIELD / FILL_END, and POLL while a fill owns it: status,
 * response data in out (max LINK_MAX_PAYLOAD), *olen its length. */
uint8_t link_fill_cmd(uint8_t cmd, const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);
/* The last pending answer came from a fill: POLL goes to link_fill_cmd(). */
bool link_fill_owns_poll(void);
/* Another request arrived: its POLL outcome replaces the fill's. */
void link_fill_release_poll(void);
/* CANCEL: a waiting request is refused (reason 5), an active fill ends. */
void link_fill_cancel(void);
/* Main loop: owner's answer, typing done, timeouts, lock, USB reset. */
void link_fill_poll(void);
/* A fill is waiting for the owner or allowed (GET_INFO flag bit 6). */
bool link_fill_active(void);
/* An entry may fill on this host (exact or explicit "*.base"); false when locked. */
bool link_fill_host_known(const char *host);
/* Console: one line of state (no values). */
void link_fill_status(char *out, uint32_t max);

#endif /* LINK_FILL_H */
