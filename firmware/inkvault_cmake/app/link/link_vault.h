/* Companion link protocol v2: vault commands with on-device confirmation
 * (firmware/LINK_PROTOCOL.md "Vault commands"). Called by link.c. */
#ifndef LINK_VAULT_H
#define LINK_VAULT_H

#include <stdbool.h>
#include <stdint.h>

#include "link.h"

/* Commands 0x06..0x08 and 0x10..0x15: status, response data in out (max
 * LINK_MAX_PAYLOAD), *olen its length. LINK_ERR_UNKNOWN if not ours. */
uint8_t link_vault_cmd(uint8_t cmd, const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);
/* SET_TIME: true = set now; false = *status (PENDING = confirmation asked). */
bool link_vault_time_check(uint32_t unix_s, uint8_t *status);
/* Main loop (from link_poll): confirmation answers, timeouts, session end. */
void link_vault_poll(void);
bool link_vault_session(void);

#endif /* LINK_VAULT_H */
