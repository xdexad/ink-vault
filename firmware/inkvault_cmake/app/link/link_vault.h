/* Companion link protocol v2: vault commands with on-device confirmation
 *. Called by link.c. */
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
/* HOST_STATUS: ver 1, cpu u8, ram u8 (0..100, 255 unknown), n u8 (0..4), n x {code u8 1..5, arg u16}. */
uint8_t link_vault_host_status(const uint8_t *p, uint16_t len);
/* HOST_PAGE: secure = it came inside SECURE (never accepted plain). */
uint8_t link_vault_host_page(const uint8_t *p, uint16_t len, bool secure);
/* Main loop (from link_poll): confirmation answers, timeouts, session end. */
void link_vault_poll(void);
bool link_vault_session(void);
/* A confirmed request (session, put, delete, clock, backup, restore) waits for the owner. */
bool link_vault_waiting(void);
/* ENTER_DFU: ask the owner "UPDATE FIRMWARE?" -> status (7 pending, 6 busy). */
uint8_t link_vault_dfu_ask(void);
/* The owner allowed the update: true once (link.c then reboots into the ROM DFU). */
bool link_vault_take_dfu(void);
/* Pairing: show the SAS ("PAIR COMPUTER?") -> 7 / 6; take: the owner allowed it (once). */
uint8_t link_vault_pair_ask(const char *sas);
bool link_vault_take_pair(void);
/* The pairing ended (session gone, new commit): withdraw a waiting "PAIR COMPUTER?" and drop any
 * approval that was not consumed, so a later reveal can never inherit it. */
void link_vault_pair_cancel(void);
/* Largest response data for LIST / GET (smaller inside SECURE). */
void link_vault_set_out_max(uint16_t max);

#endif /* LINK_VAULT_H */
