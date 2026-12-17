/* Companion link v4/v5: pairing (commit-then-reveal, SAS confirmed on the
 * device), resuming a paired computer's session (v5) and the encrypted SECURE
 * channel. Called by link.c. */
#ifndef LINK_SECURE_H
#define LINK_SECURE_H

#include <stdbool.h>
#include <stdint.h>

#define LINK_SECURE_OVERHEAD 21u   /* counter 4 + inner cmd 1 + tag 16 */
#define LINK_SECURE_SAS_LEN  8u    /* 6 digits + NUL, padded */

/* The owner's answer to a waiting pairing, passed in by link_poll(). */
enum { LINK_PAIR_WAIT = 0, LINK_PAIR_YES = 1, LINK_PAIR_NO = 2 };

/* PAIR_COMMIT (0x30): H (32) -> dev_pub (65). PAIR_REVEAL (0x32): host_pub (65)
 * -> 7 with the 6-digit SAS in sas[] for the screen (link.c asks the owner, the
 * POLL of link_vault answers the decision); link_secure_pair_abort() if the
 * question cannot be shown. */
uint8_t link_secure_commit(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);
uint8_t link_secure_reveal(const uint8_t *p, uint16_t len, char sas[LINK_SECURE_SAS_LEN]);
void link_secure_pair_abort(void);

/* SECURE (0x31): decrypt the request (counter, ciphertext of [cmd][payload], tag)
 * into *icmd / inner[*ilen]; *ctr = its counter. Status 9 not paired, 2 length,
 * 3 replay / bad tag. */
uint8_t link_secure_open(uint8_t seq, const uint8_t *p, uint16_t len, uint8_t *icmd, uint8_t *inner, uint16_t *ilen,
                         uint32_t *ctr);
/* Encrypt the inner response [status][data] for the response to request `ctr`. */
bool link_secure_seal(uint8_t seq, uint32_t req_ctr, uint8_t status, const uint8_t *data, uint16_t dlen, uint8_t *out,
                      uint16_t *olen);

/* PAIR_RESUME (0x33, v5): id (8) + nonce_h (16) of a paired computer -> nonce_d (16);
 * 8 locked, 10 unknown computer, 6 a used session is active. */
uint8_t link_secure_resume(const uint8_t *p, uint16_t len, uint8_t *out, uint16_t *olen);
/* End the session now (the owner forgot the paired computers). */
void link_secure_end(void);

bool link_secure_paired(void);
/* A computer is paired (stored in the vault) or was paired since boot — plain FILL /
 * vault commands are refused (17) even without a session. */
bool link_secure_required(void);
/* Count of unknown computers turned away since the start (a forgotten pairing resumed, a pairing refused). */
uint32_t link_secure_strangers(void);
/* A pairing waits for the owner (its POLL / CANCEL may come plain). */
bool link_secure_pairing(void);
/* Right after the owner allowed a pairing, the host's one plain POLL that reports it is allowed. */
bool link_secure_pair_poll_due(void);
void link_secure_pair_poll_done(void);
/* Main loop: owner = the owner's answer while a pairing waits (LINK_PAIR_*); host = the
 * link port is open on a configured USB device. Ends the session on lock or !host.
 * The kernel never calls the application's UI: link_poll() asks and withdraws. */
void link_secure_poll(bool host, uint8_t owner);
/* Console: one line of state (no keys). */
void link_secure_status(char *out, uint32_t max);

#endif /* LINK_SECURE_H */
