/* Minimal PIV card applet (NIST SP 800-73-4 subset) for the smart-card mode.
 *
 * One key: slot 9A (PIV Authentication), ECC P-256, generated on the device.
 * Commands: SELECT, GET DATA (discovery 7E, CHUID 5FC102, cert 9A 5FC105),
 * VERIFY / CHANGE REFERENCE DATA (PIV PIN 80), GENERATE ASYMMETRIC KEY PAIR (9A,
 * alg 11), PUT DATA (cert 9A), GENERAL AUTHENTICATE (ECDSA sign with 9A),
 * GET RESPONSE; command chaining (CLA 0x10) and 61xx for long answers.
 *
 * GENERATE, PUT DATA, CHANGE REFERENCE DATA and every GENERAL AUTHENTICATE wait for the owner:
 * piv_apdu() returns PIV_PENDING and the caller asks on the device, then calls
 * piv_resume(). No management key: key management over the card interface is
 * guarded by the physical confirmation instead. */
#ifndef PIV_H
#define PIV_H

#include <stdbool.h>
#include <stdint.h>

#define PIV_APDU_MAX   261u   /* short APDU: 4 header + 1 Lc + 255 data + 1 Le */
#define PIV_RSP_MAX    258u   /* 256 data + SW1 SW2 */

typedef enum {
  PIV_DONE = 0,       /* response in rsp */
  PIV_PENDING,        /* waiting for the owner: call piv_resume() */
} piv_status_t;

typedef enum {
  PIV_OP_NONE = 0,
  PIV_OP_SIGN,        /* GENERAL AUTHENTICATE, slot 9A */
  PIV_OP_GENERATE,    /* new key in slot 9A (replaces the old one) */
  PIV_OP_CERT,        /* PUT DATA: certificate of slot 9A */
  PIV_OP_PIN,         /* CHANGE REFERENCE DATA: new PIV PIN (old PIN already checked) */
} piv_op_t;

/* Card reset (power on / off, vault locked): PIN state, chaining and pending
 * operation are forgotten. */
void piv_reset(void);
/* Process one command APDU. rsp gets data + SW (<= PIV_RSP_MAX bytes). */
piv_status_t piv_apdu(const uint8_t *cmd, uint16_t len, uint8_t *rsp, uint16_t *rsp_len);
piv_op_t piv_pending(void);
/* Finish the pending operation: allowed by the owner or not (refused, timed out). */
void piv_resume(bool allowed, uint8_t *rsp, uint16_t *rsp_len);
/* Drop the pending operation without an answer (abort, power off, USB reset, lock). */
void piv_cancel(void);

/* Device-side helpers (console / menu, after the owner confirmed on the device). */
bool piv_generate_now(void);
bool piv_has_key(void);
bool piv_public_key(uint8_t pub[65]);
uint8_t piv_pin_tries(void);
bool piv_pin_reset(void);   /* default PIN 123456, 3 tries */

#endif /* PIV_H */
