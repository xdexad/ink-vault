/* Minimal PIV card applet (NIST SP 800-73-4 subset) for the smart-card mode.
 *
 * Three keys, ECC P-256 or P-384, generated on the device: slot 9A (PIV Authentication: sign after VERIFY in this
 * session), 9C (Digital Signature: sign only right after a VERIFY, PIN policy "always"), 9D (Key Management:
 * ECDH, GENERAL AUTHENTICATE with 85). Commands: SELECT, GET DATA (discovery 7E, CHUID 5FC102, certificates
 * 5FC105 / 5FC10A / 5FC10B), VERIFY (PIN 80), CHANGE REFERENCE DATA (PIN 80, PUK 81), RESET RETRY COUNTER (PUK +
 * new PIN), GENERATE ASYMMETRIC KEY PAIR (alg 11 / 14), PUT DATA (certificates), GENERAL AUTHENTICATE, GET RESPONSE;
 * command chaining (CLA 0x10) and 61xx for long answers.
 *
 * GENERATE, PUT DATA, CHANGE REFERENCE DATA, RESET RETRY COUNTER and every GENERAL AUTHENTICATE wait for the
 * owner: piv_apdu() returns PIV_PENDING and the caller asks on the device, then calls piv_resume(). The
 * kernel's hold is bound to the operation and the slot (piv_confirm_arg). No management key: key management
 * over the card interface is guarded by the physical confirmation instead. */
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
  PIV_OP_SIGN,        /* GENERAL AUTHENTICATE: ECDSA, slot 9A or 9C */
  PIV_OP_GENERATE,    /* new key in a slot (replaces the old one) */
  PIV_OP_CERT,        /* PUT DATA: certificate of a slot */
  PIV_OP_PIN,         /* CHANGE REFERENCE DATA: new PIV PIN (old PIN already checked) */
  PIV_OP_ECDH,        /* GENERAL AUTHENTICATE: key agreement, slot 9D */
  PIV_OP_PUK,         /* CHANGE REFERENCE DATA: new PUK (old PUK already checked) */
  PIV_OP_UNBLOCK,     /* RESET RETRY COUNTER: new PIN (PUK already checked) */
  PIV_OP_PINRESET,    /* device menu / console: PIN and PUK back to the defaults */
} piv_op_t;

/* The kernel confirmation argument of an operation (KC_OP_PIV): op | slot << 8 (slot 0x9A / 0x9C / 0x9D, 0). */
#define PIV_CONFIRM_ARG(op, slot)  ((uint32_t)(op) | (uint32_t)(slot) << 8)

/* Card reset (power on / off, vault locked): PIN state, chaining and pending
 * operation are forgotten. */
void piv_reset(void);
/* Process one command APDU. rsp gets data + SW (<= PIV_RSP_MAX bytes). */
piv_status_t piv_apdu(const uint8_t *cmd, uint16_t len, uint8_t *rsp, uint16_t *rsp_len);
piv_op_t piv_pending(void);
/* PIV_CONFIRM_ARG of the pending operation (0 if none): what the device asks about and the kernel allows. */
uint32_t piv_confirm_arg(void);
/* Finish the pending operation: allowed by the owner or not (refused, timed out). */
void piv_resume(bool allowed, uint8_t *rsp, uint16_t *rsp_len);
/* Drop the pending operation without an answer (abort, power off, USB reset, lock). */
void piv_cancel(void);

/* Device-side helpers (console / menu, after the owner confirmed on the device). */
bool piv_generate_now(uint8_t slot, uint8_t alg);   /* slot 0x9A / 0x9C / 0x9D, alg 0x11 (P-256) / 0x14 (P-384) */
/* The public key of a slot (65 or 97 bytes); returns its length, 0 for no key. */
uint16_t piv_public_key(uint8_t slot, uint8_t pub[97]);
uint8_t piv_pin_tries(void);
bool piv_pin_reset(void);   /* default PIN 123456 and PUK 12345678, 3 tries each */
uint8_t piv_puk_tries(void);
/* Bit i set: slot i (9A, 9C, 9D) holds a key; bit i + 3: that key is P-384. */
uint8_t piv_key_slots(void);

#endif /* PIV_H */
