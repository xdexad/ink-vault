/* PIV command data parsers that read the computer's bytes (BER-TLV structures).
 *
 * GET DATA, GENERATE, PUT DATA (a certificate for slot 9A) and GENERAL
 * AUTHENTICATE (the dynamic authentication template) are parsed before the
 * PIN or a key is checked, so any program on the computer can send them. The parsers below
 * need no applet state; piv.c runs them through piv_port_scan(), which on the
 * device means unprivileged in the sandbox (sandbox.h) on a copy of the data,
 * and checks the offsets they return against the data again. */
#ifndef PIV_SCAN_H
#define PIV_SCAN_H

#include <stdint.h>

#include "piv_port.h"

#define PIV_SCAN_MAX (PIV_CERT_MAX + 32u)   /* command data after chaining (CHAIN_MAX in piv.c) */

typedef struct {
  uint16_t len;                       /* in: command data length (<= PIV_SCAN_MAX) */
  uint16_t off, vlen;                 /* out: the certificate / the challenge / the peer point in in[] */
  uint8_t which;                      /* out: PUT DATA slot 0..2 (9A, 9C, 9D); GENERAL AUTHENTICATE 1 = 81, 2 = 85 */
  uint8_t in[PIV_SCAN_MAX];           /* in: command data */
} piv_scan_t;

/* GET DATA: one 5C TLV of 1..3 bytes (the object tag). Returns 0 (off/vlen = its value) or a status word. */
uint32_t piv_scan_get_data(void *arg);
/* GENERATE ASYMMETRIC KEY PAIR: AC { 80 = one algorithm byte }. Returns 0 (off = that byte) or a status word. */
uint32_t piv_scan_generate(void *arg);
/* PUT DATA: 5C = 5FC105 / 5FC10A / 5FC10B (certificate of slot 9A / 9C / 9D), 53 { 70 = one DER SEQUENCE,
 * 71 = 0 if present }. Returns 0 (off/vlen = the certificate, which = the slot) or a status word. */
uint32_t piv_scan_put_data(void *arg);
/* GENERAL AUTHENTICATE: exactly one 7C holding one empty 82 and either one 81 of 32 or 48 bytes (a digest to
 * sign, which = 1) or one 85 of 65 or 97 bytes starting with 04 (a peer public key for ECDH, which = 2).
 * Returns 0 (off/vlen = that value) or a status word. */
uint32_t piv_scan_auth(void *arg);

#endif /* PIV_SCAN_H */
