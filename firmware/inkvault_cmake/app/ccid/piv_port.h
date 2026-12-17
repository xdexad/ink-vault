/* PIV applet <-> platform interface (smart-card mode).
 *
 * piv.c is plain C without HAL calls so that the host tests can run it with a
 * fake platform (firmware/tests/host/test_ccid.c, OpenSSL crypto). The firmware
 * implementation is piv_port_fw.c: vault entries, PKA, RNG, device UID.
 *
 * Slots 9A (PIV Authentication), 9C (Digital Signature) and 9D (Key Management), ECC P-256 or P-384 (the
 * curve follows from the stored public key's length), each in its own record; the PIV PIN and PUK live with slot 9A (older devices stored only that record). */
#ifndef PIV_PORT_H
#define PIV_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PIV_ALG_P256    0x11u   /* PIV algorithm identifiers */
#define PIV_ALG_P384    0x14u
#define PIV_P256_LEN    32u
#define PIV_P256_PUB    65u     /* 0x04 || X || Y */
#define PIV_P384_LEN    48u
#define PIV_P384_PUB    97u
#define PIV_KEY_MAX     PIV_P384_LEN
#define PIV_PUB_MAX     PIV_P384_PUB
#define PIV_CERT_MAX    1200u   /* DER certificate of one slot */
#define PIV_PIN_LEN     8u      /* PIV PIN / PUK: 6..8 digits, padded with 0xFF to 8 bytes */
#define PIV_PIN_TRIES   3u
#define PIV_PUK_TRIES   3u
#define PIV_SLOTS       3u      /* index 0 = 9A, 1 = 9C, 2 = 9D */

/* What is stored for one slot (public part; the private scalar is read separately, only for the operation
 * that needs it). */
typedef struct {
  bool has_key;
  uint8_t alg;                  /* PIV_ALG_P256 / PIV_ALG_P384 when has_key */
  uint8_t pub[PIV_PUB_MAX];
  uint16_t cert_len;
  uint8_t cert[PIV_CERT_MAX];
} piv_slot_t;

/* Scalar / coordinate size and public key size of an algorithm, 0 for an unknown one. */
static inline uint16_t piv_alg_len(uint8_t alg)
{
  return alg == PIV_ALG_P256 ? PIV_P256_LEN : alg == PIV_ALG_P384 ? PIV_P384_LEN : 0u;
}

static inline uint16_t piv_alg_pub(uint8_t alg)
{
  return alg == PIV_ALG_P256 ? PIV_P256_PUB : alg == PIV_ALG_P384 ? PIV_P384_PUB : 0u;
}

/* PIN and PUK state (secret). */
typedef struct {
  uint8_t pin[PIV_PIN_LEN];     /* padded PIN */
  uint8_t tries;                /* PIN tries left */
  uint8_t puk[PIV_PIN_LEN];     /* padded PUK */
  uint8_t puk_tries;            /* PUK tries left */
} piv_pins_t;

/* The "card" is inserted (the vault is unlocked). */
bool piv_port_present(void);
/* Load slot i (0..2). No key yet: has_key false. */
bool piv_port_load(uint8_t i, piv_slot_t *s);
/* Store slot i. d != NULL: a new private scalar (new key); NULL keeps it. */
bool piv_port_save(uint8_t i, const piv_slot_t *s, const uint8_t *d);
/* PIN and PUK. Nothing stored yet: PIN "123456", PUK "12345678", 3 tries each. */
bool piv_port_load_pins(piv_pins_t *k);
bool piv_port_save_pins(const piv_pins_t *k);
/* Read the private scalar of slot i (piv_alg_len(alg) bytes; caller wipes it). */
bool piv_port_priv(uint8_t i, uint8_t alg, uint8_t d[PIV_KEY_MAX]);

/* Every buffer below is piv_alg_len(alg) bytes (keys, hash, r, s, secret) or piv_alg_pub(alg) bytes (points). */
bool piv_port_keygen(uint8_t alg, uint8_t *d, uint8_t *pub);
/* ECDSA: (r, s) of the hash value h with key d; the firmware checks the signature against pub before
 * returning it (fault check). */
bool piv_port_sign(uint8_t alg, const uint8_t *d, const uint8_t *pub, const uint8_t *h, uint8_t *r, uint8_t *s);
/* ECDH (slot 9D): the X coordinate of d * peer; false for a point not on the curve. */
bool piv_port_ecdh(uint8_t alg, const uint8_t *d, const uint8_t *peer, uint8_t *secret);
bool piv_port_sha256(const void *data, size_t len, uint8_t out[32]);
bool piv_port_random(void *buf, size_t len);
/* 16 bytes that identify this device (CHUID GUID, certificate serial). */
void piv_port_guid(uint8_t guid[16]);
void piv_port_wipe(void *p, size_t len);
/* Console self-test of the signature (firmware port only; prints the result). */
void piv_port_selftest(void);

/* Parsers of the computer's command data (piv_scan.h) run through this. The firmware runs fn(arg)
 * unprivileged in the sandbox, whose data area is piv_port_scan_area() (at least sizeof(piv_scan_t)
 * bytes); the test platform calls it directly. */
typedef uint32_t (*piv_scan_fn)(void *arg);
void *piv_port_scan_area(void);
uint32_t piv_port_scan(piv_scan_fn fn, void *arg);

#endif /* PIV_PORT_H */
