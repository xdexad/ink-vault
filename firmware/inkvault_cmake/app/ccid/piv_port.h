/* PIV applet <-> platform interface (smart-card mode).
 *
 * piv.c is plain C without HAL calls so that the host tests can run it with a
 * fake platform (firmware/tests/host/test_ccid.c, OpenSSL crypto). The firmware
 * implementation is piv_port_fw.c: vault entries, PKA, RNG, device UID.
 *
 * Only slot 9A (PIV Authentication, ECC P-256) exists in the MVP. */
#ifndef PIV_PORT_H
#define PIV_PORT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PIV_P256_LEN    32u
#define PIV_P256_PUB    65u     /* 0x04 || X || Y */
#define PIV_CERT_MAX    1200u   /* DER certificate in slot 9A */
#define PIV_PIN_LEN     8u      /* PIV PIN: 6..8 digits, padded with 0xFF to 8 bytes */
#define PIV_PIN_TRIES   3u

/* What is stored for slot 9A (public part + PIN state; the private scalar is
 * read separately, only for the operation that needs it). */
typedef struct {
  bool has_key;
  uint8_t pub[PIV_P256_PUB];
  uint16_t cert_len;
  uint8_t cert[PIV_CERT_MAX];
  uint8_t pin[PIV_PIN_LEN];     /* padded PIN (secret) */
  uint8_t tries;                /* PIN tries left */
} piv_slot_t;

/* The "card" is inserted (the vault is unlocked). */
bool piv_port_present(void);
/* Load slot 9A. No key yet: has_key false, default PIN "123456", 3 tries. */
bool piv_port_load(piv_slot_t *s);
/* Store slot 9A. d != NULL: a new private scalar (new key); NULL keeps it. */
bool piv_port_save(const piv_slot_t *s, const uint8_t *d);
/* Store only the PIN tries counter (after VERIFY). */
bool piv_port_save_tries(uint8_t tries);
/* Read the private scalar of slot 9A (caller wipes it). */
bool piv_port_priv(uint8_t d[PIV_P256_LEN]);

bool piv_port_keygen(uint8_t d[PIV_P256_LEN], uint8_t pub[PIV_P256_PUB]);
/* ECDSA P-256: (r, s) of the 32-byte hash h with key d; the firmware checks the
 * signature against pub before returning it (fault check). */
bool piv_port_sign(const uint8_t d[PIV_P256_LEN], const uint8_t pub[PIV_P256_PUB], const uint8_t h[32],
                   uint8_t r[32], uint8_t s[32]);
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
