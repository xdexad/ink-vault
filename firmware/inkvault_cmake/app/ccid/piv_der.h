/* Small DER/BER-TLV helpers for the PIV applet: TLV writer with definite
 * lengths, the ECDSA signature encoding and the self-signed certificate. */
#ifndef PIV_DER_H
#define PIV_DER_H

#include <stdbool.h>
#include <stdint.h>

/* Bytes needed for a length field of value n (1, 2 or 3). */
uint16_t der_len_size(uint16_t n);
/* Write tag (1 or 2 bytes, tag > 0xFF = two bytes) + length; returns bytes written. */
uint16_t der_put_hdr(uint8_t *out, uint16_t tag, uint16_t len);
/* Parse one TLV at p[0..n): tag (1-2 bytes), length (up to 0x82), value.
 * Returns the total size of the TLV, 0 on a malformed/truncated TLV. */
uint16_t der_get(const uint8_t *p, uint16_t n, uint16_t *tag, const uint8_t **val, uint16_t *vlen);
/* Find the first TLV with this tag among the TLVs in p[0..n). */
bool der_find(const uint8_t *p, uint16_t n, uint16_t tag, const uint8_t **val, uint16_t *vlen);

/* ECDSA-Sig-Value ::= SEQUENCE { r INTEGER, s INTEGER }; out >= 72 bytes. */
uint16_t der_ecdsa_sig(const uint8_t r[32], const uint8_t s[32], uint8_t *out);

/* Self-signed X.509 v3 certificate for a P-256 key: subject = issuer =
 * CN=<cn>, serial = 8 bytes, validity 2026-01-01 .. 2049-12-31, ecdsa-with-SHA256.
 * Signing goes through the callback (hash -> DER signature). Returns the length,
 * 0 if out is too small or signing failed. */
typedef uint16_t (*der_sign_fn)(const uint8_t hash[32], uint8_t *sig_der, void *ctx);
typedef bool (*der_hash_fn)(const void *data, uint16_t len, uint8_t out[32]);
uint16_t der_selfsigned_cert(const char *cn, const uint8_t serial[8], const uint8_t pub[65],
                             der_hash_fn hash, der_sign_fn sign, void *ctx, uint8_t *out, uint16_t max);

#endif /* PIV_DER_H */
