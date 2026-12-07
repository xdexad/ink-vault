/* DER helpers and the self-signed certificate, see piv_der.h. */
#include "piv_der.h"

#include <string.h>

uint16_t der_len_size(uint16_t n)
{
  return n < 0x80u ? 1u : n < 0x100u ? 2u : 3u;
}

uint16_t der_put_hdr(uint8_t *out, uint16_t tag, uint16_t len)
{
  uint16_t i = 0;
  if (tag > 0xFFu) out[i++] = (uint8_t)(tag >> 8);
  out[i++] = (uint8_t)tag;
  if (len < 0x80u) {
    out[i++] = (uint8_t)len;
  } else if (len < 0x100u) {
    out[i++] = 0x81u;
    out[i++] = (uint8_t)len;
  } else {
    out[i++] = 0x82u;
    out[i++] = (uint8_t)(len >> 8);
    out[i++] = (uint8_t)len;
  }
  return i;
}

uint16_t der_get(const uint8_t *p, uint16_t n, uint16_t *tag, const uint8_t **val, uint16_t *vlen)
{
  uint16_t i = 0;
  *tag = 0;                                   /* defined outputs even on failure */
  *val = NULL;
  *vlen = 0;
  if (n < 2u) return 0;
  uint16_t t = p[i++];
  if ((t & 0x1Fu) == 0x1Fu) {                 /* two-byte tag (5F C1, 7F 49, ...) */
    if (i >= n || (p[i] & 0x80u)) return 0;   /* three-byte tags are not used by PIV */
    t = (uint16_t)((t << 8) | p[i++]);
  }
  if (i >= n) return 0;
  uint16_t l = p[i++];
  if (l == 0x81u) {
    if (i >= n) return 0;
    l = p[i++];
  } else if (l == 0x82u) {
    if (i + 1u >= n) return 0;
    l = (uint16_t)((p[i] << 8) | p[i + 1]);
    i += 2u;
  } else if (l > 0x80u || l == 0x80u) {
    return 0;                                  /* indefinite / longer lengths */
  }
  if (l > n - i) return 0;
  *tag = t;
  *val = p + i;
  *vlen = l;
  return (uint16_t)(i + l);
}

bool der_find(const uint8_t *p, uint16_t n, uint16_t tag, const uint8_t **val, uint16_t *vlen)
{
  uint16_t off = 0;
  while (off < n) {
    uint16_t t;
    const uint8_t *v;
    uint16_t l;
    uint16_t sz = der_get(p + off, (uint16_t)(n - off), &t, &v, &l);
    if (sz == 0u) return false;
    if (t == tag) {
      *val = v;
      *vlen = l;
      return true;
    }
    off = (uint16_t)(off + sz);
  }
  return false;
}

/* INTEGER from a 32-byte unsigned big-endian value: strip leading zeros,
 * add one 0x00 if the top bit is set. */
static uint16_t put_uint(uint8_t *out, const uint8_t v[32])
{
  uint16_t z = 0;
  while (z < 31u && v[z] == 0u) z++;
  uint16_t n = (uint16_t)(32u - z);
  bool pad = (v[z] & 0x80u) != 0u;
  out[0] = 0x02;
  out[1] = (uint8_t)(n + (pad ? 1u : 0u));
  uint16_t i = 2;
  if (pad) out[i++] = 0;
  memcpy(out + i, v + z, n);
  return (uint16_t)(i + n);
}

uint16_t der_ecdsa_sig(const uint8_t r[32], const uint8_t s[32], uint8_t *out)
{
  uint8_t tmp[70];
  uint16_t n = put_uint(tmp, r);
  n = (uint16_t)(n + put_uint(tmp + n, s));
  uint16_t h = der_put_hdr(out, 0x30, n);
  memcpy(out + h, tmp, n);
  return (uint16_t)(h + n);
}

static const uint8_t OID_ECDSA_SHA256[] = { 0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02 };
static const uint8_t SPKI_ALG[] = { 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01,
                                    0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07 };
static const uint8_t VALIDITY[] = { 0x30, 0x1E,
                                    0x17, 0x0D, '2', '6', '0', '1', '0', '1', '0', '0', '0', '0', '0', '0', 'Z',
                                    0x17, 0x0D, '4', '9', '1', '2', '3', '1', '2', '3', '5', '9', '5', '9', 'Z' };

/* Name ::= SEQUENCE { SET { SEQUENCE { OID commonName, UTF8String cn } } } */
static uint16_t put_name(uint8_t *out, const char *cn, uint16_t cl)
{
  uint16_t i = 0;
  out[i++] = 0x30; out[i++] = (uint8_t)(cl + 11u);
  out[i++] = 0x31; out[i++] = (uint8_t)(cl + 9u);
  out[i++] = 0x30; out[i++] = (uint8_t)(cl + 7u);
  out[i++] = 0x06; out[i++] = 0x03; out[i++] = 0x55; out[i++] = 0x04; out[i++] = 0x03;
  out[i++] = 0x0C; out[i++] = (uint8_t)cl;
  memcpy(out + i, cn, cl);
  return (uint16_t)(i + cl);
}

uint16_t der_selfsigned_cert(const char *cn, const uint8_t serial[8], const uint8_t pub[65],
                             der_hash_fn hash, der_sign_fn sign, void *ctx, uint8_t *out, uint16_t max)
{
  uint8_t body[400];            /* TBSCertificate content */
  uint16_t cl = (uint16_t)strlen(cn);
  if (cl > 64u) cl = 64u;
  uint16_t n = 0;
  static const uint8_t ver[] = { 0xA0, 0x03, 0x02, 0x01, 0x02 };
  memcpy(body + n, ver, sizeof(ver)); n = (uint16_t)(n + sizeof(ver));
  body[n++] = 0x02; body[n++] = 8;
  memcpy(body + n, serial, 8);
  body[n] &= 0x7Fu;              /* positive */
  body[n] |= 0x01u;              /* and not starting with a zero byte */
  n = (uint16_t)(n + 8u);
  memcpy(body + n, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256)); n = (uint16_t)(n + sizeof(OID_ECDSA_SHA256));
  n = (uint16_t)(n + put_name(body + n, cn, cl));
  memcpy(body + n, VALIDITY, sizeof(VALIDITY)); n = (uint16_t)(n + sizeof(VALIDITY));
  n = (uint16_t)(n + put_name(body + n, cn, cl));
  body[n++] = 0x30; body[n++] = 0x59;   /* SubjectPublicKeyInfo */
  memcpy(body + n, SPKI_ALG, sizeof(SPKI_ALG)); n = (uint16_t)(n + sizeof(SPKI_ALG));
  body[n++] = 0x03; body[n++] = 0x42; body[n++] = 0x00;
  memcpy(body + n, pub, 65); n = (uint16_t)(n + 65u);

  uint8_t tbs[420];
  uint16_t tl = der_put_hdr(tbs, 0x30, n);
  memcpy(tbs + tl, body, n);
  tl = (uint16_t)(tl + n);

  uint8_t h[32], sig[80];
  if (!hash(tbs, tl, h)) return 0;
  uint16_t sl = sign(h, sig, ctx);
  if (sl == 0u || sl > 72u) return 0;

  uint16_t content = (uint16_t)(tl + sizeof(OID_ECDSA_SHA256) + 1u + der_len_size((uint16_t)(sl + 1u)) + 1u + sl);
  uint16_t total = (uint16_t)(1u + der_len_size(content) + content);
  if (total > max) return 0;
  uint16_t i = der_put_hdr(out, 0x30, content);
  memcpy(out + i, tbs, tl); i = (uint16_t)(i + tl);
  memcpy(out + i, OID_ECDSA_SHA256, sizeof(OID_ECDSA_SHA256)); i = (uint16_t)(i + sizeof(OID_ECDSA_SHA256));
  i = (uint16_t)(i + der_put_hdr(out + i, 0x03, (uint16_t)(sl + 1u)));
  out[i++] = 0x00;
  memcpy(out + i, sig, sl);
  return (uint16_t)(i + sl);
}
