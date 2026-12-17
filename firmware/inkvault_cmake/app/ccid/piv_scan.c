/* See piv_scan.h. Runs unprivileged on the device: no static RAM, no peripherals. */
#include "piv_scan.h"

#include <string.h>

#include "piv_der.h"

#define SW_WRONG_DATA      0x6A80u
#define SW_FUNC_NOT_SUPP   0x6A81u
#define SW_WRONG_LENGTH    0x6700u

uint32_t piv_scan_get_data(void *arg)
{
  piv_scan_t *sc = (piv_scan_t *)arg;
  if (sc->len > PIV_SCAN_MAX) return SW_WRONG_LENGTH;
  uint16_t t = 0, vl = 0;
  const uint8_t *v = NULL;
  if (der_get(sc->in, sc->len, &t, &v, &vl) == 0u || t != 0x5Cu || vl == 0u || vl > 3u) return SW_WRONG_DATA;
  sc->off = (uint16_t)(v - sc->in);
  sc->vlen = vl;
  return 0;
}

uint32_t piv_scan_generate(void *arg)
{
  piv_scan_t *sc = (piv_scan_t *)arg;
  if (sc->len > PIV_SCAN_MAX) return SW_WRONG_LENGTH;
  const uint8_t *ac, *alg;
  uint16_t acl, algl;
  if (!der_find(sc->in, sc->len, 0xACu, &ac, &acl) || !der_find(ac, acl, 0x80u, &alg, &algl) || algl != 1u) {
    return SW_WRONG_DATA;
  }
  sc->off = (uint16_t)(alg - sc->in);
  sc->vlen = 1u;
  return 0;
}

uint32_t piv_scan_put_data(void *arg)
{
  piv_scan_t *sc = (piv_scan_t *)arg;
  const uint8_t *d = sc->in;
  uint16_t lc = sc->len;
  if (lc > PIV_SCAN_MAX) return SW_WRONG_LENGTH;
  const uint8_t *tv, *obj, *cert, *comp, *in = NULL;
  uint16_t tl, ol, cl, compl_, inl = 0, t = 0;
  if (!der_find(d, lc, 0x5Cu, &tv, &tl) || !der_find(d, lc, 0x53u, &obj, &ol)) return SW_WRONG_DATA;
  if (tl != 3u || tv[0] != 0x5Fu || tv[1] != 0xC1u) return SW_FUNC_NOT_SUPP;
  if (tv[2] == 0x05u) sc->which = 0;                     /* 9A */
  else if (tv[2] == 0x0Au) sc->which = 1;                /* 9C */
  else if (tv[2] == 0x0Bu) sc->which = 2;                /* 9D */
  else return SW_FUNC_NOT_SUPP;
  if (!der_find(obj, ol, 0x70u, &cert, &cl) || cl == 0u || cl > PIV_CERT_MAX) return SW_WRONG_DATA;
  if (der_get(cert, cl, &t, &in, &inl) != cl || t != 0x30u) return SW_WRONG_DATA;   /* one DER SEQUENCE */
  if (der_find(obj, ol, 0x71u, &comp, &compl_) && compl_ == 1u && comp[0] != 0u) return SW_WRONG_DATA;  /* gzip */
  sc->off = (uint16_t)(cert - d);
  sc->vlen = cl;
  return 0;
}

uint32_t piv_scan_auth(void *arg)
{
  piv_scan_t *sc = (piv_scan_t *)arg;
  const uint8_t *d = sc->in;
  uint16_t lc = sc->len;
  if (lc > PIV_SCAN_MAX) return SW_WRONG_LENGTH;
  uint16_t t = 0;
  const uint8_t *dyn = NULL;
  uint16_t dl = 0;
  /* der_get() returns 0 for no data, so lc == 0 must be refused first */
  if (lc == 0u || der_get(d, lc, &t, &dyn, &dl) != lc || t != 0x7Cu) return SW_WRONG_DATA;
  const uint8_t *chal = NULL, *peer = NULL;
  uint16_t cl = 0;
  int have82 = 0;
  uint16_t off = 0;
  while (off < dl) {
    const uint8_t *v = NULL;
    uint16_t vl = 0;
    uint16_t sz = der_get(dyn + off, (uint16_t)(dl - off), &t, &v, &vl);
    if (sz == 0u) return SW_WRONG_DATA;
    if (t == 0x82u && vl == 0u && !have82) have82 = 1;
    else if (t == 0x81u && (vl == 32u || vl == 48u) && chal == NULL && peer == NULL) { chal = v; cl = vl; }
    else if (t == 0x85u && (vl == 65u || vl == 97u) && v[0] == 0x04u && chal == NULL && peer == NULL) { peer = v; cl = vl; }
    else return SW_WRONG_DATA;
    off = (uint16_t)(off + sz);
  }
  if (!have82 || (chal == NULL && peer == NULL)) return SW_WRONG_DATA;
  sc->off = (uint16_t)((chal ? chal : peer) - d);
  sc->vlen = cl;
  sc->which = chal ? 1u : 2u;
  return 0;
}
