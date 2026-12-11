/* Fuzzer for the PUT structure check (app/link/put_scan.c), the code that runs in the
 * unprivileged sandbox. Oracle: put_scan() never reads past the request (exact-size copy
 * inside an ASan-checked heap block), its result agrees with an independent walk of the
 * field list, and every field it reports lies inside the request, in order, with the tag
 * and length found there. Half of the inputs are built from valid tags so that the value
 * checks are reached. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "entries.h"
#include "put_scan.h"

static unsigned long ok_count;

static const uint8_t tags[] = { FIELD_TITLE, FIELD_USER, FIELD_PASSWORD, FIELD_URL, FIELD_NOTES, FIELD_AUTOTYPE,
                                FIELD_TOTP_SECRET, FIELD_TOTP_DIGITS, FIELD_TOTP_PERIOD, FIELD_TOTP_ALGO,
                                FIELD_PW_NEW, FIELD_EXPIRES, FIELD_PINNED, FIELD_ID_GIVEN, FIELD_ID_NUMBER, FIELD_ID_PROFILE,
                                FIELD_CARD_HOLDER, FIELD_CARD_NUMBER, FIELD_CARD_EXPIRY, FIELD_CARD_LAST4,
                                LINK_FIELD_GEN_PASSWORD, 0, 47, 48, 255 };

/* Independent walk: structure only (lengths, count, duplicates, generate marker). */
static int ref_walk(const uint8_t *p, uint16_t len, uint8_t *count)
{
  uint8_t seen[256] = { 0 };
  unsigned n = 0, gen = 0;
  *count = 0;
  if (len < 3u || len > LINK_MAX_PAYLOAD) return LINK_ERR_LENGTH;
  if (p[2] == ENTRY_KEY || p[2] > ENTRY_CARD) return LINK_ERR_VALUE;
  unsigned i = 3;
  while (i < len) {
    if (i + 2u > len || i + 2u + p[i + 1] > len) return LINK_ERR_LENGTH;
    uint8_t t = p[i], l = p[i + 1];
    if (t == LINK_FIELD_GEN_PASSWORD) {
      if (l || gen++) return LINK_ERR_VALUE;
    } else {
      if (!put_field_ok(t, &p[i + 2], l) || n >= PUT_MAX_FIELDS || (t < 48u && seen[t])) return LINK_ERR_VALUE;
      seen[t] = 1;
      n++;
    }
    i += 2u + l;
  }
  *count = (uint8_t)n;
  return LINK_OK;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
  uint8_t req[LINK_MAX_PAYLOAD + 8u];
  size_t len = 0;
  if (size >= 1u && (data[0] & 1u)) {              /* structured: header, then valid-looking fields */
    size_t i = 1;
    for (int h = 0; h < 3 && i < size; h++) req[len++] = data[i++];
    if (len == 3u) req[2] = (uint8_t)(req[2] % 7u == ENTRY_KEY ? 0u : req[2] % 7u);   /* a valid type */
    while (i + 1u < size && len + 2u < sizeof(req)) {
      uint8_t t = tags[data[i++] % sizeof(tags)];
      uint8_t l = (data[i] & 0x80u) ? 0u : data[i] % 24u;   /* empty = remove the field */
      i++;
      if (len + 2u + l > sizeof(req)) break;
      req[len++] = t;
      req[len++] = l;
      for (uint8_t k = 0; k < l; k++, i++) {
        uint8_t d = i < size ? data[i] : (uint8_t)k;
        req[len++] = (d & 0xC0u) == 0xC0u ? d : (uint8_t)(0x20u + d % 95u);   /* mostly printable */
      }
    }
  } else {
    len = size > sizeof(req) ? sizeof(req) : size;
    memcpy(req, data, len);
  }

  put_scan_t *sc = malloc(sizeof(*sc));
  memset(sc, 0xA5, sizeof(*sc));
  sc->len = (uint16_t)len;
  uint8_t *exact = NULL;
  if (len <= LINK_MAX_PAYLOAD) {
    memcpy(sc->in, req, len);
  }
  uint32_t st = put_scan(sc);
  uint8_t rc;
  int ref = ref_walk(req, (uint16_t)len, &rc);
  if ((int)st != ref) { fprintf(stderr, "status %u, reference %d\n", (unsigned)st, ref); abort(); }
  if (st == LINK_OK) {
    if (sc->count != rc || sc->count > PUT_MAX_FIELDS) { fprintf(stderr, "field count\n"); abort(); }
    unsigned end = 3;
    for (unsigned k = 0; k < sc->count; k++) {
      unsigned o = sc->off[k];
      if (o < end + 2u || o + sc->flen[k] > len || req[o - 2u] != sc->tag[k] || req[o - 1u] != sc->flen[k]) {
        fprintf(stderr, "field %u out of place\n", k);
        abort();
      }
      end = o + sc->flen[k];
    }
    ok_count++;
  }
  /* the value checks on an exact-size copy: any read past a field shows up in ASan */
  if (st == LINK_OK) {
    for (unsigned k = 0; k < sc->count; k++) {
      exact = malloc(sc->flen[k] ? sc->flen[k] : 1u);
      memcpy(exact, &req[sc->off[k]], sc->flen[k]);
      if (!put_field_ok(sc->tag[k], exact, sc->flen[k])) { fprintf(stderr, "field %u no longer ok\n", k); abort(); }
      free(exact);
    }
  }
  free(sc);
  return 0;
}

void fuzz_report(void)
{
  printf("fuzz_put: %lu requests accepted\n", ok_count);
}
