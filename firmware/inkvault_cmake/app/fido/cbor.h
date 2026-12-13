/* Minimal CBOR (RFC 8949) for CTAP2: definite lengths only, integers up to 32 bits, no floats and no tags.
 * The writer emits what the caller gives it in that order (the caller keeps CTAP2's canonical key order);
 * the reader never recurses and never reads past its buffer: any error sticks in `err`. */
#ifndef CBOR_H
#define CBOR_H

#include <stdbool.h>
#include <stdint.h>

#define CBOR_UINT   0u
#define CBOR_NEG    1u
#define CBOR_BYTES  2u
#define CBOR_TEXT   3u
#define CBOR_ARRAY  4u
#define CBOR_MAP    5u
#define CBOR_SIMPLE 7u

typedef struct {
  uint8_t *p;
  uint16_t n, max;
  bool err;                 /* out of room */
} cbw_t;

void cbw_init(cbw_t *w, uint8_t *buf, uint16_t max);
void cbw_head(cbw_t *w, uint8_t major, uint32_t val);
void cbw_int(cbw_t *w, int32_t v);
void cbw_bytes(cbw_t *w, const void *data, uint16_t len);
void cbw_text(cbw_t *w, const char *s, uint16_t len);
void cbw_str(cbw_t *w, const char *s);          /* NUL-terminated text */
void cbw_bool(cbw_t *w, bool v);
static inline void cbw_map(cbw_t *w, uint32_t n) { cbw_head(w, CBOR_MAP, n); }
static inline void cbw_array(cbw_t *w, uint32_t n) { cbw_head(w, CBOR_ARRAY, n); }

typedef struct {
  const uint8_t *p;
  uint16_t n, pos;
  bool err;                 /* malformed, unsupported or past the end */
} cbr_t;

void cbr_init(cbr_t *r, const uint8_t *buf, uint16_t len);
/* The next item's major type without consuming it (0xFF at the end or after an error). */
uint8_t cbr_peek(const cbr_t *r);
/* Consume a head: major type and argument (a length, a count or an integer). */
bool cbr_head(cbr_t *r, uint8_t *major, uint32_t *val);
/* Skip one complete item (nested arrays and maps too, at most 8 levels and 256 items). */
bool cbr_skip(cbr_t *r);
bool cbr_int(cbr_t *r, int32_t *v);            /* major 0 or 1, within int32 */
bool cbr_bytes(cbr_t *r, const uint8_t **data, uint16_t *len);
bool cbr_text(cbr_t *r, const char **s, uint16_t *len);
bool cbr_bool(cbr_t *r, bool *v);
bool cbr_map(cbr_t *r, uint32_t *n);
bool cbr_array(cbr_t *r, uint32_t *n);
/* Text equal to a C string. */
bool cbr_text_is(const char *s, uint16_t len, const char *want);

#endif
