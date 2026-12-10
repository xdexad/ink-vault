/* Structure check of a link PUT request (add or change an entry).
 *
 * Request: id u16, type u8, then fields [tag u8][len u8][value]. put_scan()
 * walks that list and checks every value on its own (length, character set,
 * card number checksum, ranges); it needs no device state. It is the code
 * that reads the computer's bytes field by field, so the firmware runs it
 * unprivileged in the sandbox (sandbox.h) on a copy of the request: a bug in
 * it can only corrupt the sandbox arena. The caller then checks the result
 * against the original request again and applies the rules that need the
 * vault (does the entry exist, which fields its type allows). */
#ifndef PUT_SCAN_H
#define PUT_SCAN_H

#include <stdbool.h>
#include <stdint.h>

#include "link.h"

#define PUT_MAX_FIELDS 16u

typedef struct {
  uint16_t len;                       /* in: request length (<= LINK_MAX_PAYLOAD) */
  uint8_t in[LINK_MAX_PAYLOAD];       /* in: the request */
  uint8_t count;                      /* out: fields found (without the generate marker) */
  uint8_t gen;                        /* out: 1 = LINK_FIELD_GEN_PASSWORD was given */
  uint8_t tag[PUT_MAX_FIELDS];        /* out: per field: tag, value length, value offset in in[] */
  uint8_t flen[PUT_MAX_FIELDS];
  uint16_t off[PUT_MAX_FIELDS];
} put_scan_t;

/* arg: put_scan_t. Returns LINK_OK, LINK_ERR_LENGTH or LINK_ERR_VALUE. */
uint32_t put_scan(void *arg);

/* One field value on its own (also used by the tests). */
bool put_field_ok(uint8_t tag, const uint8_t *v, uint8_t len);

#endif
