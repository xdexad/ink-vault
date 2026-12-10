/* Audit log of fills, see audit.h. */
#include "audit.h"

#include <string.h>

#include "crypto.h"
#include "rtc_clock.h"
#include "vault.h"

#define VLOG_TYPE_AUDIT 0xA0u

static struct {
  const void *key;      /* vault key the scan was made with (NULL = not scanned) */
  uint32_t last;
} a;

static bool ready(void)
{
  const void *k = vault_key();
  if (k == NULL) {
    a.key = NULL;
    return false;
  }
  if (a.key == k) return true;
  a.key = k;
  a.last = 0;
  uint8_t b[AUDIT_REC_MAX];
  /* The newest record holds the highest number: find it by the log's sequence numbers and decrypt only
   * that one (decrypting all slots took ~40 ms with a full log, the first time history was drawn). */
  uint16_t newest = vlog_newest(AUDIT_ID_FIRST, AUDIT_SLOTS);
  if (newest != 0u) {
    uint8_t type = 0;
    uint16_t len = 0;
    if (vlog_audit_get(newest, &type, b, sizeof(b), &len) == VLOG_OK && type == VLOG_TYPE_AUDIT && len >= 4u) {
      uint32_t no = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
      if (no % AUDIT_SLOTS == (uint32_t)(newest - AUDIT_ID_FIRST)) {   /* in its own slot: trusted */
        a.last = no;
        crypto_wipe(b, sizeof(b));
        return true;
      }
    }
  }
  for (uint16_t i = 0; i < AUDIT_SLOTS; i++) {                     /* fallback: every slot */
    uint8_t type = 0;
    uint16_t len = 0;
    if (vlog_audit_get((uint16_t)(AUDIT_ID_FIRST + i), &type, b, sizeof(b), &len) == VLOG_OK && type == VLOG_TYPE_AUDIT &&
        len >= 4u) {
      uint32_t no = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
      if (no > a.last) a.last = no;
    }
  }
  crypto_wipe(b, sizeof(b));
  return true;
}

static size_t put_str(uint8_t *b, size_t at, const char *s, size_t max)
{
  size_t l = s ? strlen(s) : 0u;
  if (l > max) l = max;
  b[at] = (uint8_t)l;
  if (l) memcpy(&b[at + 1u], s, l);
  return at + 1u + l;
}

void audit_add(uint8_t result, uint8_t reason, uint8_t kind, const char *domain, const char *title,
               const uint8_t *types, uint8_t n, uint16_t done, uint8_t step, const char *note)
{
  if (!ready()) return;
  uint8_t b[AUDIT_REC_MAX];
  uint32_t no = a.last + 1u, t = 0;
  bool valid = rtc_clock_is_set() && rtc_clock_get_unix(&t, NULL);
  if (n > AUDIT_TYPES_MAX) n = AUDIT_TYPES_MAX;
  for (int i = 0; i < 4; i++) {
    b[i] = (uint8_t)(no >> (8 * i));
    b[4 + i] = (uint8_t)(t >> (8 * i));
  }
  b[8] = valid ? 1u : 0u;
  b[9] = result;
  b[10] = reason;
  b[11] = kind;
  b[12] = step;
  b[13] = n;
  size_t at = 14u;
  if (n) memcpy(&b[at], types, n);
  at += n;
  b[at++] = (uint8_t)done;
  b[at++] = (uint8_t)(done >> 8);
  at = put_str(b, at, domain, AUDIT_DOMAIN_MAX);
  at = put_str(b, at, title, AUDIT_TITLE_MAX);
  at = put_str(b, at, note, AUDIT_NOTE_MAX);
  if (vlog_audit_put((uint16_t)(AUDIT_ID_FIRST + no % AUDIT_SLOTS), VLOG_TYPE_AUDIT, b, (uint16_t)at) == VLOG_OK) a.last = no;
}

uint32_t audit_last(void)
{
  return ready() ? a.last : 0u;
}

size_t audit_raw(uint32_t no, uint8_t *buf, size_t max)
{
  if (no == 0u || !ready() || no > a.last || a.last - no >= AUDIT_SLOTS) return 0;
  uint8_t type = 0;
  uint16_t len = 0;
  if (vlog_audit_get((uint16_t)(AUDIT_ID_FIRST + no % AUDIT_SLOTS), &type, buf, (uint16_t)max, &len) != VLOG_OK ||
      type != VLOG_TYPE_AUDIT || len < 4u) return 0;
  uint32_t got = (uint32_t)buf[0] | ((uint32_t)buf[1] << 8) | ((uint32_t)buf[2] << 16) | ((uint32_t)buf[3] << 24);
  return got == no ? len : 0u;
}

static bool get_str(const uint8_t *b, size_t len, size_t *at, char *out, size_t max)
{
  if (*at >= len) return false;
  size_t l = b[*at];
  if (l > max || *at + 1u + l > len) return false;
  memcpy(out, &b[*at + 1u], l);
  out[l] = '\0';
  *at += 1u + l;
  return true;
}

bool audit_decode(const uint8_t *b, size_t len, audit_rec_t *r)
{
  memset(r, 0, sizeof(*r));
  if (len < 14u) return false;
  r->no = (uint32_t)b[0] | ((uint32_t)b[1] << 8) | ((uint32_t)b[2] << 16) | ((uint32_t)b[3] << 24);
  r->time = (uint32_t)b[4] | ((uint32_t)b[5] << 8) | ((uint32_t)b[6] << 16) | ((uint32_t)b[7] << 24);
  r->time_valid = (b[8] & 1u) != 0u;
  r->result = b[9];
  r->reason = b[10];
  r->kind = b[11];
  r->step = b[12];
  r->n = b[13];
  size_t at = 14u;
  if (r->n > AUDIT_TYPES_MAX || at + r->n + 2u > len) return false;
  memcpy(r->types, &b[at], r->n);
  at += r->n;
  r->done = (uint16_t)(b[at] | (b[at + 1u] << 8));
  at += 2u;
  return get_str(b, len, &at, r->domain, AUDIT_DOMAIN_MAX) && get_str(b, len, &at, r->title, AUDIT_TITLE_MAX) &&
         get_str(b, len, &at, r->note, AUDIT_NOTE_MAX);
}

bool audit_get(uint32_t no, audit_rec_t *r)
{
  uint8_t b[AUDIT_REC_MAX];
  size_t l = audit_raw(no, b, sizeof(b));
  return l && audit_decode(b, l, r);
}

const char *audit_result_name(uint8_t result)
{
  static const char *const names[] = { "?", "typed", "partly typed", "nothing typed", "refused", "BLOCKED",
                                       "no entry", "timed out", "flow step", "sign-in moved", "typed (device)",
                                       "new pw saved", "old pw kept", "import" };
  return result < sizeof(names) / sizeof(names[0]) ? names[result] : "?";
}
