/* Password check, application side (pwscan.h). */
#include "pwscan.h"

#include <stdio.h>
#include <string.h>

#include "pwcheck.h"
#include "vault.h"
#include "vlog.h"

#define SLOTS (VLOG_ID_ENTRY_END - 1u)      /* entry ids 1..446, index id - 1 */

static uint32_t tags[SLOTS];
static uint8_t flags[SLOTS];
static uint8_t group[SLOTS];

static void add_row(pwscan_t *r, uint16_t id)
{
  if (r->n < PWSCAN_ROWS) {
    r->row[r->n].id = id;
    r->row[r->n].group = group[id - 1u];
    r->row[r->n].flags = flags[id - 1u];
    r->n++;
  }
}

bool pwscan_run(pwscan_t *r)
{
  memset(r, 0, sizeof(*r));
  if (vault_key() == NULL) return false;
  memset(flags, 0, sizeof(flags));
  memset(group, 0, sizeof(group));
  for (uint16_t id = vlog_next(0); id != 0u; id = vlog_next(id)) {
    pwcheck_info_t in;
    if (!pwcheck_entry(id, &in) || !(in.flags & PWCHECK_HAS)) continue;
    tags[id - 1u] = in.tag;
    flags[id - 1u] = in.flags;
    r->checked++;
    if (in.flags & PWCHECK_WEAK) r->weak++;
    if (in.flags & PWCHECK_OLD) r->old++;
  }
  /* equal tags are candidates; the kernel compares the passwords themselves */
  uint8_t g = 0;
  for (uint16_t i = 0; i < SLOTS; i++) {
    if (!(flags[i] & PWCHECK_HAS) || group[i] != 0u) continue;
    bool any = false;
    for (uint16_t j = (uint16_t)(i + 1u); j < SLOTS; j++) {
      if (!(flags[j] & PWCHECK_HAS) || group[j] != 0u || tags[j] != tags[i]) continue;
      if (!pwcheck_same((uint16_t)(i + 1u), (uint16_t)(j + 1u))) continue;
      if (!any) {
        if (g < 255u) g++;
        group[i] = g;
        r->reused++;
        any = true;
      }
      group[j] = g;
      r->reused++;
    }
  }
  r->groups = g;
  for (uint8_t k = 1; k != 0u && k <= g; k++) {
    for (uint16_t i = 0; i < SLOTS; i++) if (group[i] == k) add_row(r, (uint16_t)(i + 1u));
  }
  for (uint16_t i = 0; i < SLOTS; i++) {
    if (group[i] == 0u && (flags[i] & PWCHECK_WEAK)) add_row(r, (uint16_t)(i + 1u));
  }
  for (uint16_t i = 0; i < SLOTS; i++) {
    if (group[i] == 0u && !(flags[i] & PWCHECK_WEAK) && (flags[i] & PWCHECK_OLD)) add_row(r, (uint16_t)(i + 1u));
  }
  memset(tags, 0, sizeof(tags));
  return true;
}

void pwscan_reasons(uint8_t f, char *out, uint32_t size)
{
  static const struct { uint8_t bit; const char *word; } w[] = {
    { PWCHECK_COMMON, "common" }, { PWCHECK_USER, "has user name" }, { PWCHECK_SHORT, "short" },
    { PWCHECK_SIMPLE, "simple" }, { PWCHECK_OLD, "over a year old" },
  };
  uint32_t n = 0;
  out[0] = '\0';
  for (uint32_t k = 0; k < sizeof(w) / sizeof(w[0]); k++) {
    if (!(f & w[k].bit)) continue;
    int m = snprintf(out + n, size - n, "%s%s", n ? ", " : "", w[k].word);
    if (m < 0 || (uint32_t)m >= size - n) {
      out[n] = '\0';                                    /* whole words only */
      break;
    }
    n += (uint32_t)m;
  }
}
