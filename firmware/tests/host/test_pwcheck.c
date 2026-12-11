/* Password check: the rules (pwcheck_rules) and the scan (pwscan_run) over a fake
 * vault, with the real pwcheck.c and pwscan.c. The record log, the entries and
 * the crypto helpers are stubs below. Synthetic passwords only. */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "pwcheck.h"
#include "pwscan.h"
#include "vault.h"
#include "vlog.h"

static int checks, failures;
#define CHECK(c) do { checks++; if (!(c)) { failures++; printf("FAIL %s:%d %s\n", __FILE__, __LINE__, #c); } } while (0)

/* -- fake vault --------------------------------------------------------------------------- */
typedef struct { uint8_t type; const char *pw; const char *user; uint32_t changed; } fake_t;
uint32_t fake_rtc_now;                     /* stub_vault/rtc_clock.h: 0 = clock not set */
static fake_t vault[VLOG_ID_ENTRY_END];
static bool unlocked = true;
static int reads;

const uint8_t *vault_key(void) { static const uint8_t k[1]; return unlocked ? k : NULL; }

bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  if (id == 0u || id >= VLOG_ID_ENTRY_END || vault[id].type == 0u) return false;
  if (type) *type = vault[id].type;
  if (len) *len = 0;
  return true;
}

uint16_t vlog_next(uint16_t after)
{
  for (uint16_t id = (uint16_t)(after + 1u); id < VLOG_ID_ENTRY_END; id++) if (vault[id].type) return id;
  return 0;
}

vlog_result_t entry_fields(uint16_t id, entry_want_t *want, uint32_t count)
{
  reads++;
  for (uint32_t k = 0; k < count; k++) {
    const char *v = want[k].tag == FIELD_PASSWORD ? vault[id].pw : want[k].tag == FIELD_USER ? vault[id].user : NULL;
    want[k].len = 0;
    if (!v) continue;
    size_t l = strlen(v);
    if (l > want[k].max && !want[k].cut) continue;
    if (l > want[k].max) l = want[k].max;
    memcpy(want[k].out, v, l);
    want[k].len = (uint16_t)l;
  }
  return VLOG_OK;
}

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  *len = 0;
  if (tag == FIELD_CHANGED && vault[id].changed && max >= 4u) {   /* u32 LE */
    uint8_t *b = out;
    for (int i = 0; i < 4; i++) b[i] = (uint8_t)(vault[id].changed >> (8 * i));
    *len = 4;
  }
  return VLOG_OK;
}

bool entry_changed(uint16_t id, uint32_t *unix_s)
{
  if (!vault[id].changed) return false;
  *unix_s = vault[id].changed;
  return true;
}

bool crypto_random(void *buf, size_t len) { memset(buf, 0x5A, len); return true; }
void crypto_wipe(void *p, size_t len) { memset(p, 0, len); }
bool crypto_equal(const void *a, const void *b, size_t len) { return memcmp(a, b, len) == 0; }

/* Weak on purpose: the tag of "aa" and "ab" collide, so the scan must confirm with pwcheck_same. */
bool crypto_hmac_sha256(const void *key, size_t key_len, const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN])
{
  (void)key; (void)key_len;
  memset(out, 0, CRYPTO_SHA256_LEN);
  out[0] = (uint8_t)len;
  out[1] = len ? ((const uint8_t *)data)[0] : 0u;
  return true;
}

static uint8_t rules(const char *pw, const char *user)
{
  return pwcheck_rules((const uint8_t *)pw, (uint16_t)strlen(pw), (const uint8_t *)user, (uint16_t)strlen(user));
}

int main(void)
{
  /* rules */
  CHECK(rules("", "") == 0);
  CHECK(rules("Tr4in-Sofa-Lamp-92", "sam") == PWCHECK_HAS);
  CHECK(rules("correct horse battery staple", "") == PWCHECK_HAS);       /* long phrase: fine */
  CHECK(rules("Ab1!", "") & PWCHECK_SHORT);
  CHECK(rules("abcdefghij", "") & PWCHECK_SIMPLE);
  CHECK(!(rules("abcdefghijklmnopq", "") & PWCHECK_SIMPLE));             /* 17 lower-case letters */
  CHECK(rules("zzzzzzzzzzzzzzzzzzzz", "") & PWCHECK_SIMPLE);             /* one character repeated */
  CHECK(rules("Password123", "") & PWCHECK_COMMON);
  CHECK(rules("QWERTY", "") & PWCHECK_COMMON);
  CHECK(rules("123456789", "") & PWCHECK_COMMON);
  CHECK(rules("987654321", "") & PWCHECK_COMMON);
  CHECK(!(rules("31415926535", "") & PWCHECK_COMMON));
  CHECK(!(rules("password12345", "") & PWCHECK_COMMON));                 /* 5 digits after it */
  CHECK(rules("Kim-Sommer-2025!", "kim.sommer@mail.example") & PWCHECK_USER);   /* a part: "sommer" */
  CHECK(!(rules("Kim-Berg-2025!x", "kim.sommer@mail.example") & PWCHECK_USER));  /* "kim" alone: too short */
  CHECK(!(rules("Demo-Northwind-7341", "demo.user") & PWCHECK_USER));             /* parts under 5 */
  CHECK(rules("xX-alice-Xx-77", "alice@mail.example") & PWCHECK_USER);
  CHECK(rules("xX-ALICE-Xx-77", "Alice") & PWCHECK_USER);
  CHECK(!(rules("xX-al-Xx-77??", "al") & PWCHECK_USER));                 /* user names under 3 characters */

  /* scan: two groups (1, 3, 5 / 2, 6), a tag collision (7, 8) that is not a match, a weak one,
   * a card and a smart-card key record that are not checked */
  vault[1] = (fake_t){ ENTRY_PASSWORD, "Shared-Pass-2024!", "a", 0 };
  vault[2] = (fake_t){ ENTRY_PASSWORD, "Other-Shared-77#x", "b", 0 };
  vault[3] = (fake_t){ ENTRY_PASSWORD, "Shared-Pass-2024!", "c", 0 };
  vault[4] = (fake_t){ ENTRY_PASSWORD, "Unique-Pass-1234$", "d", 0 };
  vault[5] = (fake_t){ ENTRY_PASSWORD, "Shared-Pass-2024!", "e", 0 };
  vault[6] = (fake_t){ ENTRY_PASSWORD, "Other-Shared-77#x", "f", 0 };
  vault[7] = (fake_t){ ENTRY_PASSWORD, "Xq9#Lm2$Vw7!Pz4&", "g", 0 };
  vault[8] = (fake_t){ ENTRY_PASSWORD, "Xa1@Kb2#Lc3$Md4%", "h", 0 };      /* same length and first byte as 7 */
  vault[9] = (fake_t){ ENTRY_PASSWORD, "letmein", "i", 0 };
  vault[10] = (fake_t){ ENTRY_CARD, NULL, NULL, 0 };
  vault[11] = (fake_t){ ENTRY_KEY, "Shared-Pass-2024!", NULL, 0 };       /* never read */
  vault[446] = (fake_t){ ENTRY_PASSWORD, "Unique-Last-0001%", "z", 0 };
  vault[4].changed = 1700000000u;                       /* 2023-11-14: over a year before "now" below */
  vault[7].changed = 1790000000u;                       /* a few months before "now" */
  vault[1].changed = 1700000000u;                       /* old and reused: listed as reused */

  static pwscan_t r;
  reads = 0;
  CHECK(pwscan_run(&r));                                /* no clock: nothing is "old" */
  CHECK(r.old == 0 && r.n == 6);
  fake_rtc_now = 1800000000u;                           /* 2027-01-15 */
  reads = 0;
  CHECK(pwscan_run(&r));
  CHECK(r.checked == 10);
  CHECK(r.reused == 5);
  CHECK(r.groups == 2);
  CHECK(r.weak == 1);
  CHECK(r.old == 2);
  CHECK(r.n == 7);
  CHECK(r.row[6].id == 4 && (r.row[6].flags & PWCHECK_OLD) && !(r.row[6].flags & PWCHECK_WEAK));   /* old ones last */
  CHECK(r.row[0].id == 1 && (r.row[0].flags & PWCHECK_OLD));
  CHECK(r.row[0].id == 1 && r.row[1].id == 3 && r.row[2].id == 5 && r.row[0].group == 1 && r.row[2].group == 1);
  CHECK(r.row[3].id == 2 && r.row[4].id == 6 && r.row[3].group == 2);
  CHECK(r.row[5].id == 9 && r.row[5].group == 0 && (r.row[5].flags & PWCHECK_COMMON) && (r.row[5].flags & PWCHECK_SHORT));
  CHECK(reads < 40);                                     /* the collision pair is compared once, not every pair */

  unlocked = false;
  CHECK(!pwscan_run(&r));
  CHECK(r.n == 0);

  char why[48];
  pwscan_reasons(PWCHECK_HAS | PWCHECK_SHORT | PWCHECK_COMMON, why, sizeof(why));
  CHECK(strcmp(why, "common, short") == 0);
  pwscan_reasons(PWCHECK_HAS | PWCHECK_SHORT | PWCHECK_COMMON | PWCHECK_USER | PWCHECK_SIMPLE, why, 12);
  CHECK(strcmp(why, "common") == 0);                    /* cut at a word, never mid-word */
  pwscan_reasons(PWCHECK_HAS | PWCHECK_OLD, why, sizeof(why));
  CHECK(strcmp(why, "over a year old") == 0);

  printf("test_pwcheck: %s (%d checks, %d failures)\n", failures ? "FAIL" : "OK", checks, failures);
  return failures ? 1 : 0;
}
