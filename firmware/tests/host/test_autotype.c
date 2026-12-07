/* Host tests of manual typing (app/vault/autotype.c). The vault is faked here
 * (vlog_exists / entry_field over a static table of synthetic entries); TOTP
 * codes go through the real app/otp/otp_entry.c and app/otp/otp.c with HMAC
 * from OpenSSL (stub_otp/otp_host_shim.c). */
#include <stdio.h>
#include <string.h>

#include "autotype.h"
#include "entries.h"
#include "vlog.h"

static int fails, checks;

#define CHECK(cond, ...) do { checks++; if (!(cond)) { printf("FAIL %s:%d ", __FILE__, __LINE__); \
  printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* ---- fake vault ---------------------------------------------------------------------------- */

typedef struct { uint8_t tag; uint16_t len; const char *data; } fake_field_t;
typedef struct { uint16_t id; uint8_t type; fake_field_t f[12]; } fake_entry_t;

#define S(tag, str) { (tag), (uint16_t)(sizeof(str) - 1u), (str) }

static char long_user[201], long_pass[61];   /* filled in main(): 200 + 60 printable bytes */

enum { ID_LOGIN = 1, ID_LOGIN_TOTP, ID_TOTP6, ID_FULL, ID_GIVEN, ID_GIVEN_FAMILY, ID_FAMILY, ID_ADDR, ID_ADDR_GAP,
       ID_NOTE, ID_EMPTY_PW, ID_EMPTY_ID, ID_CTRL, ID_LONG, ID_USER_ONLY, ID_BAD_DIGITS, ID_UNKNOWN = 300 };

static fake_entry_t vault[] = {
  { ID_LOGIN, ENTRY_PASSWORD, { S(FIELD_TITLE, "Example"), S(FIELD_USER, "demo-user"), S(FIELD_PASSWORD, "demo-pass") } },
  /* RFC 6238 SHA-1 key, 8 digits, 30 s, SHA-1 */
  { ID_LOGIN_TOTP, ENTRY_PASSWORD, { S(FIELD_USER, "demo-user"), S(FIELD_PASSWORD, "demo-pass"),
                                     S(FIELD_TOTP_SECRET, "12345678901234567890"), S(FIELD_TOTP_DIGITS, "\x08"),
                                     S(FIELD_TOTP_PERIOD, "\x1e\x00"), S(FIELD_TOTP_ALGO, "\x00") } },
  /* TOTP-only entry with the defaults (6 digits, 30 s, SHA-1) */
  { ID_TOTP6, ENTRY_TOTP, { S(FIELD_TITLE, "Demo 2FA"), S(FIELD_TOTP_SECRET, "12345678901234567890") } },
  { ID_FULL, ENTRY_IDENTITY, { S(FIELD_ID_FULL, "Ada Lovelace"), S(FIELD_ID_GIVEN, "Ada"),
                               S(FIELD_ID_FAMILY, "Lovelace") } },
  { ID_GIVEN, ENTRY_IDENTITY, { S(FIELD_ID_GIVEN, "Ada") } },
  { ID_GIVEN_FAMILY, ENTRY_IDENTITY, { S(FIELD_ID_GIVEN, "Ada"), S(FIELD_ID_FAMILY, "Lovelace") } },
  { ID_FAMILY, ENTRY_IDENTITY, { S(FIELD_ID_FAMILY, "Lovelace") } },
  { ID_ADDR, ENTRY_IDENTITY, { S(FIELD_ID_STREET, "1 Example Road"), S(FIELD_ID_CITY, "Testville"),
                               S(FIELD_ID_POSTAL, "12345"), S(FIELD_ID_COUNTRY, "Nowhere"),
                               S(FIELD_ID_EMAIL, "demo@example.org"), S(FIELD_ID_PHONE, "+10000000000") } },
  { ID_ADDR_GAP, ENTRY_IDENTITY, { S(FIELD_ID_STREET, "1 Example Road"), S(FIELD_ID_CITY, "Testville"),
                                   S(FIELD_ID_COUNTRY, "Nowhere") } },
  { ID_NOTE, ENTRY_NOTE, { S(FIELD_TITLE, "Note"), S(FIELD_NOTES, "synthetic note") } },
  { ID_EMPTY_PW, ENTRY_PASSWORD, { { 0, 0, NULL } } },
  { ID_EMPTY_ID, ENTRY_IDENTITY, { S(FIELD_ID_PROFILE, "\x01") } },
  { ID_CTRL, ENTRY_PASSWORD, { S(FIELD_USER, "demo\nuser"), S(FIELD_PASSWORD, "demo-pass") } },
  { ID_LONG, ENTRY_PASSWORD, { { FIELD_USER, 200, long_user }, { FIELD_PASSWORD, 60, long_pass } } },
  { ID_USER_ONLY, ENTRY_PASSWORD, { S(FIELD_USER, "demo-user") } },
  { ID_BAD_DIGITS, ENTRY_TOTP, { S(FIELD_TOTP_SECRET, "12345678901234567890"), S(FIELD_TOTP_DIGITS, "\x09") } },
};

static const fake_entry_t *find(uint16_t id)
{
  for (size_t i = 0; i < sizeof(vault) / sizeof(vault[0]); i++) {
    if (vault[i].id == id) return &vault[i];
  }
  return NULL;
}

bool vlog_exists(uint16_t id, uint8_t *type, uint16_t *len)
{
  const fake_entry_t *e = find(id);
  if (!e) return false;
  if (type) *type = e->type;
  if (len) *len = 100;
  return true;
}

vlog_result_t entry_field(uint16_t id, entry_field_t tag, void *out, uint16_t max, uint16_t *len)
{
  const fake_entry_t *e = find(id);
  *len = 0;
  if (!e) return VLOG_ERR_NOT_FOUND;
  for (size_t i = 0; i < sizeof(e->f) / sizeof(e->f[0]); i++) {
    if (e->f[i].tag == (uint8_t)tag && e->f[i].data) {
      if (e->f[i].len > max) return VLOG_ERR_TOO_BIG;
      memcpy(out, e->f[i].data, e->f[i].len);
      *len = e->f[i].len;
      return VLOG_OK;
    }
  }
  return VLOG_OK;   /* absent: OK with *len = 0, like entries.c */
}

/* ---- helpers ------------------------------------------------------------------------------- */

static uint8_t actions(uint16_t id, autotype_action_t *a)
{
  memset(a, 0xEE, sizeof(autotype_action_t) * AUTOTYPE_MAX_ACTIONS);
  return autotype_actions(id, a, AUTOTYPE_MAX_ACTIONS);
}

static bool has_kind(const autotype_action_t *a, uint8_t n, uint8_t kind)
{
  for (uint8_t i = 0; i < n; i++) {
    if (a[i].kind == kind) return true;
  }
  return false;
}

static bool all_zero(const char *p, size_t n)
{
  for (size_t i = 0; i < n; i++) {
    if (p[i] != 0) return false;
  }
  return true;
}

/* Compose an action and compare with want (NULL: expect false, len 0, buffer wiped). */
static void text_is(int line, uint16_t id, uint8_t kind, uint8_t tag, uint32_t t, bool valid, size_t max,
                    const char *want)
{
  char out[512];
  size_t len = 12345;
  autotype_action_t a = { kind, tag };
  memset(out, 'X', sizeof(out));
  bool ok = autotype_text(id, &a, t, valid, out, max, &len);
  checks++;
  if (want) {
    if (!ok || len != strlen(want) || memcmp(out, want, len) != 0) {
      printf("FAIL %s:%d id %u kind %u: ok=%d len=%zu text='%.*s' want '%s'\n", __FILE__, line, id, kind, ok, len,
             (int)(len < sizeof(out) ? len : 0), out, want);
      fails++;
    }
  } else {
    size_t wiped = max > AUTOTYPE_TEXT_MAX ? AUTOTYPE_TEXT_MAX : max;
    if (ok || len != 0 || !all_zero(out, wiped)) {
      printf("FAIL %s:%d id %u kind %u: expected false + wiped, got ok=%d len=%zu\n", __FILE__, line, id, kind, ok,
             len);
      fails++;
    }
  }
}
#define TEXT(...) text_is(__LINE__, __VA_ARGS__)

/* ---- tests --------------------------------------------------------------------------------- */

static void test_action_lists(void)
{
  autotype_action_t a[AUTOTYPE_MAX_ACTIONS];
  uint8_t n = actions(ID_LOGIN, a);
  CHECK(n == 3 && a[0].kind == AT_LOGIN && a[1].kind == AT_USER && a[2].kind == AT_PASS, "login entry: %u actions",
        n);
  CHECK(!has_kind(a, n, AT_CODE), "login entry without TOTP offers a code");

  n = actions(ID_LOGIN_TOTP, a);
  CHECK(n == 4 && a[0].kind == AT_LOGIN && a[1].kind == AT_USER && a[2].kind == AT_PASS && a[3].kind == AT_CODE,
        "login + TOTP entry: %u actions", n);
  n = actions(ID_TOTP6, a);
  CHECK(n == 1 && a[0].kind == AT_CODE, "TOTP entry: %u actions", n);
  n = actions(ID_USER_ONLY, a);
  CHECK(n == 1 && a[0].kind == AT_USER, "user-only entry: %u actions", n);

  n = actions(ID_FULL, a);
  CHECK(n == 3 && a[0].kind == AT_FULL_NAME && a[1].kind == AT_FIELD && a[1].tag == FIELD_ID_GIVEN &&
        a[2].kind == AT_FIELD && a[2].tag == FIELD_ID_FAMILY, "identity full name: %u actions", n);
  n = actions(ID_GIVEN, a);
  CHECK(n == 2 && a[0].kind == AT_FULL_NAME && a[1].kind == AT_FIELD && a[1].tag == FIELD_ID_GIVEN,
        "identity given only: %u actions", n);
  /* id_fields order: e-mail, phone, first, last, street, city, postal, country, birth, number */
  n = actions(ID_ADDR, a);
  CHECK(n == 7 && a[0].kind == AT_ADDRESS && a[1].tag == FIELD_ID_EMAIL && a[2].tag == FIELD_ID_PHONE &&
        a[3].tag == FIELD_ID_STREET && a[4].tag == FIELD_ID_CITY && a[5].tag == FIELD_ID_POSTAL &&
        a[6].tag == FIELD_ID_COUNTRY, "identity address: %u actions", n);
  CHECK(!has_kind(a, n, AT_FULL_NAME), "address-only identity offers a full name");

  /* max is respected */
  memset(a, 0xEE, sizeof(a));
  n = autotype_actions(ID_ADDR, a, 2);
  CHECK(n == 2 && a[2].kind == 0xEE, "max 2: %u actions", n);

  /* empty / unknown */
  CHECK(actions(ID_UNKNOWN, a) == 0, "unknown id has actions");
  CHECK(actions(0, a) == 0, "id 0 has actions");
  CHECK(actions(ID_NOTE, a) == 0, "note entry has actions");
  CHECK(actions(ID_EMPTY_PW, a) == 0, "empty password entry has actions");
  CHECK(actions(ID_EMPTY_ID, a) == 0, "empty identity has actions");
  /* digits 9 is stored but rejected by otp.c: the entry still counts as having TOTP */
  n = actions(ID_BAD_DIGITS, a);
  CHECK(n == 1 && a[0].kind == AT_CODE, "TOTP entry with digits 9: %u actions", n);
}

static void test_labels(void)
{
  autotype_action_t a = { AT_LOGIN, 0 };
  CHECK(strcmp(autotype_label(&a), "user Tab pass Enter") == 0, "label login");
  a.kind = AT_CODE;
  CHECK(strcmp(autotype_label(&a), "2FA code") == 0, "label code");
  a.kind = AT_ADDRESS;
  CHECK(strcmp(autotype_label(&a), "address (TAB)") == 0, "label address");
  a = (autotype_action_t){ AT_FIELD, FIELD_ID_EMAIL };
  CHECK(strcmp(autotype_label(&a), "e-mail") == 0, "label e-mail");
  a = (autotype_action_t){ AT_FIELD, FIELD_ID_FULL };
  CHECK(strcmp(autotype_label(&a), "?") == 0, "label of a tag outside id_fields");
}

static void test_texts(void)
{
  TEXT(ID_LOGIN, AT_LOGIN, 0, 0, false, 64, "demo-user\tdemo-pass\n");
  TEXT(ID_LOGIN, AT_USER, 0, 0, false, 64, "demo-user");
  TEXT(ID_LOGIN, AT_PASS, 0, 0, false, 64, "demo-pass");
  /* No password: AT_LOGIN is not offered by autotype_actions(), but autotype_text()
   * still composes it with an empty password (an absent field is OK with length 0). */
  TEXT(ID_USER_ONLY, AT_LOGIN, 0, 0, false, 64, "demo-user\t\n");
  TEXT(ID_USER_ONLY, AT_PASS, 0, 0, false, 64, NULL);

  TEXT(ID_FULL, AT_FULL_NAME, 0, 0, false, 64, "Ada Lovelace");
  TEXT(ID_GIVEN, AT_FULL_NAME, 0, 0, false, 64, "Ada");
  TEXT(ID_GIVEN_FAMILY, AT_FULL_NAME, 0, 0, false, 64, "Ada Lovelace");
  TEXT(ID_FAMILY, AT_FULL_NAME, 0, 0, false, 64, "Lovelace");
  TEXT(ID_EMPTY_ID, AT_FULL_NAME, 0, 0, false, 64, NULL);

  TEXT(ID_ADDR, AT_ADDRESS, 0, 0, false, 64, "1 Example Road\tTestville\t12345\tNowhere");
  /* a missing middle field keeps its separator, so the TABs still line up with the form */
  TEXT(ID_ADDR_GAP, AT_ADDRESS, 0, 0, false, 64, "1 Example Road\tTestville\t\tNowhere");
  TEXT(ID_ADDR, AT_FIELD, FIELD_ID_EMAIL, 0, false, 64, "demo@example.org");
  TEXT(ID_ADDR, AT_FIELD, FIELD_ID_PROFILE, 0, false, 64, NULL);   /* tag outside GIVEN..NUMBER */
  TEXT(ID_ADDR, AT_FIELD, FIELD_ID_BIRTH, 0, false, 64, NULL);     /* absent */

  /* a control character in a value is never typed */
  TEXT(ID_CTRL, AT_USER, 0, 0, false, 64, NULL);
  TEXT(ID_CTRL, AT_LOGIN, 0, 0, false, 64, NULL);
  TEXT(ID_CTRL, AT_PASS, 0, 0, false, 64, "demo-pass");

  /* empty / unknown entry, unknown action kind */
  TEXT(ID_UNKNOWN, AT_LOGIN, 0, 0, false, 64, NULL);
  TEXT(ID_EMPTY_PW, AT_USER, 0, 0, false, 64, NULL);
  TEXT(ID_LOGIN, 200, 0, 0, false, 64, NULL);
}

static void test_codes(void)
{
  /* RFC 6238 SHA-1, 8 digits: T=59 -> 94287082, T=1111111109 -> 07081804 (zero-padded) */
  TEXT(ID_LOGIN_TOTP, AT_CODE, 0, 59, true, 64, "94287082");
  TEXT(ID_LOGIN_TOTP, AT_CODE, 0, 1111111109u, true, 64, "07081804");
  TEXT(ID_LOGIN_TOTP, AT_CODE, 0, 1234567890u, true, 64, "89005924");
  /* 6 digits (defaults) of the same truncated value: 081804 */
  TEXT(ID_TOTP6, AT_CODE, 0, 1111111109u, true, 64, "081804");
  TEXT(ID_TOTP6, AT_CODE, 0, 59, true, 64, "287082");

  /* invalid clock: false, len 0. The early return writes nothing to out and does
   * not wipe it either (the caller's buffer keeps its previous contents). */
  {
    char out[32];
    size_t len = 77;
    autotype_action_t a = { AT_CODE, 0 };
    memset(out, 'X', sizeof(out));
    bool ok = autotype_text(ID_LOGIN_TOTP, &a, 59, false, out, sizeof(out), &len);
    CHECK(!ok && len == 0, "invalid clock: ok=%d len=%zu", ok, len);
    bool untouched = true;
    for (size_t i = 0; i < sizeof(out); i++) untouched &= out[i] == 'X';
    CHECK(untouched, "invalid clock: buffer was modified");
  }
  /* no TOTP secret / digits rejected by otp.c: same early-return path */
  {
    char out[32];
    size_t len = 77;
    autotype_action_t a = { AT_CODE, 0 };
    CHECK(!autotype_text(ID_LOGIN, &a, 59, true, out, sizeof(out), &len) && len == 0, "code without a secret");
    len = 77;
    CHECK(!autotype_text(ID_BAD_DIGITS, &a, 59, true, out, sizeof(out), &len) && len == 0, "code with digits 9");
  }
}

static void test_small_buffers(void)
{
  /* "demo-user\tdemo-pass\n" is 20 bytes: exact fit works, one byte less fails and is wiped */
  TEXT(ID_LOGIN, AT_LOGIN, 0, 0, false, 20, "demo-user\tdemo-pass\n");
  TEXT(ID_LOGIN, AT_LOGIN, 0, 0, false, 19, NULL);
  TEXT(ID_LOGIN, AT_LOGIN, 0, 0, false, 10, NULL);
  TEXT(ID_LOGIN, AT_LOGIN, 0, 0, false, 1, NULL);
  TEXT(ID_LOGIN, AT_USER, 0, 0, false, 9, "demo-user");
  TEXT(ID_LOGIN, AT_USER, 0, 0, false, 8, NULL);
  TEXT(ID_FULL, AT_FULL_NAME, 0, 0, false, 11, NULL);
  TEXT(ID_ADDR, AT_ADDRESS, 0, 0, false, 20, NULL);
  /* AT_CODE uses snprintf: it needs one byte more than the digits (room for the NUL) */
  TEXT(ID_LOGIN_TOTP, AT_CODE, 0, 59, true, 9, "94287082");
  TEXT(ID_LOGIN_TOTP, AT_CODE, 0, 59, true, 8, NULL);
  TEXT(ID_TOTP6, AT_CODE, 0, 59, true, 3, NULL);
  /* max is clamped to AUTOTYPE_TEXT_MAX: 200 + TAB + 60 + ENTER = 262 > 255 fails even with 512 bytes */
  TEXT(ID_LONG, AT_LOGIN, 0, 0, false, 512, NULL);
  TEXT(ID_LONG, AT_USER, 0, 0, false, 512, long_user);
  /* max 0 */
  {
    char out[4] = { 'X', 'X', 'X', 'X' };
    size_t len = 5;
    autotype_action_t a = { AT_USER, 0 };
    CHECK(!autotype_text(ID_LOGIN, &a, 0, false, out, 0, &len) && len == 0 && out[0] == 'X', "max 0");
  }
}

int main(void)
{
  memset(long_user, 'u', 200);
  memset(long_pass, 'p', 60);
  test_action_lists();
  test_labels();
  test_texts();
  test_codes();
  test_small_buffers();
  printf("test_autotype: %s (%d checks, %d failures)\n", fails ? "FAILED" : "OK", checks, fails);
  return fails ? 1 : 0;
}
