/* Host test: SET_TIME trust rules of the device clock (time budget, lock, one-shot grant).
 * The real link_vault_time_check() is cut out of app/link/link_vault.c by run.sh (awk) and
 * included here with fake RTC / tick / vault / UI, so the test always checks the current code.
 *   - first setup (no vault or clock not set): any time accepted
 *   - unconfirmed corrections: at most TIME_FREE_DELTA_S (300 s) in total since boot or the last
 *     confirmed change; locking does not reset it; a bigger change asks the owner ("SET CLOCK?")
 *   - after the owner confirms: one SET_TIME within 15 s, and only the shown time (+ elapsed) +-2 s */
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "link.h"
#include "rtc_clock.h"
#include "vault.h"

#define TIME_GRANT_MS       15000u
#define TIME_FREE_DELTA_S   300
#define TIME_GRANT_SLACK_S  2

typedef enum { OP_NONE = 0, OP_TIME = 4 } op_t;

static struct {
  uint32_t time_grant_ms, time_req_unix, time_req_tick, time_free_used;
} s;

static uint32_t fake_tick = 1000u;
static uint32_t fake_now = 1800000000u;     /* the device clock (unix s) */
static bool fake_clock_ok = true;
static vault_state_t fake_vault = VAULT_UNLOCKED;
static int asked;                          /* "SET CLOCK?" requests shown */
static uint32_t asked_unix;

static uint32_t HAL_GetTick(void) { return fake_tick; }
vault_state_t vault_state(void) { return fake_vault; }
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms) { *unix_s = fake_now; *ms = 0; return fake_clock_ok; }
static int16_t ui_tz(void) { return 60; }
void rtc_unix_to_datetime(uint32_t unix_s, rtc_datetime_t *dt)
{
  memset(dt, 0, sizeof(*dt));
  dt->year = 2027; dt->month = 1; dt->day = (uint8_t)(1 + unix_s % 28u);
}
static uint8_t start(op_t op, const uint8_t *req, uint32_t n, const char *title, const char *const lines[5])
{
  (void)lines;
  if (op == OP_TIME && n == 4u && strcmp(title, "SET CLOCK?") == 0) {
    asked++;
    asked_unix = (uint32_t)req[0] | (uint32_t)req[1] << 8 | (uint32_t)req[2] << 16 | (uint32_t)req[3] << 24;
  }
  return 0x80u;                            /* "pending" (any non-OK value) */
}

#include "time_check_extract.inc"

/* What link_vault.c does when the owner confirms "SET CLOCK?" (the OP_TIME branch). */
static void owner_confirms(void)
{
  s.time_free_used = 0;
  s.time_req_unix = asked_unix;
  s.time_req_tick = fake_tick;
  s.time_grant_ms = HAL_GetTick() + TIME_GRANT_MS;
  if (s.time_grant_ms == 0u) s.time_grant_ms = 1u;
}

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
  printf(__VA_ARGS__); printf("\n"); } } while (0)

static bool set(int32_t delta, uint8_t *st)
{
  *st = 0xEEu;
  bool ok = link_vault_time_check((uint32_t)((int64_t)fake_now + delta), st);
  if (ok) fake_now = (uint32_t)((int64_t)fake_now + delta);      /* link.c sets the RTC on true */
  return ok;
}

static void reset(void)
{
  memset(&s, 0, sizeof(s));
  fake_tick = 1000u; fake_now = 1800000000u; fake_clock_ok = true; fake_vault = VAULT_UNLOCKED; asked = 0;
}

int main(void)
{
  uint8_t st;

  /* first setup: no vault, or the clock was never set */
  reset(); fake_vault = VAULT_NONE;
  CHECK(set(5 * 86400, &st), "no vault: any time accepted");
  reset(); fake_clock_ok = false;
  CHECK(set(-3 * 86400, &st), "clock not set: any time accepted");
  CHECK(asked == 0, "first setup never asks");

  /* free budget: 300 s in total */
  reset();
  CHECK(set(150, &st), "+150 s free");
  CHECK(set(-100, &st), "-100 s free (250 used)");
  CHECK(!set(60, &st), "+60 s would exceed 300 s in total");
  CHECK(asked == 1 && st != LINK_OK, "the bigger change asks the owner");
  CHECK(set(50, &st), "+50 s still fits (300 used)");
  CHECK(!set(1, &st), "budget spent: even 1 s asks");

  reset();
  CHECK(set(300, &st), "exactly 300 s free");
  reset();
  CHECK(!set(301, &st) && asked == 1, "301 s at once asks");
  CHECK(asked_unix == fake_now + 301u, "the request carries the new time");

  /* locking (or a vault re-init) does not refill the budget */
  reset();
  CHECK(set(300, &st), "spend 300 s");
  fake_vault = VAULT_LOCKED;
  CHECK(!set(10, &st), "locked: budget still spent");
  fake_vault = VAULT_UNLOCKED;
  CHECK(!set(-10, &st), "unlocked again: budget still spent");

  /* the grant accepts only the shown time (+ elapsed), once, within 15 s */
  reset();
  CHECK(!set(7200, &st) && asked == 1, "+2 h asks");
  uint32_t shown = asked_unix;
  owner_confirms();
  fake_tick += 3000u;                                     /* the app answers 3 s later */
  CHECK(link_vault_time_check(shown + 3u, &st), "shown time + elapsed accepted");
  CHECK(!link_vault_time_check(shown + 3u, &st), "second use of the grant refused");
  CHECK(asked == 2, "... and asks again");

  reset();
  CHECK(!set(7200, &st), "+2 h asks");
  shown = asked_unix;
  owner_confirms();
  CHECK(link_vault_time_check(shown + 2u, &st), "+2 s slack accepted");
  reset();
  CHECK(!set(7200, &st), "+2 h asks");
  shown = asked_unix;
  owner_confirms();
  CHECK(!link_vault_time_check(shown + 3u, &st) && st == LINK_ERR_DENIED, "+3 s off the shown time denied");
  reset();
  CHECK(!set(7200, &st), "+2 h asks");
  shown = asked_unix;
  owner_confirms();
  CHECK(!link_vault_time_check(shown + 86400u, &st) && st == LINK_ERR_DENIED,
        "another value inside the grant window denied");

  reset();
  CHECK(!set(7200, &st), "+2 h asks");
  shown = asked_unix;
  owner_confirms();
  fake_tick += TIME_GRANT_MS + 1u;                        /* grant expired */
  CHECK(!link_vault_time_check(shown + 15u, &st), "expired grant: not accepted");
  CHECK(asked == 2, "expired grant: asks again");

  /* after a confirmed change the free budget restarts */
  reset();
  CHECK(set(300, &st), "spend 300 s");
  CHECK(!set(7200, &st), "+2 h asks");
  shown = asked_unix;
  owner_confirms();
  CHECK(link_vault_time_check(shown, &st), "confirmed");
  fake_now = shown;
  CHECK(set(120, &st), "budget restarted after the confirmed change");

  printf("test_time_budget: %s (%d checks, %d failures)\n", fails ? "FAILED" : "OK", checks, fails);
  return fails ? 1 : 0;
}
