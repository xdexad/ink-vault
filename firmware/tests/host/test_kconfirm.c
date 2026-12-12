/* Host test of the kernel's own confirmation (app/kconfirm.c, the real file, copied by run.sh):
 * a B4 hold seen by the kernel grants exactly the armed operation once; a hold from before the
 * screen, a tampered pin configuration, a wrong operation or value, or an old grant does not.
 * The clock rule: small changes are free within a budget, larger ones need a KC_OP_TIME hold for
 * the shown value. */
#include <stdio.h>
#include <string.h>

#include "kconfirm.h"
#include "main.h"
#include "rtc_clock.h"
#include "vault.h"

GPIO_TypeDef fake_gpioa, fake_gpiob, fake_gpioh;
volatile uint32_t uwTick;
uint32_t uwTickFreq = 1u;
uint32_t fake_primask;

static vault_state_t fake_vault = VAULT_UNLOCKED;
static uint32_t fake_now = 1800000000u;   /* the device clock (0 = not set) */
static uint32_t sets;

vault_state_t vault_state(void) { return fake_vault; }
bool rtc_clock_get_unix(uint32_t *unix_s, uint16_t *ms)
{
  if (fake_now == 0u) return false;
  *unix_s = fake_now;
  if (ms) *ms = 0;
  return true;
}
bool rtc_clock_set_unix(uint32_t unix_s) { fake_now = unix_s; sets++; return true; }

void HAL_IncTick(void);   /* kconfirm.c overrides the HAL tick */

static int fails, checks;
#define CHECK(c) do { checks++; if (!(c)) { fails++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

/* Wired as on the board: PA0 input with pull-up (MODER 00, PUPDR 01), PB4 output (MODER 01) LOW. */
static void wire(void)
{
  memset(&fake_gpioa, 0, sizeof(fake_gpioa));
  memset(&fake_gpiob, 0, sizeof(fake_gpiob));
  fake_gpioa.PUPDR = 1u;
  fake_gpiob.MODER = 1u << 8;
  fake_gpioa.IDR = 1u;          /* released */
}

static void b4(bool down) { fake_gpioa.IDR = down ? 0u : 1u; }

static void run(uint32_t ms)
{
  for (uint32_t i = 0; i < ms; i++) HAL_IncTick();
}

static bool granted(void) { return (kconfirm_status() & 2u) != 0u; }

int main(void)
{
  wire();
  kconfirm_init();

  /* nothing armed: a hold grants nothing */
  b4(true); run(1000); b4(false); run(10);
  CHECK(!granted());
  CHECK(!kconfirm_take(KC_OP_DFU, 0));

  /* armed: 499 ms is not enough, 500 ms is; used once, for that operation and value only */
  kconfirm_arm(KC_OP_DELETE, 7);
  CHECK((kconfirm_status() & 1u) && ((kconfirm_status() >> 8) & 0xFFu) == KC_OP_DELETE);
  run(5); b4(true); run(499);
  CHECK(!granted());
  run(1);
  CHECK(granted());
  b4(false); run(5);
  CHECK(!kconfirm_take(KC_OP_DELETE, 8));       /* another entry */
  CHECK(!kconfirm_take(KC_OP_CHANGE, 7));       /* another operation */
  CHECK(kconfirm_take(KC_OP_DELETE, 7));
  CHECK(!kconfirm_take(KC_OP_DELETE, 7));       /* once */

  /* a hold that started before the screen does not count until B4 goes up */
  b4(true); run(100);
  kconfirm_arm(KC_OP_DFU, 0);
  run(2000);
  CHECK(!granted());
  b4(false); run(5); b4(true); run(600);
  CHECK(granted());
  b4(false); run(5);
  CHECK(kconfirm_take(KC_OP_DFU, 0));

  /* a short press resets the count */
  kconfirm_arm(KC_OP_PAIR, 0);
  run(5); b4(true); run(300); b4(false); run(5); b4(true); run(300);
  CHECK(!granted());
  run(250);
  CHECK(granted());
  b4(false);

  /* re-arming (another screen) drops the grant */
  kconfirm_arm(KC_OP_PIV, 0);
  CHECK(!granted());
  CHECK(!kconfirm_take(KC_OP_PAIR, 0));
  kconfirm_cancel();
  CHECK((kconfirm_status() & 3u) == 0u);

  /* a grant expires */
  kconfirm_arm(KC_OP_DFU, 0);
  run(5); b4(true); run(600); b4(false);
  CHECK(granted());
  run(KCONFIRM_GRANT_MS + 10u);
  CHECK(!kconfirm_take(KC_OP_DFU, 0));

  /* an armed screen expires */
  kconfirm_arm(KC_OP_DFU, 0);
  run(KCONFIRM_ARM_MS + 10u);
  b4(true); run(600); b4(false);
  CHECK(!granted());

  /* a pin configured otherwise is no press: input pull-down, input as output, drive pin HIGH */
  const struct { uint32_t *reg; uint32_t val; const char *what; } bad[] = {
    { (uint32_t *)&fake_gpioa.PUPDR, 2u, "PA0 pull-down" },
    { (uint32_t *)&fake_gpioa.MODER, 1u, "PA0 output" },
    { (uint32_t *)&fake_gpiob.ODR, 1u << 4, "PB4 high" },
    { (uint32_t *)&fake_gpiob.MODER, 0u, "PB4 input" },
  };
  for (unsigned k = 0; k < sizeof(bad) / sizeof(bad[0]); k++) {
    wire();
    *bad[k].reg = bad[k].val;
    kconfirm_arm(KC_OP_CHANGE, 3);
    run(5); b4(true); run(800); b4(false); run(5);
    if (granted()) printf("FAIL: %s counted as a press\n", bad[k].what);
    CHECK(!granted());
  }
  wire();

  /* the debugger's emulated buttons and the development console's count; nothing else */
  kconfirm_arm(KC_OP_CHANGE, 3);
  run(5); kconfirm_dbg_mask = 0x08u; run(600); kconfirm_dbg_mask = 0;
  CHECK(kconfirm_take(KC_OP_CHANGE, 3));
  kconfirm_arm(KC_OP_CHANGE, 4);
  run(5); kconfirm_virtual(0x08u); run(600); kconfirm_virtual(0);
  CHECK(kconfirm_take(KC_OP_CHANGE, 4));
  kconfirm_arm(KC_OP_CHANGE, 5);
  run(5); kconfirm_virtual(0x01u); run(600); kconfirm_virtual(0);   /* B1 is not B4 */
  CHECK(!kconfirm_take(KC_OP_CHANGE, 5));

  /* restore: one hold allows the records of this restore, until the next restore starts */
  kconfirm_restore_reset();
  CHECK(!kconfirm_restore_ok());
  kconfirm_arm(KC_OP_RESTORE, 0);
  run(5); b4(true); run(600); b4(false);
  CHECK(kconfirm_restore_ok());
  kconfirm_restore_reset();
  CHECK(!kconfirm_restore_ok());

  /* clock: no vault or no clock yet = free; small steps free up to 300 s in total */
  fake_vault = VAULT_NONE;
  CHECK(rtc_clock_set_app(1900000000u) && fake_now == 1900000000u);
  fake_vault = VAULT_UNLOCKED;
  fake_now = 1800000000u;
  CHECK(rtc_clock_set_app(fake_now + 200u));
  CHECK(rtc_clock_set_app(fake_now - 100u));      /* 300 s used */
  CHECK(!rtc_clock_set_app(fake_now + 1u));       /* budget spent */
  CHECK(!rtc_clock_set_app(fake_now + 86400u));   /* large: needs a hold */
  /* large change confirmed: only the shown value, advanced by the time since the screen */
  uint32_t shown = fake_now + 86400u;
  kconfirm_arm(KC_OP_TIME, shown);
  run(5); b4(true); run(600); b4(false); run(10000 - 605);   /* 10 s after arming */
  CHECK(!rtc_clock_set_app(shown + 3600u));        /* another value */
  CHECK(rtc_clock_set_app(shown + 10u));           /* shown + 10 s */
  CHECK(fake_now == shown + 10u);
  CHECK(rtc_clock_set_app(fake_now + 250u));       /* the budget starts again after a confirmed change */
  CHECK(!rtc_clock_set_app(fake_now + 86400u));    /* the hold was used */

  printf("test_kconfirm: %s (%d checks, %d failures)\n", fails ? "FAILED" : "OK", checks, fails);
  return fails ? 1 : 0;
}
