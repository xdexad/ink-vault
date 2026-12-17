/* Owner confirmations seen by the kernel (kconfirm.h). Kernel object: its data is in the
 * privileged part of RAM, so the application can neither read nor change the state below. */
#include "kconfirm.h"

#include <string.h>

#include "kernel.h"
#include "main.h"
#include "rtc_clock.h"
#include "vault.h"

/* Button wiring (docs/HARDWARE.md): input with pull-up, drive pin held LOW, pressed = input LOW.
 * B1 PH5 / PH4, B2 PA4 / PB0, B3 PB3 / PA10, B4 PA0 / PB4. */
#define LOCK_A  ((1u << 0) | (1u << 4) | (1u << 10))
#define LOCK_B  ((1u << 0) | (1u << 3) | (1u << 4))
#define LOCK_H  ((1u << 4) | (1u << 5))
#define B4_BIT  0x08u
#define BUSY_PA 8u                  /* the panel's BUSY output, PA8: high while a refresh runs */

volatile uint8_t kconfirm_dbg_mask;

static volatile uint32_t ms;        /* own millisecond count: uwTick lives in application RAM */
static bool pins_locked;
static uint8_t virt_mask;           /* development builds: the console's emulated buttons */
static uint32_t time_free_used;     /* seconds of clock change without a hold */
static bool restore_ok;
static uint32_t restore_arg;        /* what the owner saw: replace (0) or merge (1) */

static struct {
  bool armed;
  bool granted;
  bool seen_up;                     /* B4 was up after arming: a hold from before does not count */
  uint8_t op;
  uint32_t arg;
  uint32_t arm_ms;
  uint32_t grant_ms;
  uint32_t held_ms;
  uint32_t seq;                     /* counts armings: a band belongs to one */
  bool sent;                        /* a refresh carrying this arming's band was started */
  bool shown;                       /* ... and has finished: the band is on the panel */
  uint32_t sent_ms;
  char l1[KCONFIRM_LINE + 1u];
  char l2[KCONFIRM_LINE + 1u];
} kc;

static bool lock_port(GPIO_TypeDef *g, uint32_t pins)
{
  g->LCKR = GPIO_LCKR_LCKK | pins;
  g->LCKR = pins;
  g->LCKR = GPIO_LCKR_LCKK | pins;
  (void)g->LCKR;
  return (g->LCKR & GPIO_LCKR_LCKK) != 0u;
}

void kconfirm_init(void)
{
  bool a = lock_port(GPIOA, LOCK_A);
  bool b = lock_port(GPIOB, LOCK_B);
  bool h = lock_port(GPIOH, LOCK_H);
  pins_locked = a && b && h;
}

/* B4 physically down, with its pins configured as wired: PA0 input with pull-up, PB4 output LOW.
 * The configuration is locked; the check also covers the drive pin's output level, which the lock
 * does not cover (driving it HIGH can only hide a press). */
static bool b4_pressed(void)
{
  if ((GPIOA->MODER & 0x3u) != 0u || (GPIOA->PUPDR & 0x3u) != 1u) return false;
  if (((GPIOB->MODER >> 8) & 0x3u) != 1u || (GPIOB->ODR & (1u << 4)) != 0u) return false;
  return (GPIOA->IDR & 1u) == 0u;
}

void kconfirm_tick(void)
{
  uint32_t now = ++ms;
  if (!kc.armed) return;
  if ((now - kc.arm_ms) > KCONFIRM_ARM_MS && !kc.granted) {
    kc.armed = false;
    return;
  }
  if (kc.granted) {
    if ((now - kc.grant_ms) > KCONFIRM_GRANT_MS) kc.armed = kc.granted = false;
    return;
  }
  if (!kc.shown && kc.sent && (now - kc.sent_ms) >= KCONFIRM_SHOWN_MS && (GPIOA->IDR & (1u << BUSY_PA)) == 0u) {
    kc.shown = true;
  }
  bool down = b4_pressed() || ((kconfirm_dbg_mask | virt_mask) & B4_BIT) != 0u;
  if (!down) {
    kc.seen_up = true;
    kc.held_ms = 0;
    return;
  }
  if (!kc.seen_up) return;
  if (!kc.shown) {                  /* the hold counts from the moment the kernel's band is visible */
    kc.held_ms = 0;
    return;
  }
  if (++kc.held_ms >= KCONFIRM_HOLD_MS) {
    kc.granted = true;
    kc.grant_ms = now;
    if (kc.op == KC_OP_RESTORE) {
      restore_ok = true;
      restore_arg = kc.arg;
    }
  }
}

/* Overrides the HAL's weak tick (stm32c5xx_hal.c), called from SysTick_Handler. */
void HAL_IncTick(void)
{
  uwTick += (uint32_t)uwTickFreq;
  kconfirm_tick();
}

static uint32_t irq_off(void)
{
  uint32_t m = __get_PRIMASK();
  __disable_irq();
  return m;
}

static void irq_restore(uint32_t m)
{
  __set_PRIMASK(m);
}

void kconfirm_arm(uint32_t op, uint32_t arg)
{
  if (op == KC_OP_NONE || op >= KC_OP_COUNT) return;
  char l1[KCONFIRM_LINE + 1u], l2[KCONFIRM_LINE + 1u];
  kconfirm_describe(op, arg, l1, l2);          /* outside the interrupt lock: it may read the vault */
  uint32_t m = irq_off();
  memcpy(kc.l1, l1, sizeof(kc.l1));
  memcpy(kc.l2, l2, sizeof(kc.l2));
  kc.seq++;
  kc.sent = kc.shown = false;
  kc.armed = true;
  kc.granted = false;
  kc.seen_up = false;
  kc.held_ms = 0;
  kc.op = (uint8_t)op;
  kc.arg = arg;
  kc.arm_ms = ms;
  irq_restore(m);
}

void kconfirm_cancel(void)
{
  uint32_t m = irq_off();
  kc.armed = kc.granted = false;
  irq_restore(m);
}

uint32_t kconfirm_status(void)
{
  return (kc.armed ? 1u : 0u) | (kc.granted ? 2u : 0u) | (pins_locked ? 4u : 0u) | (kc.armed && kc.shown ? 8u : 0u) |
         (kc.armed ? (uint32_t)kc.op << 8 : 0u);
}

bool kconfirm_band(char l1[KCONFIRM_LINE + 1u], char l2[KCONFIRM_LINE + 1u], uint32_t *seq)
{
  uint32_t m = irq_off();
  bool armed = kc.armed;
  if (armed) {
    memcpy(l1, kc.l1, KCONFIRM_LINE + 1u);
    memcpy(l2, kc.l2, KCONFIRM_LINE + 1u);
    *seq = kc.seq;
  }
  irq_restore(m);
  return armed;
}

void kconfirm_band_sent(uint32_t seq)
{
  uint32_t m = irq_off();
  if (kc.armed && kc.seq == seq && !kc.sent) {   /* a later refresh keeps it shown: the band stays drawn */
    kc.sent = true;
    kc.sent_ms = ms;
  }
  irq_restore(m);
}

bool kconfirm_take(kc_op_t op, uint32_t arg)
{
  uint32_t m = irq_off();
  bool ok = kc.armed && kc.granted && kc.op == (uint8_t)op && kc.arg == arg && (ms - kc.grant_ms) <= KCONFIRM_GRANT_MS;
  if (ok) kc.armed = kc.granted = false;
  irq_restore(m);
  return ok;
}

bool kconfirm_restore_ok(uint32_t arg)
{
  return restore_ok && restore_arg == arg;
}

void kconfirm_restore_reset(void)
{
  restore_ok = false;
}

/* The shown clock value, advanced by the time since arming: the host sends the exact time later. */
static bool take_time(uint32_t unix_s)
{
  uint32_t m = irq_off();
  bool ok = kc.armed && kc.granted && kc.op == (uint8_t)KC_OP_TIME && (ms - kc.grant_ms) <= KCONFIRM_GRANT_MS;
  if (ok) {
    int64_t want = (int64_t)kc.arg + (int64_t)((ms - kc.arm_ms) / 1000u);
    int64_t off = (int64_t)unix_s - want;
    ok = off >= -2 && off <= 2;
    if (ok) kc.armed = kc.granted = false;
  }
  irq_restore(m);
  return ok;
}

bool rtc_clock_set_app(uint32_t unix_s)
{
  uint32_t now = 0;
  if (vault_state() == VAULT_NONE || !rtc_clock_get_unix(&now, NULL)) return rtc_clock_set_unix(unix_s);
  int64_t d = (int64_t)unix_s - (int64_t)now;
  uint32_t ad = (uint32_t)(d < 0 ? -d : d);
  if (ad <= KCONFIRM_TIME_FREE_S && time_free_used + ad <= KCONFIRM_TIME_FREE_S) {
    time_free_used += ad;
    return rtc_clock_set_unix(unix_s);
  }
  if (!take_time(unix_s)) return false;
  time_free_used = 0;
  return rtc_clock_set_unix(unix_s);
}

void kconfirm_virtual(uint32_t mask)
{
  virt_mask = (uint8_t)(mask & 0x0Fu);
}

void kconfirm_grant_dev(uint32_t op, uint32_t arg)
{
  if (op == KC_OP_NONE || op >= KC_OP_COUNT) return;
  uint32_t m = irq_off();
  kc.armed = kc.granted = true;
  kc.op = (uint8_t)op;
  kc.arg = arg;
  kc.arm_ms = kc.grant_ms = ms;
  if (op == KC_OP_RESTORE) {
    restore_ok = true;
    restore_arg = arg;
  }
  irq_restore(m);
}
