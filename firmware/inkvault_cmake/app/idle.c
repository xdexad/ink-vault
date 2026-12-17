/* See idle.h. */
#include "idle.h"

#include <stdlib.h>
#include <string.h>

#include "console.h"
#include "cycles.h"
#include "display.h"
#include "leds.h"
#include "link/link_fill.h"
#include "main.h"
#include "power.h"
#include "ui/ui.h"
#include "usb/usb_core.h"
#include "usb/usb_kbd.h"

#define QUIET_MS          50u      /* after a key, a console byte or a companion frame: keep polling */
#define STOP_IDLE_MS      5000u    /* no key, console byte or companion frame for this long */
#define STOP_CONSOLE_MS   60000u   /* the UART loses what arrives during a Stop: only after a quiet minute */
#define STOP_USB_MS       5000u    /* no USB bus event for this long */
#define STOP_SLICE_MS     1000u    /* the RTC wakes the chip after this; a key wakes it at once */
#define WINDOW_MS         1000u

static struct {
  bool sleep_off;          /* console: no light sleep (for a comparison) */
  bool stop_off;           /* console: no Stop */
  uint32_t win_ms;         /* window start (HAL tick) */
  uint32_t win_cyc;        /* window start (cycles) */
  uint32_t win_slept;      /* cycles spent in WFI in this window */
  uint16_t load_pm;        /* CPU load of the last full window, per mille of the awake time */
  uint32_t sleeps;         /* WFI count */
  uint32_t stops;
  uint32_t stop_ms;        /* total time in Stop */
  uint32_t stop_last_ms;
  uint32_t woke[4];        /* by POWER_WAKE_* */
} s;

static bool stop_allowed(void)
{
  return !s.stop_off && power_idle_ms() >= STOP_IDLE_MS && usb_no_host(STOP_USB_MS) &&
         console_quiet_for(STOP_CONSOLE_MS) && !display_busy() && leds_static() && ui_static();
}

void idle_wait(void)
{
  uint32_t now = HAL_GetTick();
  uint32_t cyc = cycles_now();
  if (now - s.win_ms >= WINDOW_MS) {
    uint32_t total = cyc - s.win_cyc;
    if (total != 0u && s.win_slept <= total) {
      s.load_pm = (uint16_t)(1000u - (uint32_t)(((uint64_t)s.win_slept * 1000u) / total));
    }
    s.win_ms = now;
    s.win_cyc = cyc;
    s.win_slept = 0;
  }
  if (s.sleep_off) return;
  /* Work that goes on without an interrupt (drawing a frame, typing, a companion fill) keeps the loop polling;
   * everything else is timed by the 1 ms SysTick or woken by its interrupt (USB, UART, DMA). */
  if (power_idle_ms() < QUIET_MS || display_dirty() || usb_kbd_busy() || link_fill_active() || usb_enumerating()) return;
  if (stop_allowed()) {
    uint8_t why = POWER_WAKE_OTHER;
    uint32_t ms = power_stop_ms(STOP_SLICE_MS, console_in_use(), &why);
    if (ms != 0u) {
      s.woke[why < 4u ? why : 0u]++;
      s.stops++;
      s.stop_ms += ms;
      s.stop_last_ms = ms;
      s.win_cyc = cycles_now();   /* the cycle counter stood still: start the window again */
      s.win_ms = HAL_GetTick();
      s.win_slept = 0;
      return;
    }
  }
  uint32_t c0 = cycles_now();
  __WFI();
  s.win_slept += cycles_now() - c0;
  s.sleeps++;
}

void idle_cmd(int argc, char **argv)
{
  if (argc == 3 && (strcmp(argv[1], "sleep") == 0 || strcmp(argv[1], "stop") == 0) &&
      (strcmp(argv[2], "on") == 0 || strcmp(argv[2], "off") == 0)) {
    bool off = strcmp(argv[2], "off") == 0;
    if (argv[1][1] == 'l') s.sleep_off = off; else s.stop_off = off;
  } else if (argc > 1) {
    console_puts("usage: power [sleep on|off | stop on|off]\n");
    return;
  }
  console_printf("power    cpu load %u.%u %% (awake time, last second); light sleep %s (%lu); "
                 "stop %s: %lu, %lu.%03lu s in all, last %lu ms (woken by the timer %lu, a key %lu, the console %lu, other %lu)\n",
                 s.load_pm / 10u, s.load_pm % 10u, s.sleep_off ? "off" : "on", (unsigned long)s.sleeps,
                 s.stop_off ? "off" : "on", (unsigned long)s.stops, (unsigned long)(s.stop_ms / 1000u),
                 (unsigned long)(s.stop_ms % 1000u), (unsigned long)s.stop_last_ms, (unsigned long)s.woke[POWER_WAKE_TIMER],
                 (unsigned long)s.woke[POWER_WAKE_BUTTON], (unsigned long)s.woke[POWER_WAKE_CONSOLE],
                 (unsigned long)s.woke[POWER_WAKE_OTHER]);
  console_printf("stop now %s: idle %lu ms, no USB host %s, console quiet %s, display %s, leds %s, screen %s\n",
                 stop_allowed() ? "allowed" : "not allowed", (unsigned long)power_idle_ms(),
                 usb_no_host(STOP_USB_MS) ? "yes" : "no", console_quiet_for(STOP_CONSOLE_MS) ? "yes" : "no",
                 display_dirty() ? "frame waiting" : display_busy() ? "refreshing" : "idle", leds_static() ? "steady" : "blinking",
                 ui_static() ? "static" : "changing");
}
