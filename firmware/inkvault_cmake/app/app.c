/* InkVault firmware: initialisation, main loop and the development console.
 *
 * - UART console on the ST-LINK VCP (115200 8N1), type 'help'.
 * - Four buttons with gestures (short, double, long, repeat, two-button
 *   chord): every gesture is logged on UART and shown on screen. Gestures can
 *   be emulated from the console: press, long, double, chord.
 * - Status LEDs: blue heartbeat, red flashes on gestures; console 'led'.
 * - RTC on LSE (UTC), console 'time'.
 * - USB composite device: HID keyboard ('type'), CDC "Companion" (binary
 *   link protocol, app/link/), MSC drive (RAM disk) and CDC "Console", which
 *   mirrors this console (development builds only).
 * - E-paper (portrait): soft-key labels in the four corners, red title.
 *   Button presses use a fast black/white PARTIAL refresh; a slow three-colour
 *   FULL refresh runs at boot, after many partials and after idle time.
 */
#include "cycles.h"
#include "app.h"

#if !INKVAULT_DEV_COMMANDS
#pragma GCC diagnostic ignored "-Wunused-function"
#endif

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "audit.h"
#include "build_info.h"
#include "autotype.h"
#include "backup.h"
#include "boot_dfu.h"
#include "buttons.h"
#include "console.h"
#include "crypto.h"
#include "display.h"
#include "epd_ssd1680.h"
#include "fault.h"
#include "kernel.h"
#include "mpu.h"
#include "pvd.h"
#include "tamp.h"
#include "leds.h"
#include "link.h"
#include "link_fill.h"
#include "link_pairs.h"
#include "link_secure.h"
#include "ecc_p256.h"
#include "main.h"
#include "mx_icache.h"
#include "nvm.h"
#include "vdrive.h"
#include "rtc_clock.h"
#include "base32.h"
#include "entries.h"
#include "otp.h"
#include "otp_entry.h"
#include "idle.h"
#include "power.h"
#include "pwgen.h"
#include "wordlist.h"
#if INKVAULT_GAMES
#include "defrag.h"
#include "firewall.h"
#include "packer.h"
#include "stack.h"
#include "worm.h"
#endif
#include "usb.h"
#include "settings.h"
#include "ui.h"
#include "vault.h"
#include "version.h"
#include "vlog.h"
#include "cmds.h"


static struct {
  uint32_t presses[BUTTON_COUNT];
  bool raw_log;                 /* log DOWN/UP events */
  uint32_t loop_max_cycles;     /* longest main-loop iteration since last 'info' */
  uint32_t task_max_cycles[8];  /* the same per task of the loop (loop_tasks[]) */
  bool loop_reset;              /* clear loop_max_cycles after this iteration */
  bool crypto_ok;               /* boot self-test result */
} st;

/* ------------------------------------------------------------------ */
/* Console commands                                                    */

static void cmd_help(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_print_help();
}

static void cmd_info(int argc, char **argv)
{
  (void)argc; (void)argv;
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  console_printf("%s v%s, commit %s, built %s\n", FW_NAME, FW_VERSION, INKVAULT_GIT, INKVAULT_BUILD_TIME);
  console_printf("UID      %08lX-%08lX-%08lX\n", (unsigned long)uid[2], (unsigned long)uid[1],
                 (unsigned long)uid[0]);
  console_printf("SYSCLK   %lu Hz\n", (unsigned long)SystemCoreClock);
  console_printf("uptime   %lu ms\n", (unsigned long)HAL_GetTick());
  display_print_info();
  uint32_t ks, as;
  kernel_stack_report(&ks, &as);
  console_printf("stack    kernel %lu of %lu bytes, main loop %lu of %lu bytes used (high-water marks)\n",
                 (unsigned long)ks, (unsigned long)fault_stack_size(), (unsigned long)as,
                 (unsigned long)kernel_app_stack_size());
  if (fault_last() != NULL) {
    console_puts("fault    last reset: ");
    fault_print(fault_last());
  }
  console_printf("console  output ring %u B, %lu bytes sent while full\n", 2048u, (unsigned long)console_tx_waits());
  uint32_t per_us = SystemCoreClock / 1000000u;
  console_printf("loop     max %lu us since last 'info' (blocking check); per task:",
                 (unsigned long)(st.loop_max_cycles / per_us));
  static const char *const loop_tasks[8] = { "pvd", "buttons", "console", "ui", "display", "leds", "usb", "link" };
  for (int i = 0; i < 8; i++) console_printf(" %s %lu", loop_tasks[i], (unsigned long)(st.task_max_cycles[i] / per_us));
  console_puts("\n");
  st.loop_reset = true;   /* after this iteration, so 'info' itself is not counted */
}

static void cmd_btn(int argc, char **argv)
{
  buttons_timing_t t;
  buttons_get_timing(&t);

  if (argc >= 5 && strcmp(argv[1], "timing") == 0) {
    t.long_ms = (uint16_t)atoi(argv[2]);
    t.double_ms = (uint16_t)atoi(argv[3]);
    t.repeat_ms = (uint16_t)atoi(argv[4]);
    if (t.long_ms < 200u || t.double_ms < 100u) {
      console_puts("long >= 200 ms, double >= 100 ms\n");
      return;
    }
    buttons_set_timing(&t);
  } else if (argc >= 3 && strcmp(argv[1], "double") == 0) {
    buttons_set_double_mask((uint8_t)strtoul(argv[2], NULL, 0));
  } else if (argc >= 3 && strcmp(argv[1], "raw") == 0) {
    st.raw_log = (strcmp(argv[2], "on") == 0);
  } else if (argc > 1) {
    console_puts("usage: btn | btn timing <long> <double> <repeat> | btn double <mask> | btn raw on|off\n");
    return;
  }
  for (uint8_t b = 1; b <= BUTTON_COUNT; b++) {
    console_printf("BTN%u  raw=%s  state=%s  presses=%lu\n", b, buttons_raw_pressed(b) ? "DOWN" : "up",
                   buttons_is_pressed(b) ? "DOWN" : "up", (unsigned long)st.presses[b - 1u]);
  }
  console_printf("timing: long %u ms, double %u ms, repeat %u ms; double mask 0x%X; raw log %s; dropped %lu\n",
                 t.long_ms, t.double_ms, t.repeat_ms, buttons_get_double_mask(), st.raw_log ? "on" : "off",
                 (unsigned long)buttons_dropped_events());
}


static const console_cmd_t commands[] = {
  { "help",  "this list",                                     cmd_help },
  { "info",  "firmware, UID, clock, display status",          cmd_info },
  { "btn",   "[timing|double|raw] buttons, gesture settings", cmd_btn },
  { "time",  "[set <unix>|set YYYY-MM-DD HH:MM:SS|cal [<ppm>]] RTC (UTC)", cmd_time },
  { "epd",   "full|fast|pattern|clear|restore|lut|auto|init|sleep", display_cmd_epd },
#if INKVAULT_CCID
  { "ccid",  "[status|pub|selftest|gen|pinreset|apdu <hex>] smart card", ccid_cmd },
#endif
#if INKVAULT_FIDO
  { "fido",  "FIDO2 security key: status, passkeys", fido_cmd },
#endif
#if INKVAULT_GAMES
  { "stack", "[start|state|quit] falling-blocks game (menu)", stack_cmd },
  { "firewall", "[start|state|quit] shooter game (menu)", firewall_cmd },
  { "defrag", "[start|state|quit] block-breaking game (menu)", defrag_cmd },
  { "worm", "[start|state|quit] worm game: eat packets, grow (menu)", worm_cmd },
  { "packer", "[start|state|quit] sliding-blocks game: pack equal blocks (menu)", packer_cmd },
#endif
  { "power", "[sleep on|off|stop on|off] CPU load, light sleep and Stop mode", idle_cmd },
  { "focus", "[start [work [break [long]]]|pause|resume|skip|stop|open|fast on|off] focus timer (menu)", cmd_focus },
  { "selftest", "[bench] crypto known-answer tests / speed", cmd_selftest },
  { "fp",    "[proof [hex]] device fingerprint / device proof", cmd_fp },
  { "tamp",  INKVAULT_DEV_COMMANDS ? "[clear|test ext|rtc|debug] tamper detection" : "[clear] tamper detection", cmd_tamp },
  { "pvd",   INKVAULT_DEV_COMMANDS ? "[test] supply monitor (lock on a drop)" : "supply monitor (lock on a drop)", cmd_pvd },
  { "mpu",   INKVAULT_DEV_COMMANDS ? "[calls [reset]|test ramexec|nullwrite|sandbox ..] memory protection, kernel calls" : "[calls [reset]] memory protection, kernel calls",
             cmd_mpu },
  { "kc",    INKVAULT_DEV_COMMANDS ? "[test | band <op> [arg] | cancel] owner confirmations seen by the kernel" : "owner confirmations seen by the kernel",
             cmd_kc },
  { "fault", INKVAULT_DEV_COMMANDS ? "[clear|test read|undef|stack|irq] last fault, stack use"
                                   : "[clear] last fault, stack use", fault_cmd },
  { "dfu",   "[enter|rom] bootloader, signature, update mode (dev)", cmd_dfu },
#if INKVAULT_DEV_COMMANDS   /* development only: emulate buttons, read/type secrets, change the vault; never in the demo build */
  { "press", "<1-4> emulate a click",                         cmd_press },
  { "long",  "<1-4> [ms] emulate a long press",               cmd_long },
  { "double","<1-4> emulate a double click",                  cmd_double },
  { "chord", "<a> <b> [ms] emulate a two-button chord",       cmd_chord },
  { "over",  "<a> <b> [ms] hold a, press b on top of it",     cmd_over },
  { "led",   "[red|blue|all <mode>|flash [n]] status LEDs",   cmd_led },
  { "rot",   "<0-3> [m] screen rotation, m = mirror",         display_cmd_rot },
  { "fb",    "dump the frame buffers (dev: tools/fb_png.py)", display_cmd_fb },
  { "usb",   "[start|stop] USB device status",               cmd_usb },
  { "type",  "<text> type on the host via USB keyboard (US)",  cmd_type },
  { "fill",  "[stop] companion fill state (link v4 FILL)",     cmd_fill },
  { "pair",  "[test|forget] encrypted link, paired computers / P-256 self-test / forget all", cmd_pair },
  { "identity", "identity profiles (fields set, no values)",     cmd_identity },
  { "msc",   "[eject|insert|files on|off] USB drive (vault drive)", cmd_msc },
  { "kbd",   "[delay|gap|settle <ms>|abort] keyboard typing",   cmd_kbd },
  { "rng",   "[n] n random bytes (hex, test only)",            cmd_rng },
  { "icache","[on|off] instruction cache (debug)",            cmd_icache },
  { "vault", "[create|unlock <PIN>|lock|pin <NEW>|duress <PIN>|off|wipe yes|check]", cmd_vault },
  { "totp",  "[list|add <title> <base32> ...|test] TOTP codes", cmd_totp },
  { "entry", "[list|add|show|type|del|stats|gc|stress|bulk] entries", cmd_entry },
  { "audit", "[n] newest audit records (no secrets)",       cmd_audit },
  { "backup","[status|words|testkey <6 numbers>|bench [n]|forget yes] backup words", cmd_backup },
  { "nvm",   "[test [page]|dump <off> [len]] flash bank 2",   cmd_nvm },
  { "gen",   "[stats [n]|timing|len|words|set] password generator", cmd_gen },
  { "ui",    "[geek|strict|tz|autolock|idle|leds|lock|refresh|build|open|grid|anim|peek|vix|poke|mood|scene] UI", cmd_ui },
  { "sleep", "[now|<s>] standby status / sleep now (BTN4 or the RTC after <s> wakes)", cmd_sleep },
  { "reset", "software reset",                                cmd_reset },
#endif
};

/* ------------------------------------------------------------------ */

static void handle_buttons(void)
{
  /* The press that stops the panel cleaning does nothing else: its events (SHORT / DOUBLE come after the
   * release, a DOUBLE up to double_ms later) are dropped until every button is up and that time has passed. */
  static bool swallow;
  static uint32_t swallow_end;              /* 0 = a button is still down */
  button_evt_t e;
  while (buttons_get_event(&e)) {
    const char *src = e.virtual_src ? " (uart)" : "";
    if (swallow && swallow_end != 0u && (int32_t)(HAL_GetTick() - swallow_end) >= 0) swallow = false;
    if (e.type == BTN_EVT_DOWN) {
      st.presses[e.button - 1u]++;
      if (display_restoring()) {
        swallow = true;
        swallow_end = 0u;
      }
    }
    display_user_input();
    if (st.raw_log || (e.type != BTN_EVT_DOWN && e.type != BTN_EVT_UP)) {
      console_printf("[btn] %s B%u (mask 0x%X)%s%s\n", buttons_evt_name(e.type), e.button, e.mask, src,
                     swallow ? " (stopped the cleaning)" : "");
    }
    if (swallow) {
      bool any = false;
      for (uint8_t b = 1u; b <= BUTTON_COUNT; b++) any |= buttons_is_pressed(b);
      if (e.type == BTN_EVT_UP && !any) {
        buttons_timing_t t;
        buttons_get_timing(&t);
        swallow_end = (HAL_GetTick() + t.double_ms + 100u) | 1u;
      }
      continue;
    }
    ui_event(&e);
  }
}

static void app_loop(void) __attribute__((noreturn));

void app_run(void)
{
  fault_stack_paint();  /* first: measures the deepest stack use from here on */
  boot_clear_empty();   /* we run, so the flash is not empty (see boot_dfu.h) */
  power_init();         /* Standby flags, release the I/O retention */
  memset(&st, 0, sizeof(st));
  console_init(commands, sizeof(commands) / sizeof(commands[0]));
  console_printf("\n\n=== %s v%s ===\n", FW_NAME, FW_VERSION);
  if (power_woke_from_standby()) {
    console_printf("[power] woke from standby (wake-up flags 0x%02lX)\n", (unsigned long)power_wake_flags());
  }
  console_printf("SYSCLK %lu Hz, type 'help'\n", (unsigned long)HAL_RCC_GetSYSCLKFreq());

  rtc_clock_start_t rs = rtc_clock_init();
  console_printf("[rtc] %s\n", rs == RTC_CLOCK_KEPT ? "running, time kept"
                              : rs == RTC_CLOCK_STARTED ? "started, time not set ('time set')" : "INIT ERROR");
  if (rtc_clock_woke_by_timer()) console_puts("[power] woken by the RTC wake-up timer\n");
  if (rtc_clock_is_set()) {
    print_time();
  }
  if (fault_init()) {   /* after rtc_clock_init: the record is in TAMP backup registers */
    console_puts("[fault] last reset: ");
    fault_print(fault_last());
  }
  if (tamp_init()) {    /* before anything uses SRAM2 (vault key, RAM disk) */
    console_puts("[tamp] last reset: ");
    tamp_print(tamp_last());
  }
  console_puts("[tamp] tamper detection on: HSE clock, RTC overflow, crypto fault\n");
  mpu_init();           /* after fault_init: a violation is a MemManage fault -> fault trap */
  kernel_init();        /* SVC gate, USB interrupt stub, cycle timer */
  console_printf("[mpu] %u regions: kernel RAM and vault flash privileged, main loop unprivileged, "
                 "sandbox for computer data\n",
                 (unsigned)MPU_REGIONS_USED);
  pvd_init();
  console_printf("[pvd] supply monitor on (lock below 2.9 V), VDD %s\n", pvd_low() ? "LOW" : "ok");

  /* Crypto known-answer tests: a failure will block unlock. */
  st.crypto_ok = crypto_selftest(false) && otp_selftest(false);
  console_printf("[crypto] self-test %s\n", st.crypto_ok ? "passed" : "FAILED (run 'selftest')");
  vault_init(st.crypto_ok);
  console_printf("[vault] %s, attempts left %u\n", vault_state_name(vault_state()), vault_attempts_left());

  leds_init();

  /* USB: HID keyboard + CDC; development builds mirror the console on a second CDC port
   * (the demo build has no USB console at all). */
#if INKVAULT_USB_CONSOLE
  console_set_aux(usb_cdc_console_read, usb_cdc_console_write);
#endif
  usb_msc_set_disk(vdrive_init());        /* medium only while unlocked; writes stay in RAM (vdrive.h) */
  usb_msc_set_present(false);
  console_printf("[usb] %s\n", usb_start() ? "started" : "START FAILED");

  buttons_init();
  display_init();
  ui_init(st.crypto_ok);

  (void)epd_dma_enabled();   /* reads the DMA channel's trigger setting while still privileged */
  console_puts("> ");
  /* From here on the main loop runs unprivileged on its own stack (kernel.h). */
  kernel_start_app(app_loop);
}

/* The main loop (unprivileged). */
static void app_loop(void)
{
  uint32_t last_ms = 0;
  for (;;) {
    uint32_t t0 = cycles_now(), tl = t0, tn;
    uint32_t td[8];
#define LOOP_TASK(i) do { tn = cycles_now(); td[i] = tn - tl; tl = tn; } while (0)
    /* Tasks that only look at state (each a kernel call or several) run once per
     * millisecond; the loop passes about ten times per millisecond when idle. */
    uint32_t now_ms = HAL_GetTick();
    bool tick = (now_ms != last_ms);
    last_ms = now_ms;
    if (tick && pvd_poll()) {
      ui_lock_power();
      console_puts("\n[pvd] supply below 2.9 V: locked\n");
    }
    LOOP_TASK(0);
    buttons_poll();
    handle_buttons();
    LOOP_TASK(1);
    console_poll();
    LOOP_TASK(2);
    if (tick) ui_tick();
    LOOP_TASK(3);
    display_poll();
    LOOP_TASK(4);
    leds_poll();
    LOOP_TASK(5);
    usb_poll();
    LOOP_TASK(6);
    link_poll();
    if (tick) vdrive_poll();
    LOOP_TASK(7);
#undef LOOP_TASK
    uint32_t dt = cycles_now() - t0;
    if (st.loop_reset) {
      st.loop_reset = false;
      st.loop_max_cycles = 0;
      memset(st.task_max_cycles, 0, sizeof(st.task_max_cycles));
    } else {
      if (dt > st.loop_max_cycles) st.loop_max_cycles = dt;
      for (int i = 0; i < 8; i++) if (td[i] > st.task_max_cycles[i]) st.task_max_cycles[i] = td[i];
    }
    idle_wait();
  }
}
