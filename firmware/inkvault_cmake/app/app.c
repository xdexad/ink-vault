/* InkVault hardware test firmware.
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
#include "app.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "buttons.h"
#include "console.h"
#include "epd_ssd1680.h"
#include "gfx.h"
#include "leds.h"
#include "link.h"
#include "main.h"
#include "ramdisk.h"
#include "rtc_clock.h"
#include "usb.h"

#define FW_NAME     "InkVault test"
#define FW_VERSION  "0.5.1"

/* Default orientation: portrait, 90 deg clockwise from the first layout. */
#define DEFAULT_ROTATION       3u

/* Minimum time between two screen refreshes, to coalesce button bursts. */
#define REFRESH_COOLDOWN_MS    150u
/* FULL refresh after this many PARTIAL ones (ghosting cleanup). */
#define FULL_EVERY_N_PARTIAL   20u
/* FULL refresh once the user has been idle this long after partials. */
#define FULL_AFTER_IDLE_MS     (2u * 60u * 1000u)
/* Give up on the display after this many consecutive errors ('epd init'). */
#define EPD_MAX_ERRORS         3u

/* The buttons sit beside the lower part of the (portrait) screen, two on
 * each side, so the soft-key labels form a 2x2 block at the bottom. */
typedef enum { SK_UPPER_LEFT, SK_LOWER_LEFT, SK_UPPER_RIGHT, SK_LOWER_RIGHT } softkey_pos_t;
static const softkey_pos_t btn_pos[BUTTON_COUNT] = {
  SK_UPPER_LEFT,   /* BTN1 */
  SK_LOWER_LEFT,   /* BTN2 */
  SK_LOWER_RIGHT,  /* BTN3 */
  SK_UPPER_RIGHT,  /* BTN4 */
};

#define SOFTKEY_W    60
#define SOFTKEY_H    22
#define SOFTKEY_GAP  6   /* vertical gap between the two rows */

typedef enum {
  SCREEN_STATUS,
  SCREEN_PATTERN,
  SCREEN_BLANK,
  SCREEN_RESTORE,     /* one frame of the restore cycle, see restore_frames */
} screen_t;

/* Panel "restore": cycle FULL refreshes with solid colours and inverted
 * checkerboards / stripes to clear ghost images burnt in during storage.
 * Each frame is one FULL refresh (~21 s). */
typedef enum {
  RF_BLACK, RF_RED, RF_WHITE,
  RF_CHECKER, RF_CHECKER_INV,        /* black/white 8 px squares */
  RF_HSTRIPES, RF_HSTRIPES_INV,      /* black/white 8 px rows */
  RF_VSTRIPES, RF_VSTRIPES_INV,      /* black/white 8 px columns */
  RF_CHECKER_RED, RF_CHECKER_RED_INV,/* black/red 8 px squares */
} restore_frame_t;

static const restore_frame_t restore_solid[] = { RF_BLACK, RF_RED, RF_WHITE };
static const restore_frame_t restore_pattern[] = {
  RF_CHECKER, RF_CHECKER_INV, RF_HSTRIPES, RF_HSTRIPES_INV,
  RF_VSTRIPES, RF_VSTRIPES_INV, RF_CHECKER_RED, RF_CHECKER_RED_INV, RF_WHITE,
};
static const restore_frame_t restore_all[] = {
  RF_BLACK, RF_RED, RF_WHITE,
  RF_CHECKER, RF_CHECKER_INV, RF_WHITE,
  RF_HSTRIPES, RF_HSTRIPES_INV, RF_RED,
  RF_VSTRIPES, RF_VSTRIPES_INV, RF_WHITE,
  RF_CHECKER_RED, RF_CHECKER_RED_INV, RF_WHITE,
};
static const char *const restore_frame_names[] = {
  "black", "red", "white", "checker", "checker-inv", "h-stripes", "h-stripes-inv",
  "v-stripes", "v-stripes-inv", "checker-red", "checker-red-inv",
};

#define RESTORE_DEFAULT_MIN  15u
#define RESTORE_MAX_MIN      600u   /* 10 h: enough for an overnight run */
#define RESTORE_CELL         8

static uint8_t fb_bw[EPD_FB_SIZE];
static uint8_t fb_red[EPD_FB_SIZE];

static struct {
  uint32_t presses[BUTTON_COUNT];
  uint8_t last_mask;            /* buttons of the last gesture, 0 = none */
  bool last_virtual;
  char last_gesture[16];        /* e.g. "LONG B3", "B1+B2" */
  bool raw_log;                 /* log DOWN/UP events */
  uint32_t epd_errors;          /* consecutive display errors */
  uint32_t loop_max_cycles;     /* longest main-loop iteration since last 'info' */
  bool loop_reset;              /* clear loop_max_cycles after this iteration */
  char user_text[40];
  screen_t screen;
  bool dirty;
  bool want_full;
  bool epd_ok;
  bool auto_full;               /* idle / count based FULL refresh enabled */
  uint32_t full_count;
  uint32_t partial_count;
  uint32_t partial_since_full;
  uint32_t last_refresh_start;
  uint32_t last_activity_ms;
  epd_refresh_t running_mode;
  bool was_busy;
  /* restore cycle */
  bool restore_active;
  uint32_t restore_start_ms;
  uint32_t restore_duration_ms;
  uint32_t restore_step;
  const restore_frame_t *restore_seq;
  uint32_t restore_seq_len;
  restore_frame_t restore_frame;
} st;

/* ------------------------------------------------------------------ */
/* Screen rendering                                                    */

static void text_centered(int y, const char *s, const font_t *f, gfx_color_t c)
{
  gfx_text((gfx_width() - gfx_text_width(s, f)) / 2, y, s, f, c);
}

static void draw_softkey(uint8_t button)
{
  const font_t *f = &font_8x16;
  char label[12];
  const int w = SOFTKEY_W, h = SOFTKEY_H;
  const int y_lower = gfx_height() - h;
  const int y_upper = y_lower - SOFTKEY_GAP - h;
  int x = 0, y = 0;

  snprintf(label, sizeof(label), "B%u:%lu", button, (unsigned long)(st.presses[button - 1u] % 1000u));
  switch (btn_pos[button - 1u]) {
    case SK_UPPER_LEFT:  x = 0;                y = y_upper;  break;
    case SK_LOWER_LEFT:  x = 0;                y = y_lower;  break;
    case SK_UPPER_RIGHT: x = gfx_width() - w;  y = y_upper;  break;
    case SK_LOWER_RIGHT: x = gfx_width() - w;  y = y_lower;  break;
  }
  bool hl = (st.last_mask & BUTTON_MASK(button)) != 0u;
  if (hl) {
    gfx_fill_rect(x, y, w, h, GFX_BLACK);
  } else {
    gfx_rect(x, y, w, h, GFX_BLACK);
  }
  int tx = x + (w - gfx_text_width(label, f)) / 2;
  gfx_text(tx, y + (h - f->height) / 2, label, f, hl ? GFX_WHITE : GFX_BLACK);
}

static void render_status(void)
{
  char line[48];
  const font_t *f = &font_8x16;

  gfx_clear(GFX_WHITE);
  for (uint8_t b = 1; b <= BUTTON_COUNT; b++) {
    draw_softkey(b);
  }

  /* Content area: from the top down to the soft-key block (y < ~240). */
  int y = 14;
  text_centered(y, "InkVault", &font_12x24, GFX_RED);
  y += 28;
  text_centered(y, "test fw " FW_VERSION, f, GFX_BLACK);
  y += 24;
  gfx_hline(8, y, gfx_width() - 16, GFX_BLACK);
  y += 14;

  if (st.last_mask) {
    text_centered(y, st.last_virtual ? "last (uart)" : "last input", f, GFX_BLACK);
    y += 18;
    text_centered(y, st.last_gesture, &font_12x24, GFX_BLACK);
    y += 30;
  } else {
    text_centered(y, "press a", f, GFX_BLACK);
    y += 18;
    text_centered(y, "button", f, GFX_BLACK);
    y += 30;
  }

  snprintf(line, sizeof(line), "full %lu", (unsigned long)st.full_count);
  text_centered(y, line, f, GFX_BLACK);
  y += 18;
  snprintf(line, sizeof(line), "fast %lu", (unsigned long)st.partial_count);
  text_centered(y, line, f, GFX_BLACK);
  y += 18;
  snprintf(line, sizeof(line), "last %lums", (unsigned long)epd_last_refresh_ms());
  text_centered(y, line, f, GFX_BLACK);
  y += 26;

  if (st.user_text[0]) {
    text_centered(y, st.user_text, f, GFX_BLACK);
  }
}

static void render_pattern(void)
{
  int w = gfx_width(), h = gfx_height();
  char s[24];

  gfx_clear(GFX_WHITE);
  gfx_rect(0, 0, w, h, GFX_BLACK);
  gfx_rect(2, 2, w - 4, h - 4, GFX_RED);
  gfx_text(6, 6, "TOP-LEFT", &font_8x16, GFX_BLACK);
  gfx_text(w - 6 - gfx_text_width("BR", &font_8x16), h - 6 - 16, "BR", &font_8x16, GFX_BLACK);
  for (int x = 6; x < w - 6; x += 8) {           /* checkerboard strip */
    for (int yy = 0; yy < 16; yy += 8) {
      if (((x / 8) + (yy / 8)) & 1) {
        gfx_fill_rect(x, h / 2 - 8 + yy, 8, 8, GFX_BLACK);
      }
    }
  }
  gfx_fill_rect(6, h / 2 + 16, w - 12, 8, GFX_RED);
  snprintf(s, sizeof(s), "rot %u%s", gfx_get_rotation(), gfx_get_mirror() ? " m" : "");
  gfx_text(6, h - 6 - 16, s, &font_8x16, GFX_BLACK);
}

static void render_restore(restore_frame_t f)
{
  const int w = gfx_width(), h = gfx_height(), c = RESTORE_CELL;
  gfx_color_t on = GFX_BLACK, off = GFX_WHITE;
  bool inv = false;

  switch (f) {
    case RF_BLACK: gfx_clear(GFX_BLACK); return;
    case RF_RED:   gfx_clear(GFX_RED);   return;
    case RF_WHITE: gfx_clear(GFX_WHITE); return;
    case RF_CHECKER_INV: case RF_HSTRIPES_INV: case RF_VSTRIPES_INV: inv = true; break;
    case RF_CHECKER_RED: off = GFX_RED; break;
    case RF_CHECKER_RED_INV: off = GFX_RED; inv = true; break;
    default: break;
  }
  for (int y = 0; y < h; y += c) {
    for (int x = 0; x < w; x += c) {
      bool fill;
      switch (f) {
        case RF_HSTRIPES: case RF_HSTRIPES_INV: fill = ((y / c) & 1) != 0; break;
        case RF_VSTRIPES: case RF_VSTRIPES_INV: fill = ((x / c) & 1) != 0; break;
        default:                                fill = (((x / c) + (y / c)) & 1) != 0; break;
      }
      gfx_fill_rect(x, y, c, c, (fill != inv) ? on : off);
    }
  }
}

static void render(void)
{
  switch (st.screen) {
    case SCREEN_STATUS:  render_status();          break;
    case SCREEN_PATTERN: render_pattern();         break;
    case SCREEN_BLANK:   gfx_clear(GFX_WHITE);     break;
    case SCREEN_RESTORE:     render_restore(st.restore_frame); break;
  }
}

static void restore_stop(const char *why)
{
  if (!st.restore_active) {
    return;
  }
  st.restore_active = false;
  console_printf("[restore] %s after %lu refreshes, %lu s\n", why, (unsigned long)st.restore_step,
                 (unsigned long)((HAL_GetTick() - st.restore_start_ms) / 1000u));
  st.screen = SCREEN_STATUS;
  st.dirty = true;
  st.want_full = true;
}

/* Called when the panel is idle: queue the next solid colour. */
static void restore_service(void)
{
  uint32_t elapsed = HAL_GetTick() - st.restore_start_ms;
  if (elapsed >= st.restore_duration_ms) {
    restore_stop("finished");
    return;
  }
  st.restore_frame = st.restore_seq[st.restore_step % st.restore_seq_len];
  st.screen = SCREEN_RESTORE;
  st.restore_step++;
  console_printf("[restore] step %lu: %s  (%lu/%lu min)\n", (unsigned long)st.restore_step,
                 restore_frame_names[st.restore_frame], (unsigned long)(elapsed / 60000u),
                 (unsigned long)(st.restore_duration_ms / 60000u));
  st.dirty = true;
  st.want_full = true;
}

/* The driver re-initialises the controller on the next refresh after an
 * error, so retry with a FULL refresh a few times before giving up. */
static void epd_failed(epd_status_t err)
{
  st.epd_errors++;
  console_printf("[epd] error %d (%lu in a row)\n", (int)err, (unsigned long)st.epd_errors);
  if (st.epd_errors >= EPD_MAX_ERRORS) {
    st.epd_ok = false;
    console_puts("[epd] display disabled, use 'epd init'\n");
  } else {
    st.dirty = true;
    st.want_full = true;
  }
}

static const char *mode_name(epd_refresh_t m)
{
  return m == EPD_REFRESH_FULL ? "full" : "fast";
}

static void service_display(void)
{
  bool busy = epd_is_busy();
  uint32_t now = HAL_GetTick();

  if (st.was_busy && !busy) {
    epd_status_t err = epd_take_error();
    if (err != EPD_OK) {
      epd_failed(err);
    } else {
      st.epd_errors = 0;
      if (st.running_mode == EPD_REFRESH_FULL) {
        st.full_count++;
      } else {
        st.partial_count++;
      }
      console_printf("[epd] %s refresh done in %lu ms\n", mode_name(st.running_mode),
                     (unsigned long)epd_last_refresh_ms());
    }
  }
  st.was_busy = busy;

  if (!st.epd_ok || busy) {
    return;
  }

  if (st.restore_active && !st.dirty) {
    restore_service();
  }

  /* Ghosting cleanup: FULL after many partials or after idle time. */
  if (!st.restore_active && st.auto_full && st.partial_since_full > 0u && !st.dirty &&
      ((now - st.last_activity_ms) >= FULL_AFTER_IDLE_MS)) {
    console_puts("[epd] idle cleanup\n");
    st.dirty = true;
    st.want_full = true;
  }

  if (!st.dirty || (now - st.last_refresh_start) < REFRESH_COOLDOWN_MS) {
    return;
  }
  if (st.auto_full && st.partial_since_full >= FULL_EVERY_N_PARTIAL) {
    st.want_full = true;
  }

  epd_refresh_t mode = st.want_full ? EPD_REFRESH_FULL : EPD_REFRESH_PARTIAL;
  render();
  epd_status_t r = epd_refresh_start(fb_bw, fb_red, mode);
  if (r != EPD_OK) {
    epd_failed(r);
    return;
  }
  st.running_mode = mode;
  st.partial_since_full = (mode == EPD_REFRESH_FULL) ? 0u : st.partial_since_full + 1u;
  st.dirty = false;
  st.want_full = false;
  st.last_refresh_start = now;
  st.was_busy = true;
}

static void request_redraw(bool full)
{
  st.dirty = true;
  if (full) {
    st.want_full = true;
  }
  st.last_activity_ms = HAL_GetTick();
}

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
  console_printf("%s v%s, built %s %s\n", FW_NAME, FW_VERSION, __DATE__, __TIME__);
  console_printf("UID      %08lX-%08lX-%08lX\n", (unsigned long)uid[2], (unsigned long)uid[1],
                 (unsigned long)uid[0]);
  console_printf("SYSCLK   %lu Hz\n", (unsigned long)HAL_RCC_GetSYSCLKFreq());
  console_printf("uptime   %lu ms\n", (unsigned long)HAL_GetTick());
  console_printf("epd      %s, BUSY %s, full %lu, fast %lu (since full %lu), last %lu ms, auto-full %s\n",
                 st.epd_ok ? "ok" : "ERROR", epd_busy_pin() ? "high" : "low", (unsigned long)st.full_count,
                 (unsigned long)st.partial_count, (unsigned long)st.partial_since_full,
                 (unsigned long)epd_last_refresh_ms(), st.auto_full ? "on" : "off");
  console_printf("epd spi  %s\n", epd_dma_enabled() ? "LPDMA1 CH0" : "blocking (DMA channel has a HW trigger set in CubeMX2)");
  console_printf("loop     max %lu us since last 'info' (blocking check)\n",
                 (unsigned long)(st.loop_max_cycles / (HAL_RCC_GetSYSCLKFreq() / 1000000u)));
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

static int arg_button(int argc, char **argv, int idx)
{
  int b = (argc > idx) ? atoi(argv[idx]) : 0;
  return (b >= 1 && b <= (int)BUTTON_COUNT) ? b : 0;
}

static void emu_result(bool ok)
{
  if (!ok) {
    console_puts("emulation queue full, wait\n");
  }
}

static void cmd_press(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: press <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_click((uint8_t)b));
}

static void cmd_long(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: long <1-4> [hold ms]\n");
    return;
  }
  uint16_t hold = (argc > 2) ? (uint16_t)atoi(argv[2]) : 0u;
  emu_result(buttons_emulate_long((uint8_t)b, hold));
}

static void cmd_double(int argc, char **argv)
{
  int b = arg_button(argc, argv, 1);
  if (!b) {
    console_puts("usage: double <1-4>\n");
    return;
  }
  emu_result(buttons_emulate_double((uint8_t)b));
}

static void cmd_chord(int argc, char **argv)
{
  int a = arg_button(argc, argv, 1);
  int b = arg_button(argc, argv, 2);
  if (!a || !b || a == b) {
    console_puts("usage: chord <1-4> <1-4> [hold ms]\n");
    return;
  }
  uint16_t hold = (argc > 3) ? (uint16_t)atoi(argv[3]) : 0u;
  emu_result(buttons_emulate_chord((uint8_t)a, (uint8_t)b, hold));
}

static void cmd_led(int argc, char **argv)
{
  if (argc >= 3) {
    int first = 0, last = (int)LED_COUNT - 1;
    if (strcmp(argv[1], "red") == 0) {
      last = 0;
    } else if (strcmp(argv[1], "blue") == 0) {
      first = 1;
    } else if (strcmp(argv[1], "all") != 0) {
      first = 1; last = 0;   /* invalid */
    }
    bool flash = (strcmp(argv[2], "flash") == 0);
    led_mode_t m = flash ? LED_OFF : leds_mode_from_name(argv[2]);
    if (first > last || m == LED_MODE_COUNT) {
      console_puts("usage: led [red|blue|all off|on|slow|fast|beat|pulse|flash [n]]\n");
      return;
    }
    for (int i = first; i <= last; i++) {
      if (flash) {
        leds_flash((led_id_t)i, (uint8_t)((argc > 3) ? atoi(argv[3]) : 1));
      } else {
        leds_set((led_id_t)i, m);
      }
    }
  } else if (argc == 2) {
    console_puts("usage: led [red|blue|all off|on|slow|fast|beat|pulse|flash [n]]\n");
    return;
  }
  console_printf("red %s, blue %s\n", leds_mode_name(leds_get(LED_RED)), leds_mode_name(leds_get(LED_BLUE)));
}

static void print_time(void)
{
  rtc_datetime_t dt;
  uint32_t unix_s;
  uint16_t ms;
  if (!rtc_clock_get_unix(&unix_s, &ms)) {
    console_puts("time not set; usage: time set <unix> | time set YYYY-MM-DD HH:MM:SS\n");
    return;
  }
  rtc_unix_to_datetime(unix_s, &dt);
  console_printf("%04u-%02u-%02u %02u:%02u:%02u.%03u UTC  unix %lu\n", dt.year, dt.month, dt.day, dt.hour,
                 dt.min, dt.sec, ms, (unsigned long)unix_s);
}

/* Parse "a<sep>b<sep>c" of decimal numbers (no sscanf: keeps flash small). */
static bool parse_fields(const char *p, char sep, uint32_t out[3])
{
  for (int k = 0; k < 3; k++) {
    char *end;
    if (*p < '0' || *p > '9') {
      return false;
    }
    out[k] = (uint32_t)strtoul(p, &end, 10);
    if (*end != (k < 2 ? sep : '\0')) {
      return false;
    }
    p = end + 1;
  }
  return true;
}

static void cmd_time(int argc, char **argv)
{
  if (argc >= 3 && strcmp(argv[1], "set") == 0) {
    uint32_t unix_s;
    if (argc >= 4) {
      uint32_t dv[3], tv[3];
      if (!parse_fields(argv[2], '-', dv) || !parse_fields(argv[3], ':', tv)) {
        console_puts("bad date/time\n");
        return;
      }
      uint32_t y = dv[0], mo = dv[1], d = dv[2], h = tv[0], mi = tv[1], se = tv[2];
      if (mo < 1u || mo > 12u || d < 1u || d > 31u || h > 23u || mi > 59u || se > 59u) {
        console_puts("bad date/time\n");
        return;
      }
      rtc_datetime_t dt = { (uint16_t)y, (uint8_t)mo, (uint8_t)d, (uint8_t)h, (uint8_t)mi, (uint8_t)se };
      unix_s = rtc_datetime_to_unix(&dt);
    } else {
      unix_s = (uint32_t)strtoul(argv[2], NULL, 10);
    }
    if (!rtc_clock_set_unix(unix_s)) {
      console_puts("time set failed (range 2000..2099)\n");
      return;
    }
  } else if (argc > 1) {
    console_puts("usage: time | time set <unix> | time set YYYY-MM-DD HH:MM:SS\n");
    return;
  }
  print_time();
}

static void cmd_epd(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";

  if (strcmp(sub, "full") == 0) {
    st.screen = SCREEN_STATUS;
    request_redraw(true);
  } else if (strcmp(sub, "fast") == 0) {
    st.screen = SCREEN_STATUS;
    request_redraw(false);
  } else if (strcmp(sub, "pattern") == 0) {
    st.screen = SCREEN_PATTERN;
    request_redraw(true);
  } else if (strcmp(sub, "clear") == 0) {
    st.screen = SCREEN_BLANK;
    request_redraw(true);
  } else if (strcmp(sub, "restore") == 0) {
    if (argc > 2 && strcmp(argv[2], "stop") == 0) {
      restore_stop("stopped");
      return;
    }
    uint32_t minutes = (argc > 2) ? (uint32_t)atoi(argv[2]) : RESTORE_DEFAULT_MIN;
    const char *kind = (argc > 3) ? argv[3] : "all";
    if (minutes == 0u || minutes > RESTORE_MAX_MIN) {
      console_printf("usage: epd restore [1-%u minutes] [all|solid|pattern] | epd restore stop\n",
                     (unsigned)RESTORE_MAX_MIN);
      return;
    }
    if (strcmp(kind, "solid") == 0) {
      st.restore_seq = restore_solid;
      st.restore_seq_len = sizeof(restore_solid) / sizeof(restore_solid[0]);
    } else if (strcmp(kind, "pattern") == 0) {
      st.restore_seq = restore_pattern;
      st.restore_seq_len = sizeof(restore_pattern) / sizeof(restore_pattern[0]);
    } else {
      kind = "all";
      st.restore_seq = restore_all;
      st.restore_seq_len = sizeof(restore_all) / sizeof(restore_all[0]);
    }
    st.restore_active = true;
    st.restore_start_ms = HAL_GetTick();
    st.restore_duration_ms = minutes * 60u * 1000u;
    st.restore_step = 0;
    console_printf("[restore] %lu min, frames '%s' (~%lu full refreshes); any button stops it\n",
                   (unsigned long)minutes, kind, (unsigned long)(minutes * 60u / 21u));
  } else if (strcmp(sub, "lut") == 0) {
    if (argc > 2) {
      epd_set_partial_lut(strcmp(argv[2], "weact") == 0 ? EPD_LUT_WEACT : EPD_LUT_KEEP);
    }
    console_printf("[epd] partial LUT %s\n", epd_get_partial_lut() == EPD_LUT_WEACT ? "weact" : "keep");
  } else if (strcmp(sub, "auto") == 0) {
    st.auto_full = (argc > 2) ? (strcmp(argv[2], "on") == 0) : !st.auto_full;
    console_printf("[epd] auto full refresh %s\n", st.auto_full ? "on" : "off");
  } else if (strcmp(sub, "init") == 0) {
    /* Non-blocking: the re-init runs as part of the next refresh. */
    epd_request_reinit();
    st.epd_ok = true;
    st.epd_errors = 0;
    console_puts("[epd] re-init with the next (full) refresh\n");
    request_redraw(true);
  } else if (strcmp(sub, "sleep") == 0) {
    epd_status_t r = epd_sleep();
    console_printf("[epd] sleep %s\n", r == EPD_OK ? "ok, 'epd init' wakes it" : "failed (refresh running)");
    if (r == EPD_OK) st.epd_ok = false;
  } else {
    console_puts("usage: epd full|fast|pattern|clear|restore [min|stop]|lut [keep|weact]|auto [on|off]|init|sleep\n");
  }
}

static void cmd_text(int argc, char **argv)
{
  st.user_text[0] = '\0';
  for (int i = 1; i < argc; i++) {
    if (i > 1) strncat(st.user_text, " ", sizeof(st.user_text) - strlen(st.user_text) - 1u);
    strncat(st.user_text, argv[i], sizeof(st.user_text) - strlen(st.user_text) - 1u);
  }
  st.screen = SCREEN_STATUS;
  request_redraw(false);
}

static void cmd_rot(int argc, char **argv)
{
  if (argc < 2) {
    console_printf("rotation %u%s; usage: rot <0-3> [m]\n", gfx_get_rotation(), gfx_get_mirror() ? " mirrored" : "");
    return;
  }
  gfx_set_rotation((uint8_t)atoi(argv[1]));
  gfx_set_mirror(argc > 2 && argv[2][0] == 'm');
  request_redraw(true);
}

static void cmd_reset(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_puts("resetting...\n");
  HAL_Delay(20);
  NVIC_SystemReset();
}

static void cmd_usb(int argc, char **argv)
{
  if (argc > 1 && strcmp(argv[1], "stop") == 0) {
    usb_stop();
  } else if (argc > 1 && strcmp(argv[1], "start") == 0) {
    if (!usb_start()) console_puts("usb start failed\n");
  } else if (argc > 1) {
    console_puts("usage: usb [start|stop]\n");
    return;
  }
  usb_stats_t u;
  usb_get_stats(&u);
  console_printf("usb      %s, %s, addr %u, config %u%s\n", u.started ? "started" : "stopped",
                 usb_is_configured() ? "CONFIGURED" : "not configured", u.address, u.config,
                 u.suspended ? ", suspended" : "");
  console_printf("events   resets %lu, setups %lu, stalls %lu, suspends %lu\n", (unsigned long)u.resets,
                 (unsigned long)u.setups, (unsigned long)u.stalls, (unsigned long)u.suspends);
  uint8_t leds = usb_kbd_host_leds();
  console_printf("kbd      host LEDs num %s caps %s scroll %s, char delay %u ms, %s, skipped %lu\n",
                 (leds & USB_KBD_LED_NUM) ? "on" : "off", (leds & USB_KBD_LED_CAPS) ? "on" : "off",
                 (leds & USB_KBD_LED_SCROLL) ? "on" : "off", usb_kbd_get_char_delay(),
                 usb_kbd_busy() ? "typing" : "idle", (unsigned long)usb_kbd_skipped());
  link_stats_t ls;
  link_get_stats(&ls);
  console_printf("link     companion port %s, frames ok %lu, bad %lu, overflow %lu, dropped %lu\n",
                 usb_cdc_connected(USB_CDC_LINK) ? "open" : "closed", (unsigned long)ls.frames_ok,
                 (unsigned long)ls.frames_bad, (unsigned long)ls.overflows,
                 (unsigned long)usb_cdc_dropped(USB_CDC_LINK));
  console_printf("console  USB console port %s, dropped %lu\n", usb_cdc_connected(USB_CDC_CONSOLE) ? "open" : "closed",
                 (unsigned long)usb_cdc_dropped(USB_CDC_CONSOLE));
}

/* type <text>: the raw rest of the line; \n \t \\ escapes. */
static void cmd_type(int argc, char **argv)
{
  (void)argc; (void)argv;
  char buf[96];
  size_t n = 0;
  for (const char *p = console_rest(); *p && n < sizeof(buf); p++) {
    char c = *p;
    if (c == '\\' && p[1] != '\0') {
      p++;
      c = (*p == 'n') ? '\n' : (*p == 't') ? '\t' : *p;
    }
    buf[n++] = c;
  }
  if (n == 0) {
    console_puts("usage: type <text>   (\\n = Enter, \\t = Tab; host must use the US layout)\n");
    return;
  }
  if (!usb_is_configured()) {
    console_puts("usb not configured\n");
    return;
  }
  size_t q = usb_kbd_type(buf, n);
  memset(buf, 0, sizeof(buf));
  console_printf("typing %u of %u chars\n", (unsigned)q, (unsigned)n);
}

static void cmd_msc(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";
  if (strcmp(sub, "ro") == 0) {
    usb_msc_set_write_protect(true);
  } else if (strcmp(sub, "rw") == 0) {
    usb_msc_set_write_protect(false);
  } else if (strcmp(sub, "eject") == 0) {
    usb_msc_set_present(false);
  } else if (strcmp(sub, "insert") == 0) {
    usb_msc_set_present(true);
  } else if (argc > 1) {
    console_puts("usage: msc [ro|rw|eject|insert]\n");
    return;
  }
  msc_stats_t m;
  usb_msc_get_stats(&m);
  console_printf("msc      medium %s, %s, RAM disk %u KB; commands %lu, read %lu, written %lu blocks, errors %lu, last op 0x%02X\n",
                 usb_msc_present() ? "present" : "ejected", usb_msc_write_protected() ? "read-only" : "WRITABLE",
                 (unsigned)(RAMDISK_BLOCKS / 2u), (unsigned long)m.commands, (unsigned long)m.blocks_read,
                 (unsigned long)m.blocks_written, (unsigned long)m.errors, m.last_opcode);
}

static void cmd_kbd(int argc, char **argv)
{
  if (argc > 2 && strcmp(argv[1], "delay") == 0) {
    usb_kbd_set_char_delay((uint16_t)atoi(argv[2]));
  } else if (argc > 2 && strcmp(argv[1], "settle") == 0) {
    usb_kbd_set_mod_settle((uint16_t)atoi(argv[2]));
  } else if (argc > 2 && strcmp(argv[1], "gap") == 0) {
    usb_kbd_set_report_gap((uint16_t)atoi(argv[2]));
  } else if (argc > 1 && strcmp(argv[1], "abort") == 0) {
    usb_kbd_abort();
  } else if (argc > 1) {
    console_puts("usage: kbd [delay <ms>|gap <ms>|settle <ms>|abort]\n");
    return;
  }
  console_printf("kbd char delay %u ms, report gap %u ms, modifier settle %u ms, %s\n",
                 usb_kbd_get_char_delay(), usb_kbd_get_report_gap(), usb_kbd_get_mod_settle(),
                 usb_kbd_busy() ? "typing" : "idle");
}

static const console_cmd_t commands[] = {
  { "help",  "this list",                                     cmd_help },
  { "info",  "firmware, UID, clock, display status",          cmd_info },
  { "btn",   "[timing|double|raw] buttons, gesture settings", cmd_btn },
  { "press", "<1-4> emulate a click",                         cmd_press },
  { "long",  "<1-4> [ms] emulate a long press",               cmd_long },
  { "double","<1-4> emulate a double click",                  cmd_double },
  { "chord", "<a> <b> [ms] emulate a two-button chord",       cmd_chord },
  { "led",   "[red|blue|all <mode>|flash [n]] status LEDs",   cmd_led },
  { "time",  "[set <unix>|set YYYY-MM-DD HH:MM:SS] RTC (UTC)", cmd_time },
  { "epd",   "full|fast|pattern|clear|restore|lut|auto|init|sleep", cmd_epd },
  { "text",  "<words> show a line of text on screen",         cmd_text },
  { "rot",   "<0-3> [m] screen rotation, m = mirror",         cmd_rot },
  { "usb",   "[start|stop] USB device status",               cmd_usb },
  { "type",  "<text> type on the host via USB keyboard (US)",  cmd_type },
  { "msc",   "[ro|rw|eject|insert] USB drive (RAM disk)",     cmd_msc },
  { "kbd",   "[delay|gap|settle <ms>|abort] keyboard typing",   cmd_kbd },
  { "reset", "software reset",                                cmd_reset },
};

/* ------------------------------------------------------------------ */

static void handle_buttons(void)
{
  button_evt_t e;
  while (buttons_get_event(&e)) {
    const char *src = e.virtual_src ? " (uart)" : "";

    if (e.type == BTN_EVT_DOWN || e.type == BTN_EVT_UP) {
      if (e.type == BTN_EVT_DOWN) {
        st.presses[e.button - 1u]++;
        if (st.restore_active) {
          restore_stop("stopped by button");
        }
      }
      if (st.raw_log) {
        console_printf("[btn] B%u %s%s\n", e.button, buttons_evt_name(e.type), src);
      }
      continue;
    }

    switch (e.type) {
      case BTN_EVT_SHORT:
        snprintf(st.last_gesture, sizeof(st.last_gesture), "B%u", e.button);
        leds_flash(LED_RED, 1);
        break;
      case BTN_EVT_DOUBLE:
        snprintf(st.last_gesture, sizeof(st.last_gesture), "2x B%u", e.button);
        leds_flash(LED_RED, 2);
        break;
      case BTN_EVT_LONG:
        snprintf(st.last_gesture, sizeof(st.last_gesture), "LONG B%u", e.button);
        leds_flash(LED_RED, 3);
        break;
      case BTN_EVT_REPEAT:
        snprintf(st.last_gesture, sizeof(st.last_gesture), "HOLD B%u", e.button);
        break;
      case BTN_EVT_CHORD: {
        uint8_t other = 0;
        for (uint8_t b = 1; b <= BUTTON_COUNT; b++) {
          if ((e.mask & BUTTON_MASK(b)) && b != e.button) other = b;
        }
        snprintf(st.last_gesture, sizeof(st.last_gesture), "B%u+B%u", e.button, other);
        leds_flash(LED_BLUE, 2);
        break;
      }
      default:
        continue;
    }
    console_printf("[btn] %s %s%s\n", buttons_evt_name(e.type), st.last_gesture, src);
    st.last_mask = e.mask;
    st.last_virtual = e.virtual_src;
    st.screen = SCREEN_STATUS;
    request_redraw(false);
  }
}

void app_run(void)
{
  memset(&st, 0, sizeof(st));
  st.auto_full = true;
  console_init(commands, sizeof(commands) / sizeof(commands[0]));
  console_printf("\n\n=== %s v%s ===\n", FW_NAME, FW_VERSION);
  console_printf("SYSCLK %lu Hz, type 'help'\n", (unsigned long)HAL_RCC_GetSYSCLKFreq());

  rtc_clock_start_t rs = rtc_clock_init();
  console_printf("[rtc] %s\n", rs == RTC_CLOCK_KEPT ? "running, time kept"
                              : rs == RTC_CLOCK_STARTED ? "started, time not set ('time set')" : "INIT ERROR");
  if (rtc_clock_is_set()) {
    print_time();
  }

  leds_init();
  leds_set(LED_BLUE, LED_HEARTBEAT);

  /* USB: HID keyboard + CDC; the console is mirrored on the CDC port. */
  console_set_aux(usb_cdc_console_read, usb_cdc_console_write);
  usb_msc_set_disk(ramdisk_init());       /* read-only by default */
  usb_msc_set_present(true);
  console_printf("[usb] %s\n", usb_start() ? "started" : "START FAILED");

  buttons_init();
  gfx_init(fb_bw, fb_red);
  gfx_set_rotation(DEFAULT_ROTATION);

  epd_status_t r = epd_init();
  st.epd_ok = (r == EPD_OK);
  console_printf("[epd] init %s (%d), BUSY pin %s\n", st.epd_ok ? "ok" : "FAILED", (int)r,
                 epd_busy_pin() ? "high" : "low");
  st.screen = SCREEN_STATUS;
  request_redraw(true);

  /* DWT cycle counter: measures the longest main-loop iteration. */
  CoreDebug->DEMCR |= CoreDebug_DEMCR_TRCENA_Msk;
  DWT->CYCCNT = 0;
  DWT->CTRL |= DWT_CTRL_CYCCNTENA_Msk;

  console_puts("> ");
  for (;;) {
    uint32_t t0 = DWT->CYCCNT;
    buttons_poll();
    handle_buttons();
    console_poll();
    service_display();
    leds_poll();
    usb_poll();
    link_poll();
    uint32_t dt = DWT->CYCCNT - t0;
    if (st.loop_reset) {
      st.loop_reset = false;
      st.loop_max_cycles = 0;
    } else if (dt > st.loop_max_cycles) {
      st.loop_max_cycles = dt;
    }
  }
}
