/* Display service: frame buffers, refresh policy (PARTIAL for interaction,
 * FULL for red accents and ghosting cleanup), the panel restore cycle and
 * the display console commands (epd, rot, fb). The normal screen content is
 * drawn by a renderer callback (the UI). */
#include "cycles.h"
#include "display.h"
#include "kband.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "console.h"
#include "epd_ssd1680.h"
#include "gfx.h"
#include "main.h"

/* Default orientation: portrait, 90 deg clockwise from the first layout. */
#define DEFAULT_ROTATION       3u
/* Minimum time between two screen refreshes, to coalesce button bursts. */
#define REFRESH_COOLDOWN_MS    150u
/* FULL refresh after this many PARTIAL ones (ghosting cleanup). 50 keeps the
 * TOTP screen (one PARTIAL every 2 s) from flashing every 40 s. */
#define FULL_EVERY_N_PARTIAL   50u
/* FULL refresh once the user has been idle this long after partials. */
#define FULL_AFTER_IDLE_MS     (2u * 60u * 1000u)
/* The count-based cleanup waits until the user paused this long. */
#define CLEANUP_PAUSE_MS       5000u
/* Give up on the display after this many consecutive errors ('epd init'). */
#define EPD_MAX_ERRORS         3u

typedef enum {
  DISP_UI,
  DISP_PATTERN,
  DISP_BLANK,
  DISP_RESTORE,     /* one frame of the restore cycle, see restore_frames */
} disp_screen_t;

static uint8_t fb_bw[EPD_FB_SIZE];
static uint8_t fb_red[EPD_FB_SIZE];
static display_render_fn renderer;
static display_full_fn renderer_wants_full;
static display_ready_fn renderer_ready;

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
#define RESTORE_MAX_MIN      DISPLAY_RESTORE_MAX_MIN
#define RESTORE_CELL         8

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

static struct {
  disp_screen_t screen;
  bool dirty;
  bool want_full;
  const char *full_cause;       /* why the next FULL refresh happens (logged) */
  bool invert;                  /* dark theme */
  uint8_t clean_phase;          /* fast B/W cleanup: 1 = inverted partial next, 2 = normal partial next */
  bool epd_ok;
  bool auto_full;               /* idle / count based FULL refresh enabled (console `epd auto`) */
  uint16_t full_every;          /* FULL after this many partials (settings: full refresh mode) */
  uint32_t full_idle_ms;        /* ... or after this long idle; 0 = never */
  uint32_t epd_errors;          /* consecutive display errors */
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
} d;

static uint32_t render_last_us, render_max_us;
static const char *render_max_on = "-";          /* the screen that took render_max_us */
static display_name_fn renderer_name;

static void render_screen(bool full);

/* Draws the frame buffers; the time is shown by 'info' (drawing only, not the panel refresh). */
static void render(bool full)
{
  uint32_t c0 = cycles_now();
  render_screen(full);
  uint32_t us = (cycles_now() - c0) / (SystemCoreClock / 1000000u);
  render_last_us = us;
  if (us > render_max_us) {
    render_max_us = us;
    static const char *const other[] = { "ui", "pattern", "blank", "restore" };
    render_max_on = (d.screen == DISP_UI && renderer_name != NULL) ? renderer_name() : other[d.screen];
  }
}

static void render_screen(bool full)
{
  switch (d.screen) {
    case DISP_UI:
      if (renderer != NULL) {
        renderer(full);
      } else {
        gfx_clear(GFX_WHITE);
      }
      break;
    case DISP_PATTERN: render_pattern();             break;
    case DISP_BLANK:   gfx_clear(GFX_WHITE);         break;
    case DISP_RESTORE: render_restore(d.restore_frame); break;
  }
}

static void restore_stop(const char *why)
{
  if (!d.restore_active) {
    return;
  }
  d.restore_active = false;
  console_printf("[restore] %s after %lu refreshes, %lu s\n", why, (unsigned long)d.restore_step,
                 (unsigned long)((HAL_GetTick() - d.restore_start_ms) / 1000u));
  d.screen = DISP_UI;
  d.dirty = true;
  d.want_full = true;
  d.full_cause = "restore finished";
}

/* Called when the panel is idle: queue the next solid colour. */
static void restore_service(void)
{
  uint32_t elapsed = HAL_GetTick() - d.restore_start_ms;
  if (elapsed >= d.restore_duration_ms) {
    restore_stop("finished");
    return;
  }
  d.restore_frame = d.restore_seq[d.restore_step % d.restore_seq_len];
  d.screen = DISP_RESTORE;
  d.restore_step++;
  console_printf("[restore] step %lu: %s  (%lu/%lu min)\n", (unsigned long)d.restore_step,
                 restore_frame_names[d.restore_frame], (unsigned long)(elapsed / 60000u),
                 (unsigned long)(d.restore_duration_ms / 60000u));
  d.dirty = true;
  d.want_full = true;
  d.full_cause = "panel restore";
}

/* The driver re-initialises the controller on the next refresh after an
 * error, so retry with a FULL refresh a few times before giving up. */
static void epd_failed(epd_status_t err)
{
  d.epd_errors++;
  console_printf("[epd] error %d (%lu in a row)\n", (int)err, (unsigned long)d.epd_errors);
  if (d.epd_errors >= EPD_MAX_ERRORS) {
    d.epd_ok = false;
    console_puts("[epd] display disabled, use 'epd init'\n");
  } else {
    d.dirty = true;
    d.want_full = true;
    d.full_cause = "error retry";
  }
}

static const char *mode_name(epd_refresh_t m)
{
  return m == EPD_REFRESH_FULL ? "full" : "fast";
}

void display_poll(void)
{
  bool busy = epd_is_busy();
  uint32_t now = HAL_GetTick();

  if (d.was_busy && !busy) {
    epd_status_t err = epd_take_error();
    if (err != EPD_OK) {
      epd_failed(err);
    } else {
      d.epd_errors = 0;
      if (d.running_mode == EPD_REFRESH_FULL) {
        d.full_count++;
      } else {
        d.partial_count++;
      }
      console_printf("[epd] %s refresh done in %lu ms\n", mode_name(d.running_mode),
                     (unsigned long)epd_last_refresh_ms());
    }
  }
  d.was_busy = busy;

  if (!d.epd_ok || busy) {
    return;
  }

  if (d.restore_active && !d.dirty) {
    restore_service();
  }

  /* Ghosting cleanup, never in the middle of a user action:
   * - after full_idle_ms without input: a real FULL (nobody is waiting for the screen);
   * - after full_every partials: a fast B/W cleanup (inverted + normal partial, ~1.6 s instead of the
   *   ~21 s three-colour FULL), only once the user has paused for CLEANUP_PAUSE_MS. */
  if (!d.restore_active && d.auto_full && d.partial_since_full > 0u && !d.dirty &&
      d.full_idle_ms != 0u && ((now - d.last_activity_ms) >= d.full_idle_ms)) {
    d.dirty = true;
    d.want_full = true;
    d.full_cause = "idle cleanup";
  }
  if (!d.restore_active && d.auto_full && d.full_every != 0u && d.partial_since_full >= d.full_every && !d.dirty &&
      d.clean_phase == 0u && (now - d.last_activity_ms) >= CLEANUP_PAUSE_MS) {
    console_printf("[epd] fast cleanup after %lu partials\n", (unsigned long)d.partial_since_full);
    d.clean_phase = 1;
    d.dirty = true;
  }

  if (!d.dirty || (now - d.last_refresh_start) < REFRESH_COOLDOWN_MS) {
    return;
  }
  if (d.screen == DISP_UI && renderer_ready != NULL && !renderer_ready()) {
    return;                             /* the next loop pass, once the UI's data is complete */
  }
  if (d.screen == DISP_UI && renderer != NULL && renderer_wants_full != NULL && renderer_wants_full()) {
    d.want_full = true;                 /* boot, lock, sleep, warnings (the UI asks only there) */
    d.full_cause = "screen";
  }
  epd_refresh_t mode = d.want_full ? EPD_REFRESH_FULL : EPD_REFRESH_PARTIAL;
  if (mode == EPD_REFRESH_FULL) {
    console_printf("[epd] FULL refresh: %s\n", d.full_cause ? d.full_cause : "request");
    d.clean_phase = 0;
  }
  render(mode == EPD_REFRESH_FULL);
  if (d.invert) {                       /* dark theme: white on black; red stays red (red wins) */
    for (size_t i = 0; i < sizeof(fb_bw); i++) fb_bw[i] = (uint8_t)~fb_bw[i];
  }
  if (d.clean_phase == 1u) {            /* fast cleanup, first pass: every pixel flips */
    for (size_t i = 0; i < sizeof(fb_bw); i++) fb_bw[i] = (uint8_t)~fb_bw[i];
  }
  epd_status_t r = epd_refresh_start(fb_bw, fb_red, mode);
  if (r != EPD_OK) {
    epd_failed(r);
    return;
  }
  d.running_mode = mode;
  d.partial_since_full = (mode == EPD_REFRESH_FULL) ? 0u : d.partial_since_full + 1u;
  d.dirty = false;
  d.want_full = false;
  d.full_cause = NULL;
  if (d.clean_phase == 1u) {
    d.clean_phase = 2u;                 /* second pass: the real picture */
    d.dirty = true;
  } else if (d.clean_phase == 2u) {
    d.clean_phase = 0;
    d.partial_since_full = 0;           /* the count restarts after a cleanup */
  }
  d.last_refresh_start = now;
  d.was_busy = true;
}

void display_request(bool full)
{
  d.dirty = true;
  if (full) {
    d.want_full = true;
    if (!d.full_cause) d.full_cause = "request";
  }
  d.last_activity_ms = HAL_GetTick();
}

void display_request_clean(void)
{
  d.dirty = true;
  if (d.clean_phase == 0u) d.clean_phase = 1;
  d.last_activity_ms = HAL_GetTick();
}

void display_cmd_epd(int argc, char **argv)
{
  const char *sub = (argc > 1) ? argv[1] : "";

  if (strcmp(sub, "full") == 0) {
    d.screen = DISP_UI;
    display_request(true);
  } else if (strcmp(sub, "fast") == 0) {
    d.screen = DISP_UI;
    display_request(false);
  } else if (strcmp(sub, "pattern") == 0) {
    d.screen = DISP_PATTERN;
    display_request(true);
  } else if (strcmp(sub, "clear") == 0) {
    d.screen = DISP_BLANK;
    display_request(true);
  } else if (strcmp(sub, "restore") == 0) {
    if (argc > 2 && strcmp(argv[2], "stop") == 0) {
      restore_stop("stopped");
      return;
    }
    uint32_t minutes = (argc > 2) ? (uint32_t)atoi(argv[2]) : RESTORE_DEFAULT_MIN;
    if (!display_restore_start(minutes, (argc > 3) ? argv[3] : "all")) {
      console_printf("usage: epd restore [1-%u minutes] [all|solid|pattern] | epd restore stop\n",
                     (unsigned)RESTORE_MAX_MIN);
    }
  } else if (strcmp(sub, "lut") == 0) {
    if (argc > 2) {
      epd_set_partial_lut(strcmp(argv[2], "weact") == 0 ? EPD_LUT_WEACT : EPD_LUT_KEEP);
    }
    console_printf("[epd] partial LUT %s\n", epd_get_partial_lut() == EPD_LUT_WEACT ? "weact" : "keep");
  } else if (strcmp(sub, "auto") == 0) {
    d.auto_full = (argc > 2) ? (strcmp(argv[2], "on") == 0) : !d.auto_full;
    console_printf("[epd] auto full refresh %s\n", d.auto_full ? "on" : "off");
  } else if (strcmp(sub, "init") == 0) {
    /* Non-blocking: the re-init runs as part of the next refresh. */
    epd_request_reinit();
    d.epd_ok = true;
    d.epd_errors = 0;
    console_puts("[epd] re-init with the next (full) refresh\n");
    display_request(true);
  } else if (strcmp(sub, "sleep") == 0) {
    epd_status_t r = epd_sleep();
    console_printf("[epd] sleep %s\n", r == EPD_OK ? "ok, 'epd init' wakes it" : "failed (refresh running)");
    if (r == EPD_OK) d.epd_ok = false;
  } else {
    console_puts("usage: epd full|fast|pattern|clear|restore [min|stop]|lut [keep|weact]|auto [on|off]|init|sleep\n");
  }
}

void display_cmd_rot(int argc, char **argv)
{
  if (argc < 2) {
    console_printf("rotation %u%s; usage: rot <0-3> [m]\n", gfx_get_rotation(), gfx_get_mirror() ? " mirrored" : "");
    return;
  }
  gfx_set_rotation((uint8_t)atoi(argv[1]));
  gfx_set_mirror(argc > 2 && argv[2][0] == 'm');
  display_request(true);
}

/* ------------------------------------------------------------------ */

void display_init(void)
{
  memset(&d, 0, sizeof(d));
  d.auto_full = true;
  d.full_every = FULL_EVERY_N_PARTIAL;
  d.full_idle_ms = FULL_AFTER_IDLE_MS;
  gfx_init(fb_bw, fb_red);
  gfx_set_rotation(DEFAULT_ROTATION);
  epd_status_t r = epd_init();
  d.epd_ok = (r == EPD_OK);
  console_printf("[epd] init %s (%d), BUSY pin %s\n", d.epd_ok ? "ok" : "FAILED", (int)r,
                 epd_busy_pin() ? "high" : "low");
  d.screen = DISP_UI;
  display_request(true);
}

void display_set_full_mode(uint8_t mode)
{
  switch (mode) {
    case 1u:  d.full_every = FULL_EVERY_N_PARTIAL; d.full_idle_ms = FULL_AFTER_IDLE_MS; break;    /* normal */
    case 2u:  d.full_every = 0u; d.full_idle_ms = 0u; break;                                       /* off */
    default:  d.full_every = 200u; d.full_idle_ms = 10u * 60u * 1000u; break;                      /* rare */
  }
}

void display_set_invert(bool on)
{
  if (on == d.invert) return;
  d.invert = on;
  d.dirty = true;                       /* every pixel flips: a partial refresh redraws all */
}

bool display_inverted(void)
{
  return d.invert;
}

void display_set_renderer(display_render_fn render_fn, display_full_fn wants_full)
{
  renderer = render_fn;
  renderer_wants_full = wants_full;
}

void display_set_ready(display_ready_fn ready_fn)
{
  renderer_ready = ready_fn;
}

void display_set_screen_namer(display_name_fn name_fn)
{
  renderer_name = name_fn;
}

void display_user_input(void)
{
  d.last_activity_ms = HAL_GetTick();
  if (d.restore_active) {
    restore_stop("stopped by button");
  }
}

void display_prime_shown(void)
{
  if (!d.epd_ok || epd_is_busy()) return;
  d.screen = DISP_UI;
  render(false);
  epd_set_shown(fb_bw);
  d.dirty = false;
  d.want_full = false;
  d.partial_since_full = 1u;          /* the idle cleanup FULL comes later */
}

bool display_restoring(void)
{
  return d.restore_active;
}

bool display_restore_start(uint32_t minutes, const char *kind)
{
  if (minutes == 0u || minutes > RESTORE_MAX_MIN) return false;
  if (strcmp(kind, "solid") == 0) {
    d.restore_seq = restore_solid;
    d.restore_seq_len = sizeof(restore_solid) / sizeof(restore_solid[0]);
  } else if (strcmp(kind, "pattern") == 0) {
    d.restore_seq = restore_pattern;
    d.restore_seq_len = sizeof(restore_pattern) / sizeof(restore_pattern[0]);
  } else {
    kind = "all";
    d.restore_seq = restore_all;
    d.restore_seq_len = sizeof(restore_all) / sizeof(restore_all[0]);
  }
  d.restore_active = true;
  d.restore_start_ms = HAL_GetTick();
  d.restore_duration_ms = minutes * 60u * 1000u;
  d.restore_step = 0;
  console_printf("[restore] %lu min, frames '%s' (~%lu full refreshes); any button stops it\n",
                 (unsigned long)minutes, kind, (unsigned long)(minutes * 60u / 21u));
  return true;
}

void display_restore_stop(void)
{
  restore_stop("stopped");
}

bool display_sleep(void)
{
  return !d.epd_ok || epd_sleep() == EPD_OK;
}

bool display_dirty(void)
{
  return d.dirty;
}

bool display_busy(void)
{
  return d.dirty || epd_is_busy();
}

void display_print_info(void)
{
  console_printf("draw     last %lu us, max %lu us on %s (frame buffer only)\n", (unsigned long)render_last_us,
                 (unsigned long)render_max_us, render_max_on);
  console_printf("epd      %s, BUSY %s, full %lu, fast %lu (since full %lu), last %lu ms, auto-full %s\n",
                 d.epd_ok ? "ok" : "ERROR", epd_busy_pin() ? "high" : "low", (unsigned long)d.full_count,
                 (unsigned long)d.partial_count, (unsigned long)d.partial_since_full,
                 (unsigned long)epd_last_refresh_ms(), d.auto_full ? "on" : "off");
  console_printf("epd spi  %s\n", epd_dma_enabled() ? "LPDMA1 CH0" : "blocking (DMA channel has a HW trigger set in CubeMX2)");
  console_printf("epd full cleanup after %u partials / %lu s idle (0 = never; settings: full refresh)\n", d.full_every,
                 (unsigned long)(d.full_idle_ms / 1000u));
}

/* fb: dump the current frame buffers as hex (development: lets the host
 * render the screen, tools/fb_png.py). Never use on a release build: the
 * frame may contain secrets. */
void display_cmd_fb(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_printf("FB %u %u %u\n", (unsigned)EPD_NATIVE_W, (unsigned)EPD_NATIVE_H, gfx_get_rotation());
  const uint8_t *planes[2] = { fb_bw, fb_red };
  for (int p = 0; p < 2; p++) {
    console_puts(p == 0 ? "BW\n" : "RED\n");
    for (uint32_t i = 0; i < EPD_FB_SIZE; i += 32u) {
      char line[70];
      for (uint32_t k = 0; k < 32u; k++) {
        static const char hx[] = "0123456789abcdef";
        line[2 * k] = hx[planes[p][i + k] >> 4];
        line[2 * k + 1] = hx[planes[p][i + k] & 15u];
      }
      line[64] = '\n';
      line[65] = '\0';
      console_puts(line);
    }
  }
#if INKVAULT_DEV_COMMANDS
  static uint8_t band[KBAND_ROWS * EPD_ROW_BYTES];
  if (kband_copy(band, sizeof(band)) != 0u) {          /* the kernel's confirmation band on the panel */
    console_puts("BAND\n");
    for (uint32_t i = 0; i < sizeof(band); i += 32u) {
      char line[70];
      for (uint32_t k = 0; k < 32u; k++) {
        static const char hx[] = "0123456789abcdef";
        line[2 * k] = hx[band[i + k] >> 4];
        line[2 * k + 1] = hx[band[i + k] & 15u];
      }
      line[64] = '\n';
      line[65] = '\0';
      console_puts(line);
    }
  }
#endif
  console_puts("END\n");
}
