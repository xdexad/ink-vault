/* Focus timer (menu "focus timer"): work in rounds, Vix keeps you company.
 *
 * Four rounds of work, each followed by a break; the fourth break is a long one, then the plan is done.
 * Presets 25/5/15, 50/10/20 and 15/3/10 minutes. Once started the parts follow each other by themselves.
 *
 *   ready    B4 START, B1 other times, B3 back
 *   running  B4 PAUSE / RESUME, B1 SKIP (end this part now), B2 STOP, B3 back (the timer keeps running)
 *   done     B4 AGAIN, B3 CLOSE
 *
 * The timer runs on whatever screen is up: the end of a part flashes the red LED, takes over a calm screen
 * (idle, entry list, menu) and shows on the lock screen and in the idle screen's status bar. The auto-lock
 * works as always; while the timer runs the device does not go to sleep. Nothing of the vault is on this
 * screen. It is redrawn when the shown minute changes (one PARTIAL refresh), never every second.
 * Console: focus [start [work [break [long]]]|pause|resume|skip|stop|open|fast on|off]. */
#include <stdio.h>
#include <string.h>

#include "console.h"
#include "display.h"
#include "leds.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define ROUNDS      4u
#define FAST_MIN_MS 5000u            /* "focus fast on": a minute lasts 5 s (demo, tests) */
#define K_NONE      { NULL, UK_NORMAL, -1 }

typedef enum { F_READY = 0, F_FOCUS, F_BREAK, F_LONG, F_DONE } phase_t;

static const uint8_t presets[][3] = { { 25, 5, 15 }, { 50, 10, 20 }, { 15, 3, 10 } };
#define N_PRESETS (sizeof(presets) / sizeof(presets[0]))
static const char *const phase_names[] = { "ready", "focus", "break", "long break", "done" };

static struct {
  uint8_t phase;                     /* phase_t */
  bool paused;
  uint8_t round;                     /* 1..ROUNDS: the work round now (or the one before this break) */
  uint16_t done;                     /* work rounds finished since the start of the device */
  uint8_t min[3];                    /* work, break, long break (minutes) */
  uint8_t preset;
  bool fast;
  uint32_t end_ms;                   /* running: the part ends at this tick */
  uint32_t left_ms;                  /* paused: what is left */
  uint32_t total_ms;                 /* length of this part (the progress bar) */
  uint32_t drawn;                    /* the minutes value on the screen */
  uint8_t mark_h, mark_m;            /* paused at / ended at (local time) */
  bool mark_valid;
  ui_screen_t back;
} f = { .round = 1, .min = { 25, 5, 15 } };

static uint32_t minute_ms(void)
{
  return f.fast ? FAST_MIN_MS : 60000u;
}

static bool active(void)
{
  return f.phase == F_FOCUS || f.phase == F_BREAK || f.phase == F_LONG;
}

static uint32_t left_ms(void)
{
  if (!active()) return 0u;
  if (f.paused) return f.left_ms;
  int32_t d = (int32_t)(f.end_ms - HAL_GetTick());
  return d > 0 ? (uint32_t)d : 0u;
}

/* Minutes shown: rounded up, so "1 min" lasts until the end. */
static uint32_t left_min(void)
{
  return (left_ms() + minute_ms() - 1u) / minute_ms();
}

bool ui_focus_running(void)
{
  return active();
}

static void mark_now(void)
{
  rtc_datetime_t dt;
  f.mark_valid = ui_local_now(&dt);
  f.mark_h = dt.hour;
  f.mark_m = dt.min;
}

static void start_part(phase_t p)
{
  f.phase = (uint8_t)p;
  f.paused = false;
  f.total_ms = (uint32_t)f.min[p == F_FOCUS ? 0 : p == F_BREAK ? 1 : 2] * minute_ms();
  f.end_ms = HAL_GetTick() + f.total_ms;
  f.drawn = 0xFFFFFFFFu;
}

static void show_change(void)
{
  ui_screen_t s = ui_current();
  bool calm = (s == UI_IDLE || s == UI_LIST || s == UI_MENU) && vault_state() == VAULT_UNLOCKED;
  if (calm && !display_busy()) {
    f.back = (s == UI_IDLE) ? UI_LIST : s;
    ui_go(UI_FOCUS, false);
  } else if (s == UI_FOCUS || s == UI_LOCK || s == UI_IDLE) {
    ui_redraw();
  }
}

/* A part ended (or was skipped): the next one, the LED, and the screen. */
static void next_part(void)
{
  if (f.phase == F_FOCUS) {
    f.done++;
    start_part(f.round >= ROUNDS ? F_LONG : F_BREAK);
    leds_flash(LED_RED, 6);
    console_printf("[focus] round %u done, %s %u min\n", f.round, phase_names[f.phase],
                   f.min[f.phase == F_BREAK ? 1 : 2]);
  } else if (f.phase == F_BREAK) {
    f.round++;
    start_part(F_FOCUS);
    leds_flash(LED_RED, 3);
    console_printf("[focus] break over, round %u of %u\n", f.round, ROUNDS);
  } else {
    f.phase = F_DONE;
    f.paused = false;
    mark_now();
    leds_flash(LED_RED, 9);
    console_printf("[focus] done: %u rounds\n", ROUNDS);
  }
  show_change();
}

void ui_focus_tick(void)
{
  if (!active() || f.paused) return;
  if (left_ms() == 0u) {
    next_part();
    return;
  }
  ui_screen_t s = ui_current();
  if (left_min() != f.drawn && (s == UI_FOCUS || s == UI_IDLE || s == UI_LOCK) && !display_busy()) ui_redraw();
}

void ui_focus_open(ui_screen_t back)
{
  if (vault_state() != VAULT_UNLOCKED) return;     /* only from the unlocked menu: BACK leads into it */
  f.back = back;
  ui_go(UI_FOCUS, false);
}

bool ui_focus_open_menu(void)
{
  ui_focus_open(UI_MENU);
  return ui_current() == UI_FOCUS;
}

/* "focus 12m", "break 3m", "paused": the short form for the idle screen's status bar and the lock screen. */
void ui_focus_short(char *out, unsigned max)
{
  if (f.paused) snprintf(out, max, "paused");
  else snprintf(out, max, "%s %lum", f.phase == F_FOCUS ? "focus" : "break", (unsigned long)left_min());
  f.drawn = left_min();
}

static void hhmm(char *out, unsigned max, const char *what, uint32_t later_s)
{
  rtc_datetime_t dt;
  if (ui_local_at(later_s, &dt)) snprintf(out, max, "%s %02u:%02u", what, dt.hour, dt.min);
  else out[0] = '\0';
}

void ui_focus_render(bool full)
{
  (void)full;
  char s[32], t[8];
  rtc_datetime_t now;
  bool clock = ui_local_now(&now);
  if (clock) snprintf(t, sizeof(t), "%02u:%02u", now.hour, now.min);
  ui_status_bar("focus", clock ? t : NULL, false);

  /* minutes, with "min" on the digits' baseline, centred as a group */
  uint32_t m = active() ? left_min() : f.phase == F_DONE ? (uint32_t)ROUNDS * f.min[0] : f.min[0];
  if (active()) f.drawn = m;
  snprintf(s, sizeof(s), "%lu", (unsigned long)m);
  int dw = ui_text_w(s, UF_32B), x0 = (UI_W - (dw + 3 + 18)) / 2;
  ui_text(x0, 22, s, UF_32B, GFX_BLACK);
  ui_text(x0 + dw + 3, 38, "min", UF_12, GFX_BLACK);

  int total = 1, filled = 0;
  if (active()) {
    total = (int)(f.total_ms / minute_ms());
    filled = (int)((f.total_ms - left_ms()) / minute_ms());
  } else if (f.phase == F_DONE) {
    total = filled = (int)ROUNDS;
  }
  ui_progress(4, 60, 120, 10, total, filled);

  if (f.paused) snprintf(s, sizeof(s), "paused");
  else if (f.phase == F_FOCUS) snprintf(s, sizeof(s), "focus %u of %u", f.round, ROUNDS);
  else if (f.phase == F_DONE) snprintf(s, sizeof(s), "done %u of %u", ROUNDS, ROUNDS);
  else snprintf(s, sizeof(s), "%s", phase_names[f.phase]);
  ui_text_center(76, s, UF_14B, GFX_BLACK);

  /* Vix: at work with a tomato, on a break with a cup; waiting, done */
  static const uint8_t face[] = { IVG_VIX_HEAD_HAPPY, IVG_VIX_HEAD_FOCUS, IVG_VIX_HEAD_YAWN, IVG_VIX_HEAD_YAWN,
                                  IVG_VIX_HEAD_HAPPY };
  static const uint8_t prop[] = { IVG_VIX_PROPS_TOMATO, IVG_VIX_PROPS_TOMATO, IVG_VIX_PROPS_CUP, IVG_VIX_PROPS_CUP,
                                  IVG_VIX_PROPS_STAR };
  ui_asset(IVG_VIX_HEAD, f.paused ? IVG_VIX_HEAD_SLY : face[f.phase], 44, 96, false, false);
  if (ui_vix_hat()) ui_asset_overlay(IVG_VIX_HAT, 0, 44, 96, 0);
  ui_asset_overlay(IVG_VIX_PROPS, prop[f.phase], 90, 111, 0);

  static const char *const hint[][2] = {
    { "B4 starts,", "B1: other times" }, { "one thing", "at a time" }, { "stand up,", "stretch, blink" },
    { "walk,", "drink water" }, { "well done!", "time for a walk" },
  };
  ui_text_center(134, f.paused ? "B4 resumes," : hint[f.phase][0], UF_12, GFX_BLACK);
  ui_text_center(147, f.paused ? "the clock waits" : hint[f.phase][1], UF_12, GFX_BLACK);

  /* rounds: done filled, the current work round marked, later ones empty */
  for (unsigned i = 0; i < ROUNDS; i++) {
    int x = 34 + 16 * (int)i;
    unsigned r = i + 1u;
    bool done = f.phase == F_DONE || r < f.round || (r == f.round && (f.phase == F_BREAK || f.phase == F_LONG));
    if (done) {
      gfx_fill_rect(x, 166, 11, 11, GFX_BLACK);
    } else {
      gfx_rect(x, 166, 11, 11, GFX_BLACK);
      if (r == f.round && f.phase == F_FOCUS) gfx_fill_rect(x + 4, 170, 3, 3, GFX_BLACK);
    }
  }

  switch (f.phase) {
    case F_READY:
      snprintf(s, sizeof(s), "%u / %u / %u min", f.min[0], f.min[1], f.min[2]);
      break;
    case F_FOCUS:
      if (f.round >= ROUNDS) snprintf(s, sizeof(s), "next: long break %um", f.min[2]);
      else snprintf(s, sizeof(s), "next: break %u min", f.min[1]);
      break;
    case F_BREAK:
      snprintf(s, sizeof(s), "next: focus %u of %u", f.round + 1u, ROUNDS);
      break;
    case F_LONG:
      snprintf(s, sizeof(s), "next: done");
      break;
    default:
      snprintf(s, sizeof(s), "%u x %u min focused", ROUNDS, f.min[0]);
      break;
  }
  ui_text_center(184, s, UF_12, GFX_BLACK);
  if (f.phase == F_READY) {
    ui_text_center(197, f.fast ? "fast: a minute is 5 s" : "work / break / long", UF_12, GFX_BLACK);
  } else if (f.paused || f.phase == F_DONE) {
    if (f.mark_valid) {
      snprintf(s, sizeof(s), "%s %02u:%02u", f.paused ? "paused at" : "ended", f.mark_h, f.mark_m);
      ui_text_center(197, s, UF_12, GFX_BLACK);
    }
  } else {
    hhmm(s, sizeof(s), "ends", (left_ms() + 999u) / 1000u);
    if (s[0]) ui_text_center(197, s, UF_12, GFX_BLACK);
  }

  ui_key_t k[5] = { K_NONE, K_NONE, K_NONE, { "BACK", UK_NORMAL, -1 }, K_NONE };
  if (f.phase == F_READY) {
    k[1] = (ui_key_t){ "TIMES", UK_NORMAL, -1 };
    k[4] = (ui_key_t){ "START", UK_NORMAL, -1 };
  } else if (f.phase == F_DONE) {
    k[3] = (ui_key_t){ "CLOSE", UK_NORMAL, -1 };
    k[4] = (ui_key_t){ "AGAIN", UK_NORMAL, -1 };
  } else {
    k[1] = (ui_key_t){ "SKIP", UK_NORMAL, -1 };
    k[2] = (ui_key_t){ "STOP", UK_NORMAL, -1 };
    k[4] = (ui_key_t){ f.paused ? "RESUME" : "PAUSE", UK_NORMAL, -1 };
  }
  ui_softkeys(k);
}

static void redraw_if_shown(void)
{
  ui_screen_t s = ui_current();
  if (s == UI_FOCUS || s == UI_IDLE || s == UI_LOCK) ui_redraw();
}

void ui_focus_start(void)
{
  if (f.phase == F_READY || f.phase == F_DONE) {
    f.round = 1;
    start_part(F_FOCUS);
  }
  redraw_if_shown();
}

void ui_focus_pause(bool pause)
{
  if (!active() || pause == f.paused) return;
  if (pause) {
    f.left_ms = left_ms();
    mark_now();
  } else {
    f.end_ms = HAL_GetTick() + f.left_ms;
  }
  f.paused = pause;
  redraw_if_shown();
}

void ui_focus_skip(void)
{
  if (!active()) return;
  f.paused = false;
  next_part();
}

void ui_focus_stop(void)
{
  f.phase = F_READY;
  f.paused = false;
  f.round = 1;
  redraw_if_shown();
}

bool ui_focus_set(unsigned work, unsigned brk, unsigned lng)
{
  if (active() || work < 1u || work > 99u || brk < 1u || brk > 99u || lng < 1u || lng > 99u) return false;
  f.min[0] = (uint8_t)work;
  f.min[1] = (uint8_t)brk;
  f.min[2] = (uint8_t)lng;
  if (ui_current() == UI_FOCUS) ui_redraw();
  return true;
}

void ui_focus_fast(bool on)
{
  if (!active()) f.fast = on;
  if (ui_current() == UI_FOCUS) ui_redraw();
}

void ui_focus_event(const button_evt_t *e)
{
  if (e->type != BTN_EVT_SHORT) return;
  if (e->button == 3) {                              /* back / close: a running timer keeps going */
    if (f.phase == F_DONE) f.phase = F_READY;
    if (vault_state() != VAULT_UNLOCKED) ui_lock();  /* never into the menu without the PIN */
    else ui_go(f.back == UI_FOCUS ? UI_MENU : f.back, false);
    return;
  }
  if (f.phase == F_READY || f.phase == F_DONE) {
    if (e->button == 4) {
      ui_focus_start();
    } else if (e->button == 1 && f.phase == F_READY) {
      f.preset = (uint8_t)((f.preset + 1u) % N_PRESETS);
      (void)ui_focus_set(presets[f.preset][0], presets[f.preset][1], presets[f.preset][2]);
    }
    return;
  }
  if (e->button == 4) ui_focus_pause(!f.paused);
  else if (e->button == 1) ui_focus_skip();
  else if (e->button == 2) ui_focus_stop();
}

void ui_focus_info(char *out, unsigned max)
{
  snprintf(out, max, "%s%s, %lu s left, round %u of %u, done %u, times %u/%u/%u min%s", phase_names[f.phase],
           f.paused ? " (paused)" : "", (unsigned long)(left_ms() / 1000u), f.round, ROUNDS, f.done, f.min[0], f.min[1],
           f.min[2], f.fast ? ", fast (a minute is 5 s)" : "");
}
