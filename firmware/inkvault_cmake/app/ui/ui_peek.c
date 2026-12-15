/* Vix at the edges of the screen (geek theme, idle screen only).
 *
 * Now and then, while the idle screen stays up, the fox peeks in from the right or the left edge, or hangs
 * upside down from the top edge over the clock, says a word to whoever is looking at the glass and leaves.
 * Each step is one PARTIAL refresh (the head is drawn without red); a visit is PEEK_STEPS steps, the first one
 * PEEK_FIRST_MS after the idle screen came up, then one every PEEK_EVERY_MS at random. Nothing of the vault is
 * on this screen, so the fox never covers a secret. In winter it wears the hat of ui_vix.c.
 * Console: ui peek [right|left|top].
 */
#include <stdio.h>

#include "display.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"

#define PEEK_FIRST_MS  (3u * 60u * 1000u)
#define PEEK_EVERY_MS  (12u * 60u * 1000u)
#define PEEK_STEP_MS   1400u        /* a step is shown this long after its refresh ended */
#define PEEK_STEPS     7u
#define HEAD_W         40
#define HEAD_H         32
#define PEEK_Y         62           /* the sides: level with the fox in the middle */

typedef enum { P_RIGHT = 0, P_LEFT, P_TOP, P_KINDS } peek_kind_t;

/* how far the head is in (pixels), its face, and whether it speaks at this step */
static const struct {
  uint8_t in;
  uint8_t face;
  bool say;
} steps[PEEK_STEPS] = {
  { 10, IVG_VIX_HEAD_SUSPECT, false },
  { 22, IVG_VIX_HEAD_SLY, false },
  { 30, IVG_VIX_HEAD_ALERT, true },
  { 30, IVG_VIX_HEAD_BLINK, true },
  { 30, IVG_VIX_HEAD_HAPPY, true },
  { 12, IVG_VIX_HEAD_SLY, false },
  { 0, 0, false },                  /* gone: the plain idle screen again */
};

static const char *const words[] = { "psst!", "who's there?", "I see you", "tap tap", "cold glass", "still here?",
                                     "nice ink", "boo" };

static struct {
  bool on_idle;
  bool active;
  uint8_t kind, step, word;
  uint32_t next_ms;                 /* the next visit (idle screen time) */
  uint32_t shown_ms;                /* the current step became visible */
  bool was_busy;
  uint32_t seed;
} p;

static uint32_t rnd(void)
{
  p.seed ^= HAL_GetTick() + 0x9E3779B9u;
  p.seed ^= p.seed << 13;
  p.seed ^= p.seed >> 17;
  p.seed ^= p.seed << 5;
  return p.seed;
}

static void start(uint8_t kind)
{
  p.active = true;
  p.kind = kind < P_KINDS ? kind : (uint8_t)(rnd() % P_KINDS);
  p.word = (uint8_t)(rnd() % (sizeof(words) / sizeof(words[0])));
  p.step = 0;
  p.was_busy = true;
  ui_redraw();
}

bool ui_peek_now(int kind)
{
  if (ui_current() != UI_IDLE || !ui_is_geek() || ui_host_page_active()) return false;
  start(kind < 0 ? P_KINDS : (uint8_t)kind);
  return true;
}

void ui_peek_tick(uint32_t now)
{
  bool idle = ui_current() == UI_IDLE && ui_is_geek() && !ui_host_page_active();
  if (!idle) {
    if (p.active && ui_current() == UI_IDLE) ui_redraw();   /* the page or the theme took over: no fox left */
    p.on_idle = p.active = false;
    return;
  }
  if (!p.on_idle) {
    p.on_idle = true;
    p.next_ms = now + PEEK_FIRST_MS + rnd() % 60000u;
  }
  if (!p.active) {
    if ((int32_t)(now - p.next_ms) >= 0 && !display_busy()) {
      p.next_ms = now + PEEK_EVERY_MS + rnd() % (PEEK_EVERY_MS / 2u);
      start(P_KINDS);
    }
    return;
  }
  if (display_busy()) {
    p.was_busy = true;
    return;
  }
  if (p.was_busy) {                 /* the step just became visible */
    p.was_busy = false;
    p.shown_ms = now;
  }
  if (now - p.shown_ms < PEEK_STEP_MS) return;
  if (++p.step >= PEEK_STEPS) {
    p.active = false;
    return;
  }
  p.was_busy = true;
  ui_redraw();
}

/* A small speech bubble, its right or left edge at x. */
static void bubble(int x, int y, const char *w, bool right)
{
  int tw = ui_text_w(w, UF_12), bx = right ? x - tw - 6 : x;
  gfx_fill_rect(bx, y, tw + 6, 15, GFX_WHITE);
  gfx_rect(bx, y, tw + 6, 15, GFX_BLACK);
  ui_text(bx + 3, y + 1, w, UF_12, GFX_BLACK);
}

/* Called last by the idle screen's render: the fox over whatever is drawn. The sides are free at the height of
 * the fox in the middle (y 62..94); the word goes above, between the clock and that fox. From the top the fox
 * hangs over the right end of the status bar and the clock, and speaks on the bar. */
void ui_peek_render(void)
{
  if (!p.active || p.step >= PEEK_STEPS || steps[p.step].in == 0u) return;
  int in = steps[p.step].in, face = steps[p.step].face;
  const char *w = steps[p.step].say ? words[p.word] : NULL;
  if (p.kind == P_RIGHT) {
    ui_asset_flip(IVG_VIX_HEAD, (unsigned)face, UI_W - in, PEEK_Y, 0);
    if (ui_vix_hat()) ui_asset_overlay(IVG_VIX_HAT, 0, UI_W - in, PEEK_Y, 0);
    if (w) bubble(UI_W - 2, PEEK_Y - 14, w, true);
  } else if (p.kind == P_LEFT) {
    ui_asset_flip(IVG_VIX_HEAD, (unsigned)face, in - HEAD_W, PEEK_Y, UI_FLIP_X);
    if (ui_vix_hat()) ui_asset_overlay(IVG_VIX_HAT, 0, in - HEAD_W, PEEK_Y, UI_FLIP_X);
    if (w) bubble(2, PEEK_Y - 14, w, false);
  } else {                          /* hanging from the top edge, upside down */
    int x = UI_W - HEAD_W - 6;
    ui_asset_flip(IVG_VIX_HEAD, (unsigned)face, x, in - HEAD_H, UI_FLIP_Y);
    if (ui_vix_hat()) ui_asset_overlay(IVG_VIX_HAT, 0, x, in - HEAD_H, UI_FLIP_Y);
    if (w) bubble(x - 2, 0, w, true);
  }
}

int ui_peek_side(void)
{
  return (p.active && p.step < PEEK_STEPS && steps[p.step].in != 0u) ? (int)p.kind : -1;
}

void ui_peek_info(char *out, unsigned max)
{
  static const char *const k[] = { "right", "left", "top" };
  uint32_t now = HAL_GetTick();
  if (p.active) snprintf(out, max, "visiting (%s, step %u of %u)", k[p.kind % P_KINDS], p.step + 1u, PEEK_STEPS);
  else if (p.on_idle) snprintf(out, max, "next in %lu s", (unsigned long)((int32_t)(p.next_ms - now) > 0 ? (p.next_ms - now) / 1000u : 0u));
  else snprintf(out, max, "off (%s)", ui_is_geek() ? "not on the idle screen" : "geek theme off");
}
