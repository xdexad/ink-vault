/* Animation player for Vix (IVA1 assets of the graphics pack).
 *
 * One animated sprite per screen. The screen's render function calls
 * ui_anim_sprite(); the first call after a screen change registers the
 * sprite and starts a short burst (a few loops), then the sprite rests on
 * its first frame. Each step is one PARTIAL refresh of the whole screen, so
 * the frames are always drawn without red (dithered fur): red cannot change
 * on a PARTIAL refresh, and drawing the sprite the same way on the FULL
 * refresh of the screen keeps the panel consistent.
 *
 * Timing: the step duration of the asset is a minimum that includes the
 * refresh (~0.75 s). The player waits until the panel is idle, then for the
 * rest of the duration, then asks for the next frame. */
#include <stdio.h>

#include "console.h"
#include "display.h"
#include "ivg_decode.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"

#define REFRESH_MS   700u     /* part of a step spent in the PARTIAL refresh */
#define MIN_SHOW_MS  150u
#define NONE         IVG_ASSET_COUNT

static struct {
  ivg_asset_id_t id;
  ui_screen_t screen;
  int16_t x, y;
  uint8_t steps;
  uint8_t step;
  uint8_t loops_left;
  bool playing;
  int16_t hold;              /* console: fixed step, -1 = none */
  uint32_t t0;               /* panel idle since */
  bool was_busy;
} a = { .id = NONE, .hold = -1 };

static bool step_info(uint8_t step, uint8_t *frame, uint16_t *dur)
{
  const ivg_asset_t *as = &ivg_assets[a.id];
  return ivg_anim_step(as->data, as->size, step, frame, dur) == IVG_OK;
}

void ui_anim_reset(void)
{
  a.id = NONE;
  a.playing = false;
  a.hold = -1;
}

void ui_anim_sprite(ivg_asset_id_t id, int x, int y, uint8_t loops)
{
  if (id >= IVG_ASSET_COUNT || ivg_assets[id].kind != IVG_KIND_ANIM) return;
  if (a.id != id || a.screen != ui_current()) {
    ivg_anim_info_t info;
    if (ivg_anim_info(ivg_assets[id].data, ivg_assets[id].size, &info) != IVG_OK || info.steps == 0u) return;
    a.id = id;
    a.screen = ui_current();
    a.steps = info.steps;
    a.step = 0;
    a.loops_left = loops;
    a.playing = loops > 0u && ui_is_geek();
    a.hold = -1;
    a.was_busy = true;
    a.t0 = HAL_GetTick();
  }
  a.x = (int16_t)x;
  a.y = (int16_t)y;
  uint8_t frame = 0;
  uint16_t dur;
  uint8_t s = a.hold >= 0 ? (uint8_t)a.hold : a.step;
  if (!step_info(s, &frame, &dur)) frame = 0;
  ui_asset(id, frame, x, y, false, false);    /* always without red, see above */
}

void ui_anim_poll(void)
{
  if (a.id == NONE) return;
  if (ui_current() != a.screen) {
    ui_anim_reset();
    return;
  }
  if (!a.playing || a.hold >= 0) return;
  uint32_t now = HAL_GetTick();
  if (display_busy()) {
    a.was_busy = true;
    return;
  }
  if (a.was_busy) {                 /* the current frame just became visible */
    a.was_busy = false;
    a.t0 = now;
  }
  uint8_t frame;
  uint16_t dur;
  if (!step_info(a.step, &frame, &dur)) {
    a.playing = false;
    return;
  }
  uint32_t show = dur > REFRESH_MS + MIN_SHOW_MS ? dur - REFRESH_MS : MIN_SHOW_MS;
  if (now - a.t0 < show) return;

  uint8_t prev = frame;
  a.step++;
  if (a.step >= a.steps) {
    a.step = 0;
    if (a.loops_left > 0u) a.loops_left--;
    if (a.loops_left == 0u) a.playing = false;    /* rest on the first frame */
  }
  (void)step_info(a.step, &frame, &dur);
  a.was_busy = true;
  if (frame != prev) ui_redraw();
}

bool ui_anim_replay(uint8_t loops)
{
  if (a.id == NONE) return false;
  a.step = 0;
  a.loops_left = loops;
  a.playing = loops > 0u;
  a.hold = -1;
  a.was_busy = true;
  ui_redraw();
  return true;
}

bool ui_anim_hold(int step)
{
  if (a.id == NONE || step >= (int)a.steps) return false;
  a.hold = (int16_t)step;
  a.playing = false;
  ui_redraw();
  return true;
}

void ui_anim_print(void)
{
  if (a.id == NONE) {
    console_puts("anim     none on this screen\n");
    return;
  }
  console_printf("anim     %s on %s, step %u/%u, %s%s\n", ivg_assets[a.id].name, ui_screen_name(),
                 (unsigned)(a.hold >= 0 ? a.hold : a.step), (unsigned)a.steps, a.playing ? "playing" : "resting",
                 a.hold >= 0 ? " (held)" : "");
  console_puts("steps   ");
  for (uint8_t s = 0; s < a.steps; s++) {
    uint8_t f;
    uint16_t d;
    if (step_info(s, &f, &d)) console_printf(" %u:%u", f, d);
  }
  console_puts("  (frame:ms)\n");
}

/* Public wrappers (ui.h, console). */
bool ui_anim_play(uint8_t loops) { return ui_anim_replay(loops); }
bool ui_anim_freeze(int step) { return step >= 0 && ui_anim_hold(step); }
void ui_anim_status(void) { ui_anim_print(); }
