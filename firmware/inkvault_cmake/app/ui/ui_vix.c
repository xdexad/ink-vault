/* Vix follows the time of day and the season (geek theme).
 *
 * Local time from the RTC and the time zone setting:
 *   night   23:00-05:59  asleep, a moon and "zzz"
 *   morning 06:00-09:59  yawning over a mug of coffee
 *   day     10:00-17:59  sly, in the sun
 *   evening 18:00-22:59  proud, a cup of tea
 * Season: winter (December to February) puts a knitted hat on the head (idle screen, peeks, focus timer) and
 * snow beside it by day; New Year's Eve (31 December 18:00 to 1 January 05:59) a happy face with stars. Without
 * a set clock Vix stays as by day. Only pictures change: nothing of the vault is on these screens.
 * Props sit in four 16x16 slots beside the 40x32 head: left / right, upper / lower. A peek at the screen's edge
 * covers the slots of its side, so those stay empty while it lasts.
 * Console: ui vix [night|morning|day|evening] [winter|newyear|plain] forces them for a demo; ui vix auto follows
 * the clock again. */
#include <stdio.h>
#include <string.h>

#include "ui.h"
#include "ui_internal.h"

static int8_t force_tod = -1, force_season = -1;

static const char *const tod_names[VIX_TOD_COUNT] = { "night", "morning", "day", "evening" };
static const char *const season_names[VIX_SEASON_COUNT] = { "plain", "winter", "newyear" };

vix_tod_t ui_vix_tod(void)
{
  if (force_tod >= 0) return (vix_tod_t)force_tod;
  rtc_datetime_t dt;
  if (!ui_local_now(&dt)) return VIX_DAY;
  if (dt.hour >= 23u || dt.hour < 6u) return VIX_NIGHT;
  if (dt.hour < 10u) return VIX_MORNING;
  if (dt.hour < 18u) return VIX_DAY;
  return VIX_EVENING;
}

vix_season_t ui_vix_season(void)
{
  if (force_season >= 0) return (vix_season_t)force_season;
  rtc_datetime_t dt;
  if (!ui_local_now(&dt)) return VIX_PLAIN;
  if ((dt.month == 12u && dt.day == 31u && dt.hour >= 18u) || (dt.month == 1u && dt.day == 1u && dt.hour < 6u)) {
    return VIX_NEWYEAR;
  }
  if (dt.month == 12u || dt.month <= 2u) return VIX_WINTER;
  return VIX_PLAIN;
}

bool ui_vix_hat(void)
{
  return ui_vix_season() != VIX_PLAIN;
}

/* The head at (x, y) with the face of the time of day, the hat in winter, and the props beside it. */
void ui_vix_idle(int x, int y)
{
  enum { L_UP = 0, L_LOW, R_UP, R_LOW, SLOTS };
  static const uint8_t face[VIX_TOD_COUNT] = { IVG_VIX_HEAD_SLEEP, IVG_VIX_HEAD_YAWN, IVG_VIX_HEAD_SLY,
                                               IVG_VIX_HEAD_PROUD };
  uint8_t slot[SLOTS] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu };   /* 0xFF = empty */
  vix_tod_t t = ui_vix_tod();
  vix_season_t s = ui_vix_season();
  unsigned f = face[t];
  switch (t) {
    case VIX_NIGHT:   slot[L_UP] = IVG_VIX_PROPS_MOON; slot[R_UP] = IVG_VIX_PROPS_ZZZ; break;
    case VIX_MORNING: slot[R_LOW] = IVG_VIX_PROPS_COFFEE; break;
    case VIX_DAY:     slot[L_UP] = IVG_VIX_PROPS_SUN; break;
    default:          slot[R_LOW] = IVG_VIX_PROPS_CUP; break;
  }
  if (s == VIX_WINTER && t == VIX_DAY) slot[L_UP] = slot[R_LOW] = IVG_VIX_PROPS_SNOW;
  if (s == VIX_NEWYEAR) {
    f = IVG_VIX_HEAD_HAPPY;
    slot[0] = slot[1] = slot[2] = slot[3] = 0xFFu;
    slot[L_UP] = slot[R_LOW] = IVG_VIX_PROPS_STAR;
  }
  int peek = ui_peek_side();                /* 0 right, 1 left: those slots stay empty */
  if (peek == 0) slot[R_UP] = slot[R_LOW] = 0xFFu;
  if (peek == 1) slot[L_UP] = slot[L_LOW] = 0xFFu;
  ui_asset(IVG_VIX_HEAD, f, x, y, false, false);
  if (s != VIX_PLAIN) ui_asset_overlay(IVG_VIX_HAT, 0, x, y, 0);
  static const int8_t sx[SLOTS] = { -22, -22, 46, 46 }, sy[SLOTS] = { 0, 15, 0, 15 };
  for (int i = 0; i < SLOTS; i++) {
    if (slot[i] != 0xFFu) ui_asset_overlay(IVG_VIX_PROPS, slot[i], x + sx[i], y + sy[i], 0);
  }
}

/* The line under the fox on the idle screen. */
const char *ui_vix_idle_line(void)
{
  return ui_vix_season() == VIX_NEWYEAR ? "happy new year!" : "screen idle";
}

/* Lock screen (Vix dozes there): snow or stars next to it in winter and at New Year. */
void ui_vix_lock(int x, int y)
{
  vix_season_t s = ui_vix_season();
  if (s == VIX_WINTER) {
    ui_asset_overlay(IVG_VIX_PROPS, IVG_VIX_PROPS_SNOW, x, y, 0);
  } else if (s == VIX_NEWYEAR) {
    ui_asset_overlay(IVG_VIX_PROPS, IVG_VIX_PROPS_STAR, x, y, 0);
    ui_asset_overlay(IVG_VIX_PROPS, IVG_VIX_PROPS_STAR, x - 10, y + 20, UI_FLIP_X);
  }
}

static int8_t pick(const char *w, const char *const *names, int n)
{
  for (int i = 0; i < n; i++) {
    if (strcmp(w, names[i]) == 0) return (int8_t)i;
  }
  return -2;                        /* not one of the names */
}

void ui_vix_force(const char *a, const char *b)
{
  const char *w[2] = { a, b };
  for (int i = 0; i < 2; i++) {
    if (!w[i]) continue;
    int8_t t = pick(w[i], tod_names, VIX_TOD_COUNT), s = pick(w[i], season_names, VIX_SEASON_COUNT);
    if (t >= 0) force_tod = t;
    else if (s >= 0) force_season = s;
    else if (strcmp(w[i], "auto") == 0) force_tod = force_season = -1;
  }
  if (ui_current() == UI_IDLE || ui_current() == UI_LOCK) ui_redraw();
}

void ui_vix_info(char *out, unsigned max)
{
  snprintf(out, max, "%s%s, %s%s, hat %s", tod_names[ui_vix_tod()], force_tod >= 0 ? " (forced)" : "",
           season_names[ui_vix_season()], force_season >= 0 ? " (forced)" : "", ui_vix_hat() ? "on" : "off");
}
