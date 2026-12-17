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
 * the clock again.
 *
 * Mood: on the idle screen Vix shows what she makes of the vault's safety, the worst thing first, in her face and
 * the line under her: a tamper event recorded before this start (the first unlock after it also shows her scared),
 * a fill the device blocked, a computer the device does not know asking for the link (a forgotten pairing, a
 * refused one), wrong PINs typed before this unlock, settings weaker than the
 * defaults (a later or no auto-lock, the USB-loss lock off), a backup the computer says is due, reused or weak
 * passwords (the password check, run on the way to the idle screen), an entry about to expire, passwords over a
 * year old; with nothing of that she follows the clock and says "all safe". The serious ones (tamper, blocked, unknown
 * computer, PINs, weaker) take her face and props at any hour; the chores only her face, and not at night (she sleeps, the line
 * still says it). Only these words, never a name or a count of passwords. The facts end with the session (lock). Console: ui mood [name|auto].
 *
 * Poke: B1 on the idle screen pokes her. Each poke is one PARTIAL refresh with a face and a word; the more pokes in
 * a row the crosser she gets, then dizzy. A few seconds later she is herself again. A poke is not activity: the
 * auto-lock keeps counting and a notice stays. Console: ui poke.
 *
 * Scenes: after a backup (sent to the computer, or the backup words saved) Vix lights her fox-fire, a still picture
 * in colour with a FULL refresh; the first unlock after a tamper event shows her scared. Console: ui scene
 * foxfire|scared.
 *
 * Status page: while the computer's page is up the fox sits beside the clock and reads it: alert when a gauge is
 * over 90 % or its text says it failed, suspicious over 75 %, else the face of the time of day. */
#include <stdio.h>
#include <string.h>

#include "display.h"
#include "main.h"
#include "settings.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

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

/* ---- mood ---- */

typedef enum {
  M_GOOD = 0, M_OLD, M_EXPIRES, M_PASSWORDS, M_BACKUP, M_WEAKER, M_PINS, M_STRANGER, M_BLOCKED, M_TAMPER, M_COUNT
} mood_t;

static const char *const mood_names[M_COUNT] = { "good", "old", "expires", "passwords", "backup", "weaker", "pins",
                                                  "stranger", "blocked", "tamper" };
static const struct {
  uint8_t face;
  const char *line;
} mood_look[M_COUNT] = {
  { 0xFFu, "all safe" },                       /* the face of the time of day */
  { IVG_VIX_HEAD_BLINK, "old passwords" },
  { IVG_VIX_HEAD_SUSPECT, "entry expires" },
  { IVG_VIX_HEAD_SAD, "check passwords" },
  { IVG_VIX_HEAD_SAD, "backup due" },
  { IVG_VIX_HEAD_SUSPECT, "weaker settings" },
  { IVG_VIX_HEAD_SUSPECT, "wrong PIN typed" },
  { IVG_VIX_HEAD_ALERT, "unknown PC" },
  { IVG_VIX_HEAD_ALERT, "fill blocked!" },
  { IVG_VIX_HEAD_ALERT, "tamper seen!" },
};

static struct {
  bool scanned;
  bool bad, old;                    /* the password check found reused / weak, or old ones */
  uint8_t pins;                     /* wrong PINs before this unlock */
  bool stranger;                    /* an unknown computer asked for the link in this session */
  bool tamper;                      /* a tamper event was recorded before this start (first session only) */
  int8_t force;
} md = { false, false, false, 0, false, false, -1 };

/* Weaker than a new vault's settings: the device locks later or never, or not when the USB host goes away. */
static bool weaker_than_default(void)
{
  const settings_t *s = ui_settings();
  settings_t d;
  settings_defaults(&d);
  uint16_t a = settings_autolock_s[s->autolock < SETTINGS_AUTOLOCK_COUNT ? s->autolock : 0u];
  uint16_t a0 = settings_autolock_s[d.autolock < SETTINGS_AUTOLOCK_COUNT ? d.autolock : 0u];
  return (a0 != 0u && (a == 0u || a > a0)) || (d.usb_lock && !s->usb_lock);
}

static mood_t mood(void)
{
  if (md.force >= 0) return (mood_t)md.force;
  if (vault_state() != VAULT_UNLOCKED) return M_GOOD;
  uint8_t n = ui_host_notice();
  if (md.tamper) return M_TAMPER;
  if (n == 2u) return M_BLOCKED;
  if (md.stranger) return M_STRANGER;
  if (md.pins) return M_PINS;
  if (weaker_than_default()) return M_WEAKER;
  if (n == 5u) return M_BACKUP;
  if (md.scanned && md.bad) return M_PASSWORDS;
  if (n == 4u) return M_EXPIRES;
  if (md.scanned && md.old) return M_OLD;
  return M_GOOD;
}

void ui_vix_scan(void)
{
  uint16_t bad = 0, old = 0;
  md.scanned = vault_state() == VAULT_UNLOCKED && ui_pwcheck_counts(&bad, &old);
  md.bad = md.scanned && bad != 0u;
  md.old = md.scanned && old != 0u;
}

void ui_vix_unlocked(uint8_t wrong_pins, bool tamper)
{
  md.pins = wrong_pins;
  md.tamper = tamper;
}

bool ui_vix_scene(const char *name)
{
  if (!ui_is_geek()) return false;
  if (strcmp(name, "foxfire") == 0) {
    ui_message_still(IVG_VIX_FOXFIRE, "backup", "backup sent", "encrypted", "", UI_MESSAGE, 30000);
  } else if (strcmp(name, "scared") == 0) {
    ui_message_anim(IVG_ANIM_SCARED, "tamper", "tamper event", "before this start;", "the device reset", UI_MESSAGE,
                    8000);
  } else {
    return false;
  }
  return true;
}

void ui_vix_stranger(void)
{
  if (vault_state() != VAULT_UNLOCKED || md.stranger) return;
  md.stranger = true;
  if (ui_current() == UI_IDLE) ui_redraw();
}

bool ui_vix_mood_force(const char *name)
{
  if (strcmp(name, "auto") == 0) {
    md.force = -1;
  } else {
    int8_t i = -1;
    for (int k = 0; k < M_COUNT; k++) {
      if (strcmp(name, mood_names[k]) == 0) i = (int8_t)k;
    }
    if (i < 0) return false;
    md.force = i;
  }
  if (ui_current() == UI_IDLE) ui_redraw();
  return true;
}

/* ---- poke ---- */

#define POKE_SHOW_MS  5000u         /* the poked face stays this long after the last poke */
#define POKE_CALM_MS  20000u        /* this long without a poke and she has forgotten them */
#define POKE_LEVELS   6u

static const struct {
  uint8_t face;
  const char *w[2];
} poke_lv[POKE_LEVELS] = {
  { IVG_VIX_HEAD_BLINK, { "hey!", "huh?" } },
  { IVG_VIX_HEAD_HAPPY, { "hehe", "that tickles" } },
  { IVG_VIX_HEAD_SLY, { "again?", "I'm awake" } },
  { IVG_VIX_HEAD_SUSPECT, { "hmm...", "really?" } },
  { IVG_VIX_HEAD_ALERT, { "stop it!", "enough!" } },
  { IVG_VIX_HEAD_DIZZY, { "so dizzy", "the room spins" } },
};

static struct {
  bool on;
  uint8_t n, lv, w;
  uint32_t ms;                      /* the last poke */
} pk;

bool ui_vix_poke(void)
{
  if (ui_current() != UI_IDLE || !ui_is_geek() || vault_state() != VAULT_UNLOCKED) return false;
  uint32_t now = HAL_GetTick();
  if (now - pk.ms > POKE_CALM_MS) pk.n = 0;
  if (pk.n < 250u) pk.n++;
  pk.lv = (uint8_t)(pk.n <= POKE_LEVELS ? pk.n - 1u : POKE_LEVELS - 1u);
  pk.w = (uint8_t)((now >> 4) & 1u);
  pk.on = true;
  pk.ms = now;
  ui_redraw();
  return true;
}

void ui_vix_tick(uint32_t now)
{
  if (!pk.on || now - pk.ms < POKE_SHOW_MS) return;
  if (ui_current() != UI_IDLE) {
    pk.on = false;
    return;
  }
  if (display_busy()) return;
  pk.on = false;
  ui_redraw();
}

void ui_vix_forget(void)
{
  md.scanned = md.bad = md.old = false;
  md.pins = 0;
  md.stranger = md.tamper = false;
  pk.on = false;
  pk.n = 0;
}

static unsigned tod_face(void)
{
  static const uint8_t face[VIX_TOD_COUNT] = { IVG_VIX_HEAD_SLEEP, IVG_VIX_HEAD_YAWN, IVG_VIX_HEAD_SLY,
                                               IVG_VIX_HEAD_PROUD };
  return ui_vix_season() == VIX_NEWYEAR ? IVG_VIX_HEAD_HAPPY : face[ui_vix_tod()];
}

/* While the computer's page is up: the head beside the clock, reading the page. */
void ui_vix_page_head(int x, int y)
{
  unsigned f;
  if (pk.on) {
    f = poke_lv[pk.lv].face;
  } else {
    int w = ui_host_page_worry();
    f = w == 2 ? IVG_VIX_HEAD_ALERT : w == 1 ? IVG_VIX_HEAD_SUSPECT : tod_face();
  }
  ui_asset(IVG_VIX_HEAD, f, x, y, false, false);
  if (ui_vix_hat()) ui_asset_overlay(IVG_VIX_HAT, 0, x, y, 0);
}

const char *ui_vix_page_line(void)
{
  return pk.on ? poke_lv[pk.lv].w[pk.w] : NULL;
}

/* The head at (x, y) with the face of the time of day, the hat in winter, and the props beside it. */
void ui_vix_idle(int x, int y)
{
  enum { L_UP = 0, L_LOW, R_UP, R_LOW, SLOTS };
  uint8_t slot[SLOTS] = { 0xFFu, 0xFFu, 0xFFu, 0xFFu };   /* 0xFF = empty */
  vix_tod_t t = ui_vix_tod();
  vix_season_t s = ui_vix_season();
  unsigned f = tod_face();
  switch (t) {
    case VIX_NIGHT:   slot[L_UP] = IVG_VIX_PROPS_MOON; slot[R_UP] = IVG_VIX_PROPS_ZZZ; break;
    case VIX_MORNING: slot[R_LOW] = IVG_VIX_PROPS_COFFEE; break;
    case VIX_DAY:     slot[L_UP] = IVG_VIX_PROPS_SUN; break;
    default:          slot[R_LOW] = IVG_VIX_PROPS_CUP; break;
  }
  if (s == VIX_WINTER && t == VIX_DAY) slot[L_UP] = slot[R_LOW] = IVG_VIX_PROPS_SNOW;
  if (s == VIX_NEWYEAR) {
    slot[0] = slot[1] = slot[2] = slot[3] = 0xFFu;
    slot[L_UP] = slot[R_LOW] = IVG_VIX_PROPS_STAR;
  }
  mood_t m = mood();
  if (m >= M_WEAKER) {                      /* serious: her face says so at any hour, the props go */
    f = mood_look[m].face;
    slot[0] = slot[1] = slot[2] = slot[3] = 0xFFu;
  } else if (m != M_GOOD && t != VIX_NIGHT) {   /* a chore: her face, but the time of day stays; asleep at night */
    f = mood_look[m].face;
  }
  if (pk.on) f = poke_lv[pk.lv].face;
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
  static char pins[20];
  if (pk.on) return poke_lv[pk.lv].w[pk.w];
  mood_t m = mood();
  if (m == M_PINS && md.force < 0) {
    snprintf(pins, sizeof(pins), "%u wrong PIN%s", (unsigned)md.pins, md.pins == 1u ? "" : "s");
    return pins;
  }
  if (m != M_GOOD) return mood_look[m].line;
  return ui_vix_season() == VIX_NEWYEAR ? "happy new year!" : "all safe";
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
  snprintf(out, max, "%s%s, %s%s, hat %s, mood %s%s, pokes %u%s, page worry %d", tod_names[ui_vix_tod()],
           force_tod >= 0 ? " (forced)" : "", season_names[ui_vix_season()], force_season >= 0 ? " (forced)" : "",
           ui_vix_hat() ? "on" : "off", mood_names[mood()], md.force >= 0 ? " (forced)" : "", (unsigned)pk.n,
           pk.on ? " (showing)" : "", ui_host_page_worry());
}
