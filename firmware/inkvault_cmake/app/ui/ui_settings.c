/* Settings screen (mockup settings): rows "key ... value", B1/B2 move,
 * B4 changes the value (cycles), B3 goes back and stores the changes in the
 * vault state record (one flash write, only if something changed). The
 * time zone has many values: B4 opens an edit mode where B1/B2 step by
 * 15 minutes (hold to repeat), B4 accepts, B3 cancels. Rows without an
 * action show fixed facts. Changes apply at once (mode, LEDs, auto-lock). More
 * rows than fit scroll; arrows on the divider show that rows are hidden. */
#include <stdio.h>
#include <string.h>

#include "boot_dfu.h"
#include "display.h"
#include "kconfirm.h"
#include "rtc_clock.h"
#include "ui.h"
#include "ui_internal.h"
#include "usb.h"
#include "vault.h"
#include "version.h"

enum {
  ROW_MODE = 0,
  ROW_AUTOLOCK,
  ROW_TZ,
  ROW_LEDS,
  ROW_SLEEP,
  ROW_IDLE,
  ROW_FULL,
  ROW_USBLOCK,
  ROW_HOSTINFO,
  ROW_HOSTTEXT,          /* computer text (weaker: hold) */
  ROW_ORDER,
  ROW_THEME,
  ROW_CLOCK,
  ROW_PIN,
  ROW_DURESS,            /* duress PIN: set (twice) / remove (hold) */
  ROW_CLEAN,             /* panel cleaning against ghosting */
  ROW_CLEANTIME,         /* how long it runs */
  ROW_VERSION,
  ROW_UPDATE,            /* last row (the update check and the user guide count on it) */
  ROW_COUNT,
};

#define VISIBLE_ROWS 12u   /* with the 3 help lines and the soft keys */

static struct {
  uint8_t sel;
  uint8_t top;           /* first row shown */
  bool editing;          /* time zone edit mode */
  int16_t tz_before;
  bool save_failed;
  bool confirming;       /* BACK with weaker auto-lock / usb lock: waiting for the owner's hold */
} st;

void ui_settings_open(void)
{
  st.sel = 0;
  st.top = 0;
  st.editing = false;
  st.save_failed = false;
  st.confirming = false;
  ui_go(UI_SETTINGS, false);
}

static void row_text(uint8_t row, const char **key, char *val, size_t max)
{
  settings_t *s = ui_settings();
  *key = "";
  val[0] = '\0';
  switch (row) {
    case ROW_MODE:     *key = "mode";       snprintf(val, max, "%s", s->geek ? "geek" : "strict"); break;
    case ROW_AUTOLOCK: *key = "auto-lock";  settings_seconds_str(settings_autolock_s[s->autolock], val, (unsigned)max); break;
    case ROW_TZ:       *key = "time zone";  settings_tz_str(s->tz_min, val, (unsigned)max); break;
    case ROW_LEDS:     *key = "leds";       snprintf(val, max, "%s", s->leds ? "on" : "off"); break;
    case ROW_SLEEP:    *key = "sleep";      settings_seconds_str(settings_sleep_s[s->sleep], val, (unsigned)max); break;
    case ROW_IDLE:     *key = "idle screen"; settings_seconds_str(settings_idle_s[s->idle], val, (unsigned)max); break;
    case ROW_FULL:     *key = "full refresh"; snprintf(val, max, "%s", settings_full_str(s->full_refresh)); break;
    case ROW_CLOCK: {
      bool valid;
      uint32_t t = ui_now_unix(&valid);
      *key = "clock";
      if (valid) {
        rtc_datetime_t dt;
        rtc_unix_to_datetime((uint32_t)((int32_t)t + (int32_t)s->tz_min * 60), &dt);
        snprintf(val, max, "%02u:%02u", dt.hour, dt.min);
      } else {
        snprintf(val, max, "not set");
      }
      break;
    }
    case ROW_USBLOCK:  *key = "usb lock";   snprintf(val, max, "%s", s->usb_lock ? "on" : "off"); break;
    case ROW_HOSTINFO: *key = "host info";  snprintf(val, max, "%s", s->host_info ? "on" : "off"); break;
    case ROW_HOSTTEXT: *key = "pc text";    snprintf(val, max, "%s", s->host_text ? "on" : "off"); break;
    case ROW_ORDER:    *key = "list order"; snprintf(val, max, "%s", s->sort_az ? "A-Z" : "added"); break;
    case ROW_THEME:    *key = "theme";      snprintf(val, max, "%s", s->dark ? "dark" : "light"); break;
    case ROW_PIN:      *key = "PIN";        snprintf(val, max, "%u symbols", (unsigned)VAULT_PIN_LEN); break;
    case ROW_DURESS:   *key = "duress PIN"; snprintf(val, max, "%s", vault_duress_on() ? "on" : "off"); break;
    case ROW_VERSION:  *key = "firmware";   snprintf(val, max, "v%s", FW_VERSION); break;
    case ROW_CLEAN:    *key = "screen clean"; snprintf(val, max, "%s", display_restoring() ? "running" : "flash"); break;
    case ROW_CLEANTIME: {
      uint16_t m = settings_clean_min[s->clean < SETTINGS_CLEAN_COUNT ? s->clean : 0u];
      *key = "clean time";
      if (m % 60u == 0u) snprintf(val, max, "%u h", m / 60u);
      else snprintf(val, max, "%u min", m);
      break;
    }
    case ROW_UPDATE:   *key = "update";     snprintf(val, max, "%s", INKVAULT_DFU_ENTRY && boot_dfu_possible() ? "over USB" : "off"); break;
    default: break;
  }
}

/* Help for the selected row, up to 3 lines of 21 characters. */
static void row_help(uint8_t row, const char *l[3])
{
  static const char *const help[ROW_COUNT][3] = {
    [ROW_MODE]     = { "strict: plain", "geek: Vix the fox", "and jokes" },
    [ROW_AUTOLOCK] = { "lock after no button", "is pressed for this", "long" },
    [ROW_TZ]       = { "local time = UTC +", "this offset; the", "clock syncs in UTC" },
    [ROW_LEDS]     = { "status LEDs; the red", "typing warning", "always blinks" },
    [ROW_SLEEP]    = { "standby when locked", "and idle; the screen", "stays, B4 wakes" },
    [ROW_IDLE]     = { "hide the open screen", "after no button for", "this long (no lock)" },
    [ROW_FULL]     = { "flashing cleanup of", "ghosting: rare 200 /", "normal 50 refreshes" },
    [ROW_CLOCK]    = { "set over USB by", "the desktop app", "(UTC, from NTP)" },
    [ROW_USBLOCK]  = { "lock when the", "computer unplugged", "or sleeps (1.5 s)" },
    [ROW_HOSTINFO] = { "idle screen shows", "CPU/RAM and app", "notices (codes only)" },
    [ROW_HOSTTEXT] = { "paired computer's", "own words on the", "idle screen (hold)" },
    [ROW_ORDER]    = { "entry list: A-Z by", "title, or in the", "order of adding" },
    [ROW_THEME]    = { "light: black on", "white; dark: white", "on black" },
    [ROW_PIN]      = { "6 hex, Grid entry;", "3 wrong PINs wipe;", "CHANGE asks the PIN" },
    [ROW_DURESS]   = { "a 2nd PIN: erases", "the vault, opens an", "empty one (hold: off)" },
    [ROW_VERSION]  = { "InkVault firmware;", "ABOUT: project,", "thanks, licenses" },
    [ROW_UPDATE]   = { "hold UPDATE (B4),", "then the PIN; locks", "and waits for USB" },
    [ROW_CLEAN]    = { "flashes black, red,", "white and patterns", "till a button/time" },
    [ROW_CLEANTIME] = { "how long SCREEN", "CLEAN runs; any", "button stops it" },
  };
  for (int i = 0; i < 3; i++) l[i] = help[row][i];
}

static bool row_changeable(uint8_t row)
{
  return row <= ROW_THEME || row == ROW_PIN || row == ROW_DURESS || row == ROW_VERSION || row == ROW_CLEAN ||
         row == ROW_CLEANTIME ||
         (row == ROW_UPDATE && INKVAULT_DFU_ENTRY);
}

/* Weaker auto-lock / usb lock / pc text: stored only after a B4 hold the kernel sees, on its band naming the values. */
static void render_confirm(void)
{
  settings_t *s = ui_settings();
  char v[24], line[40];
  int y = UI_BAND_TOP;
  ui_text_center(y, "SAVE SETTINGS?", UF_14B, GFX_BLACK);
  y += 26;
  ui_text(UI_MARGIN, y, "these protect less", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "than before:", UF_12, GFX_BLACK);
  y += 34;
  settings_seconds_str(settings_autolock_s[s->autolock], v, sizeof(v));
  snprintf(line, sizeof(line), "auto-lock: %s", v);
  ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "usb lock:  %s", s->usb_lock ? "on" : "off");
  ui_text(UI_MARGIN, y + 13, line, UF_12, GFX_BLACK);
  snprintf(line, sizeof(line), "pc text:   %s", s->host_text ? "on" : "off");
  ui_text(UI_MARGIN, y + 26, line, UF_12, GFX_BLACK);
  y += 46;
  ui_text(UI_MARGIN, y, "check the black band", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "at the top, then", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 26, "hold B4 (0.7 s)", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 52, "B3: keep the old", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 65, "values", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "UNDO", UK_NORMAL, -1 }, { "SAVE", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void ui_settings_render(bool full)
{
  (void)full;
  char val[24];
  const char *key;
  if (st.confirming) {
    uint32_t arg = 0, ks = kconfirm_status();
    if (ui_settings_weaker(&arg)) {                 /* back from the idle screen or a message: armed again */
      if ((ks & 1u) == 0u || ((ks >> 8) & 0xFFu) != (uint32_t)KC_OP_SETTINGS) kconfirm_arm(KC_OP_SETTINGS, arg);
      render_confirm();
      return;
    }
    st.confirming = false;                          /* nothing weaker pending any more (stored or undone) */
  }
  ui_status_bar("settings", st.save_failed ? "SAVE ERR" : ui_settings_dirty() ? "*" : NULL, false);
  /* The update row arms the kernel, which puts its band over the top rows: one row less, further down. */
  bool band = st.sel == ROW_UPDATE && row_changeable(ROW_UPDATE);
  int y = band ? UI_BAND_TOP : UI_TOP;
  uint8_t visible = band ? VISIBLE_ROWS - 1u : VISIBLE_ROWS;
  if (st.sel < st.top) st.top = st.sel;
  if (st.sel >= st.top + visible) st.top = (uint8_t)(st.sel - visible + 1u);
  for (uint8_t r = 0; r < visible && st.top + r < ROW_COUNT; r++) {
    uint8_t i = (uint8_t)(st.top + r);
    row_text(i, &key, val, sizeof(val));
    if (i == st.sel && st.editing) {          /* edit mode: < value > */
      char e[sizeof(val)];
      snprintf(e, sizeof(e), "<%.20s>", val);
      snprintf(val, sizeof(val), "%s", e);
    }
    ui_row(y + r * UI_ROW_PITCH, key, val, i == st.sel);
  }
  y += (int)visible * UI_ROW_PITCH + 5;
  bool above = st.top > 0u, below = st.top + visible < ROW_COUNT;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN - ((above || below) ? 16 : 0));
  if (above || below) {                       /* hidden rows: arrows at the end of the divider */
    const char *m = above && below ? UI_SYM_UP UI_SYM_DOWN : above ? UI_SYM_UP : UI_SYM_DOWN;
    ui_text_right(UI_W - UI_MARGIN, y - 5, m, UF_12, GFX_BLACK);
  }
  const char *h[3];
  row_help(st.sel, h);
  if (vault_state() == VAULT_NONE) h[2] = "(no vault: unsaved)";   /* no room for a 4th line */
  for (int i = 0; i < 3; i++) ui_text(UI_MARGIN, y + 6 + i * 13, h[i], UF_12, GFX_BLACK);

  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { UI_SYM_UP " up", UK_NORMAL, -1 },
                    { UI_SYM_DOWN " down", UK_NORMAL, -1 }, { "BACK", UK_NORMAL, -1 },
                    { "CHANGE", UK_NORMAL, -1 } };
  if (st.editing) {
    k[1].label = "+15 min";
    k[2].label = "-15 min";
    k[3].label = "CANCEL";
    k[4].label = "OK";
    k[4].style = UK_PRIMARY;
  } else if (!row_changeable(st.sel)) {
    k[4].label = NULL;
  } else if (st.sel == ROW_VERSION) {
    k[4].label = "ABOUT";
  } else if (st.sel == ROW_UPDATE) {
    k[4].label = "UPDATE";
  } else if (st.sel == ROW_CLEAN) {
    k[4].label = "START";
  } else if (st.sel == ROW_DURESS) {
    k[4].label = vault_duress_on() ? "hold: OFF" : "SET";
  }
  /* Update mode needs a B4 hold the kernel sees itself (kconfirm.h): armed while this row is shown. */
  uint32_t ks = kconfirm_status();
  bool dfu_armed = (ks & 1u) != 0u && ((ks >> 8) & 0xFFu) == (uint32_t)KC_OP_DFU;
  if (st.sel == ROW_UPDATE && row_changeable(ROW_UPDATE) && !dfu_armed) kconfirm_arm(KC_OP_DFU, 0u);
  if (st.sel != ROW_UPDATE && dfu_armed && (ks & 2u) == 0u) kconfirm_cancel();
  ui_softkeys(k);
}

static void change(uint8_t row)
{
  settings_t *s = ui_settings();
  switch (row) {
    case ROW_MODE:     s->geek = !s->geek; break;
    case ROW_AUTOLOCK: s->autolock = (uint8_t)((s->autolock + 1u) % SETTINGS_AUTOLOCK_COUNT); break;
    case ROW_LEDS:     s->leds = !s->leds; break;
    case ROW_SLEEP:    s->sleep = (uint8_t)((s->sleep + 1u) % SETTINGS_SLEEP_COUNT); break;
    case ROW_IDLE:     s->idle = (uint8_t)((s->idle + 1u) % SETTINGS_IDLE_COUNT); break;
    case ROW_FULL:     s->full_refresh = (uint8_t)((s->full_refresh + 1u) % SETTINGS_FULL_COUNT); break;
    case ROW_USBLOCK:  s->usb_lock = !s->usb_lock; break;
    case ROW_HOSTINFO: s->host_info = !s->host_info; break;
    case ROW_HOSTTEXT: s->host_text = !s->host_text; break;
    case ROW_ORDER:    s->sort_az = !s->sort_az; break;
    case ROW_THEME:    s->dark = !s->dark; break;
    case ROW_CLEANTIME: s->clean = (uint8_t)((s->clean + 1u) % SETTINGS_CLEAN_COUNT); break;
    default: return;
  }
  ui_settings_mark();
  (void)ui_settings_commit(false);          /* apply now, store on BACK */
}

static void tz_step(int d)
{
  settings_t *s = ui_settings();
  int tz = s->tz_min + d * SETTINGS_TZ_STEP_MIN;
  if (tz < SETTINGS_TZ_MIN) tz = SETTINGS_TZ_MAX;     /* wrap around */
  if (tz > SETTINGS_TZ_MAX) tz = SETTINGS_TZ_MIN;
  s->tz_min = (int16_t)tz;
  ui_settings_mark();
}

void ui_settings_event(const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (st.confirming) {
    if (shortp && e->button == 3) {                 /* undo: the stored values again */
      kconfirm_cancel();
      st.confirming = false;
      ui_settings_load();
      ui_go(UI_MENU, false);
    } else if (e->type == BTN_EVT_LONG && e->button == 4) {
      if ((kconfirm_status() & 2u) == 0u) {         /* the kernel did not count it (band not shown yet) */
        ui_message("settings", "hold not seen:", "hold SAVE (B4)", "once more", UI_SETTINGS, 2000u);
        return;
      }
      st.confirming = false;
      st.save_failed = !ui_settings_commit(true);
      if (st.save_failed) ui_redraw(); else ui_go(UI_MENU, false);
    }
    return;
  }
  if (st.editing) {
    if (step && e->button == 1) { tz_step(+1); ui_redraw(); }
    if (step && e->button == 2) { tz_step(-1); ui_redraw(); }
    if (shortp && e->button == 4) { st.editing = false; ui_redraw(); }
    if (shortp && e->button == 3) {
      ui_settings()->tz_min = st.tz_before;
      st.editing = false;
      ui_redraw();
    }
    return;
  }
  if (step && e->button == 1 && st.sel > 0u) { st.sel--; ui_redraw(); }
  if (step && e->button == 2 && st.sel < ROW_COUNT - 1u) { st.sel++; ui_redraw(); }
  if (shortp && e->button == 4) {
    if (st.sel == ROW_TZ) {
      st.tz_before = ui_settings()->tz_min;
      st.editing = true;
    } else if (st.sel == ROW_PIN) {
      st.save_failed = !ui_settings_commit(true);   /* nothing pending across the PIN flow */
      ui_pin_start(PIN_CHANGE_OLD, UI_SETTINGS);
      return;
    } else if (st.sel == ROW_DURESS) {
      if (vault_duress_on()) return;                /* removing it takes a hold */
      st.save_failed = !ui_settings_commit(true);
      ui_pin_start(PIN_DURESS1, UI_SETTINGS);
      return;
    } else if (st.sel == ROW_VERSION) {
      ui_about_open(UI_SETTINGS);
      return;
    } else if (st.sel == ROW_UPDATE) {
      return;                                       /* a click does nothing: the hint says "hold UPDATE" */
    } else if (st.sel == ROW_CLEAN) {
      st.save_failed = !ui_settings_commit(true);   /* the vault may lock while it runs */
      settings_t *cs = ui_settings();
      (void)display_restore_start(settings_clean_min[cs->clean < SETTINGS_CLEAN_COUNT ? cs->clean : 0u], "all");
      return;                                       /* the panel shows the cleaning frames from now on */
    } else {
      change(st.sel);
    }
    ui_redraw();
  }
  if (e->type == BTN_EVT_LONG && e->button == 4 && st.sel == ROW_DURESS && vault_duress_on()) {
    vault_result_t r = vault_clear_duress();
    ui_message("duress PIN", r == VAULT_OK ? "duress PIN off" : "not changed", r == VAULT_OK ? "" : vault_result_name(r),
               "", UI_SETTINGS, 2500u);
    return;
  }
  if (e->type == BTN_EVT_LONG && e->button == 4 && st.sel == ROW_UPDATE && row_changeable(ROW_UPDATE)) {
    if ((kconfirm_status() & 2u) == 0u) {                          /* the kernel did not see it (armed too long ago): again */
      ui_message("update", "hold not seen:", "hold UPDATE (B4)", "once more", UI_SETTINGS, 2000u);
      return;
    }
    st.save_failed = !ui_settings_commit(true);   /* nothing pending across the PIN flow */
    ui_pin_start(PIN_UPDATE, UI_SETTINGS);          /* the kernel saw the hold: update mode after the PIN */
    return;
  }
  if (shortp && e->button == 3) {
    if (st.sel == ROW_UPDATE) kconfirm_cancel();
    uint32_t arg = 0;
    if (ui_settings_weaker(&arg)) {                 /* a later or no auto-lock, usb lock off: the owner confirms */
      st.confirming = true;
      kconfirm_arm(KC_OP_SETTINGS, arg);
      ui_redraw();
      return;
    }
    st.save_failed = !ui_settings_commit(true);
    if (st.save_failed) ui_redraw(); else ui_go(UI_MENU, false);
  }
}
