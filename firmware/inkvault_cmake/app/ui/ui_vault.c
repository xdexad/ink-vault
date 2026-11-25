/* Vault screens: entry list, entry details, TOTP, typing confirmation
 * (mockups list / entry / totp / confirm). Only shown while unlocked.
 * Secrets: the password is masked and shown only while B2 is held; after
 * that a FULL refresh removes its ghost. Typing needs a long press (B4). */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "otp_entry.h"
#include "rtc_clock.h"
#include "ui.h"
#include "ui_internal.h"
#include "usb.h"
#include "vault.h"
#include "vlog.h"

#define MAX_LIST    128u
#define TITLE_LEN   20u
#define ROW_PITCH   15
#define LIST_ROWS   15
#define FIELD_SHOW  20u     /* characters of a value that fit on a line */

typedef enum { TYPE_LOGIN = 0, TYPE_PASS, TYPE_USER, TYPE_CODE } type_what_t;

static struct {
  bool valid;
  uint32_t seq;
  uint16_t count;
  uint16_t ids[MAX_LIST];
  uint8_t type[MAX_LIST];
  bool totp[MAX_LIST];
  char title[MAX_LIST][TITLE_LEN + 1];
  uint16_t sel, top;
  uint16_t cur;              /* list index of the open entry */
  bool reveal;
  uint32_t otp_slot;         /* last drawn 2-second slot */
  type_what_t what;
  ui_screen_t back;          /* screen to return to from confirm */
} v;

/* ------------------------------------------------------------------ */
/* Entry cache (titles only; secrets are read on demand)               */

static void build(void)
{
  vlog_stats_t st;
  vlog_get_stats(&st);
  v.count = 0;
  for (uint16_t id = vlog_next(0); id != 0u && v.count < MAX_LIST; id = vlog_next(id)) {
    uint8_t type = 0;
    uint16_t len = 0;
    (void)vlog_exists(id, &type, NULL);
    char *t = v.title[v.count];
    if (entry_field(id, FIELD_TITLE, t, TITLE_LEN, &len) != VLOG_OK || len == 0u) {
      snprintf(t, TITLE_LEN + 1u, "%s #%u", entry_type_name(type), id);
    } else {
      t[len] = '\0';
    }
    v.ids[v.count] = id;
    v.type[v.count] = type;
    v.totp[v.count] = otp_entry_has_totp(id, NULL);
    v.count++;
  }
  if (v.sel >= v.count) v.sel = v.count ? (uint16_t)(v.count - 1u) : 0u;
  v.seq = st.seq;
  v.valid = true;
}

static void ensure_cache(void)
{
  vlog_stats_t st;
  vlog_get_stats(&st);
  if (!v.valid || st.seq != v.seq) build();
}

void ui_vault_on_unlock(void)
{
  v.valid = false;
  v.sel = v.top = 0;
  ensure_cache();
}

void ui_vault_on_lock(void)
{
  crypto_wipe(&v, sizeof(v));
}

void ui_vault_hide_secrets(void)
{
  v.reveal = false;
}

void ui_vault_mark_dirty(void)
{
  v.valid = false;
}

void ui_vault_open_entry(uint16_t id)
{
  ensure_cache();
  for (uint16_t i = 0; i < v.count; i++) {
    if (v.ids[i] == id) {
      v.sel = v.cur = i;
      v.reveal = false;
      ui_go(v.type[i] == ENTRY_TOTP ? UI_TOTP : UI_ENTRY, true);
      return;
    }
  }
  ui_go(UI_LIST, true);
}

static int find_totp(int from, int dir)
{
  for (int n = 0; n < (int)v.count; n++) {
    from = (from + dir + (int)v.count) % (int)v.count;
    if (v.totp[from]) return from;
  }
  return -1;
}

void ui_vault_open_totp(void)
{
  ensure_cache();
  int i = find_totp(v.count ? (int)v.count - 1 : 0, 1);
  if (i < 0) {
    ui_message("totp", "no TOTP entries", "add one with", "'totp add'", UI_LIST, 0);
    return;
  }
  v.cur = (uint16_t)i;
  v.otp_slot = 0;
  ui_go(UI_TOTP, false);
}

static const char *tag(uint8_t type)
{
  switch (type) {
    case ENTRY_PASSWORD: return "pw";
    case ENTRY_TOTP:     return "otp";
    case ENTRY_NOTE:     return "nt";
    case ENTRY_KEY:      return "key";
    default:             return "?";
  }
}

static void field_str(uint16_t id, entry_field_t f, char *out, size_t max)
{
  uint16_t len = 0;
  if (entry_field(id, f, out, (uint16_t)(max - 1u), &len) != VLOG_OK) len = 0;
  out[len] = '\0';
}

static void fit(char *s)
{
  if (strlen(s) > FIELD_SHOW) {
    s[FIELD_SHOW - 1u] = '\x05';                  /* ellipsis symbol */
    s[FIELD_SHOW] = '\0';
  }
}

static void code_str(uint32_t code, uint8_t digits, char *out)
{
  char d[12];
  snprintf(d, sizeof(d), "%0*lu", digits, (unsigned long)code);
  int split = (digits == 8) ? 4 : 3;               /* 123 456 / 123 4567 / 1234 5678 */
  snprintf(out, 16, "%.*s %s", split, d, d + split);
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */

static const ui_key_t K_NONE = { NULL, UK_NORMAL, -1 };

static void render_list(void)
{
  char s[24];
  ensure_cache();
  snprintf(s, sizeof(s), "%u", v.count);
  ui_status_bar("~/vault", s, ui_is_geek());

  if (v.count == 0u) {
    ui_text_center(60, "no entries yet", UF_14B, GFX_BLACK);
    ui_text_center(84, "add them with the", UF_12, GFX_BLACK);
    ui_text_center(97, "companion tool:", UF_12, GFX_BLACK);
    ui_text_center(110, "inkvault_link.py add", UF_12, GFX_BLACK);
  }
  if (v.sel < v.top) v.top = v.sel;
  if (v.sel >= v.top + LIST_ROWS) v.top = (uint16_t)(v.sel - LIST_ROWS + 1u);

  for (int r = 0; r < LIST_ROWS && v.top + r < v.count; r++) {
    int i = v.top + r, y = UI_TOP + 1 + r * ROW_PITCH;
    bool sel = (i == v.sel);
    if (sel) gfx_fill_rect(2, y - 1, 120, ROW_PITCH - 1, GFX_BLACK);
    gfx_color_t box = sel ? GFX_WHITE : GFX_BLACK, txt = sel ? GFX_BLACK : GFX_WHITE;
    gfx_fill_rect(3, y, 21, 12, box);
    const char *tg = v.totp[i] && v.type[i] != ENTRY_TOTP ? "pw" : tag(v.type[i]);
    ui_text(3 + (21 - ui_text_w(tg, UF_12)) / 2, y, tg, UF_12, txt);
    char t[TITLE_LEN + 1];
    snprintf(t, sizeof(t), "%.16s", v.title[i]);
    ui_text(28, y, t, UF_12, sel ? GFX_WHITE : GFX_BLACK);
  }
  /* scrollbar */
  for (int y = UI_TOP; y < UI_BOTTOM; y += 2) gfx_pixel(125, y, GFX_BLACK);
  if (v.count > LIST_ROWS) {
    int span = UI_BOTTOM - UI_TOP;
    int th = span * LIST_ROWS / v.count, ty = UI_TOP + span * v.top / v.count;
    gfx_fill_rect(124, ty, 3, th < 6 ? 6 : th, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, { UI_SYM_UP " up", UK_NORMAL, -1 }, { UI_SYM_DOWN " down", UK_NORMAL, -1 },
                    { "MENU", UK_NORMAL, -1 }, { "OPEN", UK_NORMAL, -1 } };
  if (v.count == 0u) k[4] = K_NONE;
  ui_softkeys(k);
}

static void render_entry(void)
{
  char s[64];
  uint16_t id = v.ids[v.cur];
  ui_status_bar("~/vault/", tag(v.type[v.cur]), false);
  snprintf(s, sizeof(s), "%.15s", v.title[v.cur]);
  ui_text(UI_MARGIN, 20, s, UF_16B, GFX_BLACK);
  if (ui_is_geek()) ui_asset(IVG_FOX_MINI, 0, 108, 22, false, false);

  int y = 42;
  field_str(id, FIELD_USER, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "user");
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  uint16_t plen = 0;
  static char pass[ENTRY_FIELD_MAX + 1u];   /* any stored length (a 10-word passphrase is ~100) */
  if (entry_field(id, FIELD_PASSWORD, pass, sizeof(pass) - 1u, &plen) == VLOG_OK && plen) {
    y = ui_field(y, "pass");
    if (v.reveal) {
      /* the whole password, wrapped (up to 6 lines of 20) */
      char line[FIELD_SHOW + 1u];
      uint16_t shown = plen > 6u * FIELD_SHOW ? (uint16_t)(6u * FIELD_SHOW) : plen;
      for (uint16_t o = 0; o < shown; o = (uint16_t)(o + FIELD_SHOW)) {
        uint16_t n = (uint16_t)(shown - o > FIELD_SHOW ? FIELD_SHOW : shown - o);
        memcpy(line, pass + o, n);
        line[n] = '\0';
        if (o + n == shown && shown < plen) line[n - 1u] = '\x05';   /* ellipsis: longer still */
        ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
        if (o + n < shown) y += 13;
      }
      crypto_wipe(line, sizeof(line));
    } else {
      char dots[17];
      uint16_t n = plen > 15u ? 15u : plen;
      memset(dots, '\x01', n);
      dots[n] = '\0';
      ui_text(UI_MARGIN, y, dots, UF_14B, GFX_BLACK);
    }
    y += 18;
  }
  crypto_wipe(pass, sizeof(pass));
  field_str(id, FIELD_URL, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "url");
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  if (v.totp[v.cur]) {
    bool valid;
    uint32_t t = ui_now_unix(&valid);
    uint32_t code;
    otp_entry_info_t inf;
    y = ui_field(y, "otp");
    if (valid && otp_entry_code(id, t, &code, &inf)) {
      char c[16];
      code_str(code, inf.digits, c);
      snprintf(s, sizeof(s), "%s   %lus", c, (unsigned long)(inf.period - t % inf.period));
      ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
      v.otp_slot = t / 2u;
    } else {
      ui_text(UI_MARGIN, y, "clock not set", UF_12, GFX_BLACK);
    }
    y += 16;
  }
  y = ui_field(y, "type");
  ui_text(UI_MARGIN, y, "user TAB pass ENT", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 16, "host layout: en-US", UF_12, GFX_BLACK);

  ui_key_t k[5] = { K_NONE, { "BACK", UK_NORMAL, -1 }, { "SHOW", v.reveal ? UK_PRIMARY : UK_NORMAL, -1 },
                    { "OTP", UK_NORMAL, -1 }, { "TYPE", UK_NORMAL, -1 } };
  if (!v.totp[v.cur]) k[3] = K_NONE;
  if (plen == 0u) k[2] = K_NONE;
  ui_softkeys(k);
}

static void render_totp(bool full)
{
  char s[32];
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  uint16_t id = v.ids[v.cur];
  otp_entry_info_t inf;
  uint32_t code = 0, next = 0;

  if (valid) {
    rtc_datetime_t dt;
    rtc_unix_to_datetime((uint32_t)((int32_t)t + (int32_t)ui_tz() * 60), &dt);
    snprintf(s, sizeof(s), "%02u:%02u:%02u", dt.hour, dt.min, dt.sec);
  } else {
    strcpy(s, "--:--:--");
  }
  ui_status_bar("totp", s, false);
  snprintf(s, sizeof(s), "%.15s", v.title[v.cur]);
  ui_text(UI_MARGIN, 22, s, UF_16B, GFX_BLACK);
  char user[32];
  field_str(id, FIELD_USER, user, sizeof(user));
  fit(user);
  ui_text(UI_MARGIN, 40, user, UF_12, GFX_BLACK);

  if (!valid || !otp_entry_code(id, t, &code, &inf) || !otp_entry_code(id, (uint64_t)t + inf.period, &next, NULL)) {
    ui_text_center(90, valid ? "no code" : "clock not set", UF_14B, GFX_BLACK);
  } else {
    /* the code in two lines of double-size digits (32 x 64 each): readable
     * from arm's length; 8 digits fill the width exactly */
    char d[12];
    snprintf(d, sizeof(d), "%0*lu", inf.digits, (unsigned long)code);
    int split = (inf.digits == 8) ? 4 : 3;
    snprintf(s, sizeof(s), "%.*s", split, d);
    ui_text_big((UI_W - 2 * ui_text_w(s, UF_32B)) / 2, 54, s, UF_32B, GFX_BLACK);
    ui_text_big((UI_W - 2 * ui_text_w(d + split, UF_32B)) / 2, 120, d + split, UF_32B, GFX_BLACK);
    uint32_t left = inf.period - t % inf.period;
    ui_progress(UI_MARGIN, 189, UI_W - 2 * UI_MARGIN, 11, 15, (int)((left * 15u + inf.period - 1u) / inf.period));
    snprintf(s, sizeof(s), "%lus left", (unsigned long)left);
    ui_text(UI_MARGIN, 204, s, UF_12, GFX_BLACK);
    char c[16];
    code_str(next, inf.digits, c);
    snprintf(s, sizeof(s), "next %s", c);
    ui_text(UI_MARGIN, 217, s, UF_12, GFX_BLACK);
    snprintf(s, sizeof(s), "%s %us", otp_algo_name(inf.algo), inf.period);
    for (char *ch = s; *ch; ch++) if (*ch >= 'A' && *ch <= 'Z') *ch = (char)(*ch - 'A' + 'a');
    ui_text(UI_MARGIN, 230, s, UF_12, GFX_BLACK);
    if (ui_is_geek()) {
      ui_asset(IVG_VIX_HEAD, left <= 5u ? IVG_VIX_HEAD_ALERT : IVG_VIX_HEAD_SLY, 88, 205, full, false);
    }
    v.otp_slot = t / 2u;
  }
  ui_key_t k[5] = { K_NONE, { UI_SYM_UP " prev", UK_NORMAL, -1 }, { UI_SYM_DOWN " next", UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 }, { "TYPE", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

static void render_confirm(void)
{
  static const char *const what_text[] = { "user TAB pass ENT", "password only", "user name only", "TOTP code" };
  static const char *const next_mode[] = { "PASS", "USER", "LOGIN", NULL };
  ui_status_bar("confirm", "USB HID", false);
  gfx_rect(6, 18, UI_W - 12, 62, GFX_BLACK);
  ui_text_center(22, "TYPE ON HOST?", UF_14B, GFX_BLACK);
  char s[24];
  snprintf(s, sizeof(s), "%.18s", v.title[v.cur]);
  ui_text_center(40, s, UF_12, GFX_BLACK);
  ui_text_center(53, what_text[v.what], UF_12, GFX_BLACK);
  ui_text_center(66, "layout en-US!", UF_12, GFX_BLACK);

  ui_text(UI_MARGIN, 90, "focus the field", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 103, "on the computer,", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 116, "then hold TYPE.", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 136, "hold B4 for 1 s", UF_12, GFX_BLACK);
  ui_progress(UI_MARGIN, 150, UI_W - 2 * UI_MARGIN, 10, 1, 0);
  ui_text(UI_MARGIN, 168, "LED red = waiting", UF_12, GFX_BLACK);
  if (!usb_is_configured()) ui_text(UI_MARGIN, 190, "USB: no host!", UF_14B, GFX_BLACK);

  ui_key_t k[5] = { K_NONE, { "CANCEL", UK_NORMAL, -1 }, K_NONE, { next_mode[v.what], UK_NORMAL, -1 },
                    { "TYPE", UK_PRIMARY, -1 } };
  if (next_mode[v.what] == NULL) k[3] = K_NONE;
  ui_softkeys(k);
}

void ui_vault_render(ui_screen_t s, bool full)
{
  if (vault_key() == NULL) {                     /* locked meanwhile (console) */
    ui_status_bar("locked", NULL, false);
    return;
  }
  switch (s) {
    case UI_LIST:    render_list();       break;
    case UI_ENTRY:   render_entry();      break;
    case UI_TOTP:    render_totp(full);   break;
    case UI_CONFIRM: render_confirm();    break;
    default: break;
  }
}

/* ------------------------------------------------------------------ */
/* Typing                                                              */

static void do_type(void)
{
  static char out[2 * ENTRY_FIELD_MAX + 4];
  char a[ENTRY_FIELD_MAX + 1], b[ENTRY_FIELD_MAX + 1];
  uint16_t la = 0, lb = 0;
  size_t n = 0;
  uint16_t id = v.ids[v.cur];

  if (!usb_is_configured()) {
    ui_message("confirm", "no USB host", "connect the USB", "cable (CN13)", v.back, 0);
    return;
  }
  if (v.what == TYPE_CODE) {
    bool valid;
    uint32_t t = ui_now_unix(&valid), code;
    otp_entry_info_t inf;
    if (valid && otp_entry_code(id, t, &code, &inf)) {
      n = (size_t)snprintf(out, sizeof(out), "%0*lu", inf.digits, (unsigned long)code);
    }
  } else {
    (void)entry_field(id, FIELD_USER, a, ENTRY_FIELD_MAX, &la);
    (void)entry_field(id, FIELD_PASSWORD, b, ENTRY_FIELD_MAX, &lb);
    if (v.what == TYPE_LOGIN || v.what == TYPE_USER) { memcpy(out, a, la); n = la; }
    if (v.what == TYPE_LOGIN) out[n++] = '\t';
    if (v.what == TYPE_LOGIN || v.what == TYPE_PASS) { memcpy(out + n, b, lb); n += lb; }
    if (v.what == TYPE_LOGIN) out[n++] = '\n';
  }
  size_t q = n ? usb_kbd_type(out, n) : 0;
  crypto_wipe(out, sizeof(out));
  crypto_wipe(a, sizeof(a));
  crypto_wipe(b, sizeof(b));
  if (q != n || n == 0u) {
    usb_kbd_abort();
    ui_message("confirm", "typing failed", "nothing typed", "", v.back, 0);
  } else {
    ui_message_anim(IVG_ANIM_TYPING2, "typing", "typing...", "keep the focus", "on the field", v.back, 3500);
  }
}

/* ------------------------------------------------------------------ */
/* Events                                                              */

static void move_sel(int d)
{
  if (v.count == 0u) return;
  int s = (int)v.sel + d;
  if (s < 0) s = 0;
  if (s >= (int)v.count) s = (int)v.count - 1;
  v.sel = (uint16_t)s;
  ui_redraw();
}

void ui_vault_event(ui_screen_t s, const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_LONG || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  switch (s) {
    case UI_LIST:
      if (step && e->button == 1) move_sel(-1);
      if (step && e->button == 2) move_sel(+1);
      if (shortp && e->button == 3) ui_menu_open();
      if (shortp && e->button == 4 && v.count) {
        v.cur = v.sel;
        v.reveal = false;
        if (v.type[v.cur] == ENTRY_TOTP) {
          v.otp_slot = 0;
          ui_go(UI_TOTP, false);
        } else {
          ui_go(UI_ENTRY, false);
        }
      }
      break;

    case UI_ENTRY:
      if (e->button == 2 && e->type == BTN_EVT_DOWN) { v.reveal = true; ui_redraw(); }
      if (e->button == 2 && e->type == BTN_EVT_UP && v.reveal) {
        v.reveal = false;
        ui_go(UI_ENTRY, true);          /* FULL refresh: no ghost of the password */
      }
      if (shortp && e->button == 1) ui_go(UI_LIST, false);
      if (shortp && e->button == 3 && v.totp[v.cur]) { v.otp_slot = 0; ui_go(UI_TOTP, false); }
      if (shortp && e->button == 4) {
        v.what = TYPE_LOGIN;
        v.back = UI_ENTRY;
        ui_go(UI_CONFIRM, false);
      }
      break;

    case UI_TOTP:
      if (shortp && (e->button == 1 || e->button == 2)) {
        int i = find_totp(v.cur, e->button == 1 ? -1 : 1);
        if (i >= 0) v.cur = (uint16_t)i;
        ui_redraw();
      }
      if (shortp && e->button == 3) ui_go(UI_LIST, false);
      if (shortp && e->button == 4) {
        v.what = TYPE_CODE;
        v.back = UI_TOTP;
        ui_go(UI_CONFIRM, false);
      }
      break;

    case UI_CONFIRM:
      if (shortp && e->button == 1) ui_go(v.back, false);
      if (shortp && e->button == 3 && v.what != TYPE_CODE) {
        v.what = (type_what_t)((v.what + 1) % 3);
        ui_redraw();
      }
      if (e->type == BTN_EVT_LONG && e->button == 4) do_type();
      break;

    default:
      break;
  }
}

void ui_vault_tick(ui_screen_t s)
{
  if ((s != UI_TOTP && !(s == UI_ENTRY && v.totp[v.cur])) || vault_key() == NULL) return;
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  if (valid && t / 2u != v.otp_slot) {
    v.otp_slot = t / 2u;                 /* one PARTIAL refresh every 2 s */
    ui_redraw();
  }
}
