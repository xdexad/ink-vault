/* Companion request screens (link v2-v4). The host asked for something that
 * needs the owner's consent; the request is shown in plain words, holding B4
 * for a second allows it, B1 refuses. Nothing secret is ever shown.
 *
 * Generic requests (session, new / changed / deleted entry, clock, backup,
 * restore, firmware update) use ui_link_ask(). The FILL screens (request, entry
 * pick, BLOCKED, NO ENTRY, FILL FORM, typing, fill ended) and the PAIR screen
 * with the SAS follow the InkVault e-paper design: partial refresh only, black / white, emphasis by
 * inversion and frames; B1 = deny, hold B4 = allow, never moved.
 *
 * The link modules (app/link/) ask and poll ui_link_answer(); this module never
 * calls back into the link. A restore continues on the same screen: the six
 * backup words are entered with the word picker (ui_words.c). */
#include <stdio.h>
#include <string.h>

#include "backup.h"
#include "crypto.h"
#include "fill_policy.h"
#include "kconfirm.h"
#include "link_fill.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define LINES        5
#define CHOICES      4
#define FILL_ROWS    16
#define ASK_SECONDS  60u      /* the link refuses after 60 s; the bar shows what is left */
#define DONE_MS      8000u    /* the fill-ended screen closes by itself after this */

typedef enum {
  LM_ASK = 0,       /* generic request: head + 5 lines */
  LM_WORDS,         /* restore: six backup words */
  LM_PROGRESS,      /* restore: key derivation */
  LM_FILL_ASK,      /* fill request / entry pick / fill form */
  LM_BLOCKED,       /* reason 2 */
  LM_NOENTRY,       /* reason 3 */
  LM_FILL,          /* typing progress */
  LM_DONE,          /* fill ended */
  LM_PAIR,          /* SAS comparison */
  LM_NEWPW,         /* did the site accept the new password? */
  LM_MOVED,         /* sign-in moved to another host */
} link_mode_t;

static const ui_key_t K0 = { NULL, UK_NORMAL, -1 };

static struct {
  ui_screen_t back;
  bool back_full;
  int8_t answer;            /* 0 waiting, 1 allowed, -1 refused */
  bool active;
  link_mode_t mode;
  /* LM_ASK */
  char head[20];
  char line[LINES][22];
  /* LM_WORDS / LM_PROGRESS */
  int8_t words;             /* 0 entering, 1 complete, -1 cancelled */
  bool retry;
  char what[22];
  uint8_t percent;
  /* fill screens */
  bool form;
  bool card;                /* the fill asks for a payment card */
  char site[FILL_DOMAIN_MAX + 1u];
  char title[CHOICES][24], user[CHOICES][24];
  uint8_t nchoice, sel;
  char link[16];
  char entry[24];
  uint8_t types[FILL_ROWS];
  uint8_t n;
  uint32_t done;
  int8_t typing;
  bool stop;                /* LM_FILL: B1 pressed */
  char looks[24];           /* LM_BLOCKED */
  bool profile;             /* LM_NOENTRY: identity profile missing */
  char why[24];             /* LM_DONE */
  int8_t partial;           /* LM_DONE: field stopped inside (-1 none) */
  uint16_t chars_typed, chars_total;
  char sas[8];              /* LM_PAIR */
  uint8_t flow_steps, flow_ttl, step, steps;   /* flow grant */
  uint8_t change;                   /* 0 login, 1 change password, 2 change with the same pending password */
  char moved_to[FILL_DOMAIN_MAX + 1u];
  bool moved_known;                 /* the new host has an entry of its own */
  int8_t np_answer;                 /* +1 save, -1 keep the old password, 0 not answered */
  uint32_t t0;              /* request shown / done shown */
  uint8_t seg_drawn;        /* countdown segment last drawn */
  bool holding;             /* B4 is held */
  bool unseen;              /* the last hold ended before the kernel counted it (its band was not up yet) */
  bool armed;               /* B4 went down while THIS screen was up (a hold may approve it) */
  uint32_t arm_after;       /* B4 DOWN before this tick does not arm (screen took over from the game) */
} l;

/* ------------------------------------------------------------------ */
/* Entry points                                                        */

/* Screens a request may interrupt: nothing half-entered or secret is lost. */
static bool interruptible(ui_screen_t s)
{
  switch (s) {
    case UI_LOCK: case UI_NOVAULT: case UI_DENIED: case UI_WIPED:
    case UI_LIST: case UI_ENTRY: case UI_TOTP: case UI_MESSAGE:
    case UI_MENU: case UI_ABOUT: case UI_DRIVE: case UI_FOCUS:
    case UI_IDLE:            /* idle screen: a request wakes it (e.g. the first hotkey after a pause) */
#if INKVAULT_GAMES
    case UI_GAME:            /* a request ends the game at once */
#endif
      return true;
    default:                 /* boot, PIN, typing, generator, settings, sleep, another request */
      return false;
  }
}

static bool may_show(ui_screen_t cur)
{
  return interruptible(cur) ||
         (cur == UI_LINK && (l.mode == LM_BLOCKED || l.mode == LM_NOENTRY || l.mode == LM_DONE || l.mode == LM_MOVED));
}

/* Take over the screen for mode m; false if it must not be interrupted. */
static bool show(link_mode_t m)
{
  ui_screen_t cur = ui_current();
  if (!may_show(cur)) return false;
  if (cur != UI_LINK) {
    /* after the request: the list, not the idle screen again; over a message, where the message would go (a message
     * as "back" would lead to itself for ever) */
    l.back = (cur == UI_IDLE) ? UI_LIST : (cur == UI_MESSAGE) ? ui_message_next() : cur;
    /* a password may have been shown on the entry screen: clear its ghost */
    l.back_full = (cur == UI_ENTRY);
  }
  ui_vault_hide_secrets();
  l.answer = 0;
  l.active = true;
  l.mode = m;
  l.stop = false;
  l.holding = false;
  l.unseen = false;
  l.armed = false;          /* a hold that began before this request cannot approve it */
  /* A player hammering B4 must read the request first: 1 s before a press counts */
  l.arm_after = (ui_current() == UI_GAME || l.back == UI_GAME) ? HAL_GetTick() + 1000u : HAL_GetTick();
  l.t0 = HAL_GetTick();
  l.seg_drawn = 0xFFu;
  if (l.back_full) ui_go_clean(UI_LINK); else ui_go(UI_LINK, false);
  return true;
}

bool ui_link_ask(const char *head, const char *const lines[LINES])
{
  snprintf(l.head, sizeof(l.head), "%s", head);
  for (int i = 0; i < LINES; i++) snprintf(l.line[i], sizeof(l.line[i]), "%s", lines[i] ? lines[i] : "");
  l.nchoice = 0;
  return show(LM_ASK);
}

static void set_types(const uint8_t *types, uint8_t n)
{
  l.n = n > FILL_ROWS ? FILL_ROWS : n;
  memcpy(l.types, types, l.n);
}

bool ui_link_fill_ask(bool form, const char *site, const char *const *titles, const char *const *users, uint8_t n,
                      const uint8_t *types, uint8_t ntypes, const char *link)
{
  l.form = form;
  snprintf(l.site, sizeof(l.site), "%s", site);
  l.nchoice = n > CHOICES ? CHOICES : n;
  for (uint8_t i = 0; i < l.nchoice; i++) {
    snprintf(l.title[i], sizeof(l.title[i]), "%s", titles[i]);
    snprintf(l.user[i], sizeof(l.user[i]), "%s", users && users[i] ? users[i] : "");
  }
  l.sel = 0;
  set_types(types, ntypes);
  snprintf(l.link, sizeof(l.link), "%s", link ? link : "PLAIN");
  snprintf(l.entry, sizeof(l.entry), "%s", l.title[0]);
  l.done = 0;
  l.typing = -1;
  return show(LM_FILL_ASK);
}

void ui_link_fill_change(uint8_t change)
{
  l.change = change;
}

void ui_link_fill_card(bool card)
{
  l.card = card;
}

uint8_t ui_link_choice(void)
{
  return l.sel;
}

bool ui_link_blocked(const char *looks, const char *site)
{
  snprintf(l.looks, sizeof(l.looks), "%s", looks);
  snprintf(l.site, sizeof(l.site), "%s", site);
  return show(LM_BLOCKED);
}

bool ui_link_no_entry(const char *site, bool profile)
{
  snprintf(l.site, sizeof(l.site), "%s", site);
  l.profile = profile;
  return show(LM_NOENTRY);
}

void ui_link_flow(uint8_t max_steps, uint8_t ttl_s)
{
  l.flow_steps = max_steps;
  l.flow_ttl = ttl_s;
  l.step = l.steps = 0;
}

void ui_link_fill_step(uint8_t step, uint8_t max_steps)
{
  l.step = step;
  l.steps = max_steps;
}

bool ui_link_moved(const char *from, const char *to)
{
  snprintf(l.site, sizeof(l.site), "%s", from);
  snprintf(l.moved_to, sizeof(l.moved_to), "%s", to);
  l.moved_known = link_fill_host_known(to);
  return show(LM_MOVED);
}

bool ui_link_newpw(const char *site, const char *entry)
{
  snprintf(l.site, sizeof(l.site), "%s", site);
  snprintf(l.entry, sizeof(l.entry), "%s", entry);
  l.np_answer = 0;
  return show(LM_NEWPW);
}

void ui_link_newpw_close(const char *m1, const char *m2)
{
  if (l.mode != LM_NEWPW) return;
  ui_link_done(m1, m2, true);
}

int ui_link_newpw_answer(void)
{
  if (l.np_answer != 0) return l.np_answer;
  return (l.active && l.mode == LM_NEWPW && ui_current() == UI_LINK) ? 0 : -2;   /* -2: screen gone (lock) */
}

bool ui_link_pair(const char *sas)
{
  snprintf(l.sas, sizeof(l.sas), "%s", sas);
  return show(LM_PAIR);
}

void ui_link_fill(const char *site, const char *entry, const uint8_t *types, uint8_t n, uint32_t done, int8_t typing)
{
  if (!l.active || ui_current() != UI_LINK) return;
  snprintf(l.site, sizeof(l.site), "%s", site);
  snprintf(l.entry, sizeof(l.entry), "%s", entry);
  set_types(types, n);
  l.done = done;
  l.typing = typing;
  if (l.mode != LM_FILL) l.stop = false;
  l.mode = LM_FILL;
  ui_redraw();
}

bool ui_link_stopped(void)
{
  return l.active && l.mode == LM_FILL && (l.stop || ui_current() != UI_LINK);
}

void ui_link_fill_done(const char *why, uint32_t done, int8_t partial, uint16_t chars_typed, uint16_t chars_total)
{
  bool on_screen = l.active && ui_current() == UI_LINK;
  l.done = done;
  snprintf(l.why, sizeof(l.why), "%s", why);
  l.partial = partial;
  l.chars_typed = chars_typed;
  l.chars_total = chars_total;
  if (!on_screen) {
    l.active = false;
    return;
  }
  l.mode = LM_DONE;
  l.answer = 0;
  l.t0 = HAL_GetTick();
  ui_redraw();
}

int ui_link_answer(void)
{
  if (!l.active) return -1;
  if (l.answer == 0 && ui_current() != UI_LINK) l.answer = -1;   /* locked or left meanwhile */
  return l.answer;
}

void ui_link_words(bool retry)
{
  if (!l.active || ui_current() != UI_LINK) return;
  ui_words_reset();
  l.mode = LM_WORDS;
  l.words = 0;
  l.retry = retry;
  ui_redraw();
}

int ui_link_words_result(uint16_t idx[BACKUP_WORDS])
{
  if (!l.active || ui_current() != UI_LINK || l.mode != LM_WORDS || l.words < 0) return -1;
  if (l.words == 0) return 0;
  ui_words_take(idx);
  l.words = 0;
  return 1;
}

void ui_link_progress(const char *what, uint8_t percent)
{
  if (!l.active || ui_current() != UI_LINK) return;
  l.mode = LM_PROGRESS;
  snprintf(l.what, sizeof(l.what), "%s", what);
  l.percent = percent;
  ui_redraw();
}

/* Screens a notice may replace (nothing is being entered there). */
void ui_link_notice(const char *m1, const char *m2)
{
  ui_vault_mark_dirty();
  ui_screen_t cur = ui_current();
  if (!interruptible(cur) || cur == UI_ENTRY || cur == UI_TOTP) {
    ui_redraw();
    return;
  }
  ui_message("computer", m1, m2, "", vault_key() != NULL ? UI_LIST : cur, 4000);
}

void ui_link_notice_backup(void)
{
  ui_vault_mark_dirty();
  ui_screen_t cur = ui_current();
  if (!interruptible(cur) || cur == UI_ENTRY || cur == UI_TOTP) {
    ui_redraw();
    return;
  }
  ui_screen_t next = vault_key() != NULL ? UI_LIST : cur;
  if (ui_is_geek()) {
    ui_message_still(IVG_VIX_FOXFIRE, "computer", "backup sent", "encrypted", "", next, 30000);   /* Vix's fox-fire: the FULL refresh takes ~20 s */
  } else {
    ui_message("computer", "backup sent", "encrypted", "", next, 4000);
  }
}

static void close_to(ui_screen_t next)
{
  l.active = false;
  l.mode = LM_ASK;
  ui_words_reset();
  ui_go(next, false);
}

void ui_link_done3(const char *m1, const char *m2, const char *m3, bool to_list)
{
  bool on_screen = l.active && ui_current() == UI_LINK;
  if (on_screen && l.mode == LM_DONE) return;          /* the fill-ended screen closes itself */
  l.active = false;
  l.mode = LM_ASK;
  ui_words_reset();
  if (!on_screen) return;
  ui_message("computer", m1, m2, m3, (to_list && vault_key() != NULL) ? UI_LIST : l.back, 4000);
}

void ui_link_done(const char *msg1, const char *msg2, bool to_list)
{
  bool on_screen = l.active && ui_current() == UI_LINK;
  if (on_screen && l.mode == LM_DONE) return;
  l.active = false;
  l.mode = LM_ASK;
  ui_words_reset();
  if (!on_screen) return;
  ui_screen_t next = (to_list && vault_key() != NULL) ? UI_LIST : l.back;
  if (msg1) {
    ui_message("computer", msg1, msg2, "", next, 2500);
  } else {
    ui_go(next, false);
  }
}

/* Countdown: redraw at most once per 5-second segment; close the fill-ended screen. */
void ui_link_tick(void)
{
  if (!l.active || ui_current() != UI_LINK) return;
  uint32_t el = HAL_GetTick() - l.t0;
  if (l.mode == LM_DONE) {
    if (el > DONE_MS) close_to(l.back);
    return;
  }
  if (l.mode != LM_FILL_ASK && l.mode != LM_PAIR) return;
  uint32_t left = el >= ASK_SECONDS * 1000u ? 0u : ASK_SECONDS - el / 1000u;
  uint8_t seg = (uint8_t)((left + 4u) / 5u);
  if (seg != l.seg_drawn && !l.holding) ui_redraw();
}

/* ------------------------------------------------------------------ */
/* Components                                                          */

static const char *word(uint8_t t)
{
  static const char *const login[] = { "", "user name", "e-mail", "password", "current password", "new password",
                                       "2FA code" };
  static const char *const id[] = { "first name", "last name", "name", "street", "city", "postal code", "country",
                                    "phone", "birth date", "ID number" };
  if (t <= FILL_T_TOTP) return login[t];
  if (t >= FILL_T_ID_FIRST && t <= FILL_T_ID_LAST) return id[t - FILL_T_ID_FIRST];
  static const char *const cc[] = { "name", "number", "expiry", "month", "year", "year" };
  if (t >= FILL_T_CC_NAME && t <= FILL_T_CC_EXP_YEAR4) return cc[t - FILL_T_CC_NAME];
  return "?";
}

static bool sensitive(uint8_t t) { return t == FILL_T_ID_FIRST + 8u || t == FILL_T_ID_LAST; }

/* Small label with a dotted leader to the right edge. */
static int label(int y, const char *text)
{
  int x = ui_text(UI_MARGIN, y, text, UF_12, GFX_BLACK);
  if (x + 3 < UI_W - UI_MARGIN) ui_hline_dotted(x + 3, y + 9, UI_W - UI_MARGIN - x - 3);
  return y + 13;
}

/* The end of a long domain is the part an attacker cannot choose (policy rule 5). */
static void fit_end(const char *d, size_t n, char *out, size_t max)
{
  size_t len = strlen(d);
  if (len <= n) snprintf(out, max, "%s", d);
  else snprintf(out, max, "\x05%s", d + len - (n - 1u));
}

/* Framed site name: bold when it fits (15 chars), else the last 20 characters. */
static int site_box(int y, const char *domain)
{
  char s[24];
  gfx_rect(UI_MARGIN - 2, y, UI_W - 2 * UI_MARGIN + 4, 20, GFX_BLACK);
  if (strlen(domain) <= 15u) {
    ui_text_center(y + 3, domain, UF_14B, GFX_BLACK);
  } else {
    fit_end(domain, 20, s, sizeof(s));
    ui_text_center(y + 4, s, UF_12, GFX_BLACK);
  }
  return y + 24;
}

static int bullet(int y, const char *text, bool inverted)
{
  if (inverted) {                         /* sensitive field: inverted row + "!" (red needs a FULL refresh) */
    char s[24];
    gfx_fill_rect(0, y - 1, UI_W, 13, GFX_BLACK);
    snprintf(s, sizeof(s), "! %s", text);
    ui_text(UI_MARGIN + 2, y, s, UF_12, GFX_WHITE);
    ui_text_right(UI_W - UI_MARGIN, y, "!", UF_12, GFX_WHITE);
  } else {
    gfx_fill_rect(UI_MARGIN + 2, y + 5, 3, 3, GFX_BLACK);
    ui_text(UI_MARGIN + 9, y, text, UF_12, GFX_BLACK);
  }
  return y + 12;
}

/* Time left to decide (12 segments of 5 s), or the hold bar while B4 is held. */
static void countdown(const char *what)
{
  int y = UI_BOTTOM - 10;
  uint32_t el = HAL_GetTick() - l.t0;
  uint32_t left = el >= ASK_SECONDS * 1000u ? 0u : ASK_SECONDS - el / 1000u;
  char s[24];
  if (l.holding) {
    snprintf(s, sizeof(s), "holding\x05 %s", what);
    ui_text(UI_MARGIN, y - 12, s, UF_12, GFX_BLACK);
    ui_progress(UI_MARGIN, y, UI_W - 2 * UI_MARGIN, 8, 10, 6);
    return;
  }
  snprintf(s, sizeof(s), l.unseen ? "hold B4 again: %s" : "hold B4: %s", what);
  ui_text(UI_MARGIN, y - 12, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%lus", (unsigned long)left);
  ui_text_right(UI_W - UI_MARGIN, y - 12, s, UF_12, GFX_BLACK);
  l.seg_drawn = (uint8_t)((left + 4u) / 5u);
  ui_progress(UI_MARGIN, y, UI_W - 2 * UI_MARGIN, 8, 12, l.seg_drawn);
}

static void warn_sign(int cx, int y, int size)
{
  for (int i = 0; i < size; i++) {                       /* outlined triangle, 2 px edges */
    int half = i / 2;
    gfx_fill_rect(cx - half - 1, y + i, 2, 1, GFX_BLACK);
    gfx_fill_rect(cx + half, y + i, 2, 1, GFX_BLACK);
  }
  gfx_fill_rect(cx - size / 2 - 1, y + size - 2, size + 2, 2, GFX_BLACK);
  gfx_fill_rect(cx - 1, y + 10, 3, 9, GFX_BLACK);
  gfx_fill_rect(cx - 1, y + 21, 3, 3, GFX_BLACK);
}

static void inverted_box(int y, const char *a, const char *b)
{
  gfx_fill_rect(UI_MARGIN - 2, y, UI_W - 2 * UI_MARGIN + 4, 30, GFX_BLACK);
  ui_text_center(y + 3, a, UF_12, GFX_WHITE);
  ui_text_center(y + 15, b, UF_12, GFX_WHITE);
}

static void keys(const char *b1, const char *b2, const char *b3, const char *b4, bool b4_active)
{
  ui_key_t k[5] = { K0, { b1, UK_NORMAL, -1 }, { b2, UK_NORMAL, -1 }, { b3, UK_NORMAL, -1 },
                    { b4, b4_active ? UK_PRIMARY : UK_NORMAL, -1 } };
  ui_softkeys(k);
}

/* ------------------------------------------------------------------ */
/* Screens                                                             */

/* Card request: the shop host in full (never shortened), the card's title and
 * last 4 digits, what will be typed, and that the owner types the CVV. */
static void render_card_ask(void)
{
  char s[40], lines[4][FILL_WRAP_MAX];
  ui_status_bar("card request", "shop", false);
  ui_text(UI_MARGIN, 20, "shop asks for", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 32, "your card", UF_12, GFX_BLACK);
  int y = label(48, "shop");
  size_t dl = strlen(l.site);
  int n = fill_wrap_domain(l.site, dl, 15, lines, 2), lh = 15;
  ui_font_t font = UF_14B;
  if (n == 0) { n = fill_wrap_domain(l.site, dl, 20, lines, 4); lh = 12; font = UF_12; }
  gfx_rect(2, y, UI_W - 4, n * lh + 6, GFX_BLACK);
  for (int i = 0; i < n; i++) ui_text_center(y + 3 + i * lh, lines[i], font, GFX_BLACK);
  y += n * lh + 6 + 4;
  y = label(y, "card");
  snprintf(s, sizeof(s), "%.15s", l.title[l.sel]);
  ui_text(UI_MARGIN, y, s, UF_16B, GFX_BLACK);
  ui_text(UI_MARGIN, y + 18, l.user[l.sel], UF_14B, GFX_BLACK);   /* "\x01\x01\x01\x01 1234" from link_fill */
  y += 38;
  y = label(y, "will type");
  s[0] = '\0';
  for (uint8_t i = 0; i < l.n; i++) {
    if (l.types[i] == FILL_T_OTHER) continue;
    snprintf(s + strlen(s), sizeof(s) - strlen(s), "%s%s", s[0] ? ", " : "", word(l.types[i]));
  }
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 14, "you type the CVV", UF_12, GFX_BLACK);
  countdown("fill");
  keys("DENY", l.nchoice > 1u ? UI_SYM_DOWN " next" : NULL, l.nchoice > 1u ? UI_SYM_UP " prev" : NULL, "ALLOW",
       l.holding);
}

static void render_fill_ask(void)
{
  int y = UI_TOP + 1;
  if (l.card) {
    render_card_ask();
    return;
  }
  if (l.nchoice > 1u) {                                  /* fill_pick */
    char s[24];
    ui_status_bar("fill request", "pick", false);
    y = label(y, "site");
    y = site_box(y, l.site) + 6;
    snprintf(s, sizeof(s), "%u %s fit,", l.nchoice, l.form ? "profiles" : "entries");
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, "pick one:", UF_12, GFX_BLACK);
    y += 30;
    for (uint8_t i = 0; i < l.nchoice; i++) {
      bool sel = i == l.sel;
      gfx_color_t c = sel ? GFX_WHITE : GFX_BLACK;
      if (sel) gfx_fill_rect(0, y, UI_W, 30, GFX_BLACK);
      snprintf(s, sizeof(s), "%.15s", l.title[i]);
      ui_text(UI_MARGIN, y + 2, s, UF_14B, c);
      snprintf(s, sizeof(s), "%.20s", l.user[i]);
      ui_text(UI_MARGIN, y + 17, s, UF_12, c);
      if (!sel) ui_hline_dotted(UI_MARGIN, y + 30, UI_W - 2 * UI_MARGIN);
      y += 32;
    }
    y += 6;
    snprintf(s, sizeof(s), "%u fields", (unsigned)l.n);
    ui_text(UI_MARGIN, y, "will type", UF_12, GFX_BLACK);
    ui_text_right(UI_W - UI_MARGIN, y, s, UF_12, GFX_BLACK);
    countdown("allow");
    keys("DENY", UI_SYM_DOWN " next", UI_SYM_UP " prev", "ALLOW", l.holding);
    return;
  }
  char s[24];
  ui_status_bar(l.form ? "fill form" : l.flow_steps ? "sign in" : "fill request", l.form ? "id" : "login", false);
  if (l.flow_steps) {                                    /* flow grant: one confirmation for the whole sign-in */
    snprintf(s, sizeof(s), "up to %u pages,", (unsigned)l.flow_steps);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    snprintf(s, sizeof(s), "same site, %u s", (unsigned)l.flow_ttl);
    ui_text(UI_MARGIN, y + 12, s, UF_12, GFX_BLACK);
    y += 30;
  } else if (l.change) {                                 /* change password */
    ui_text(UI_MARGIN, y, "computer asks to", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, l.change == 2u ? "same new password" : "change the password", UF_12, GFX_BLACK);
    if (l.change == 2u) ui_text(UI_MARGIN, y + 24, "one as last time", UF_12, GFX_BLACK);
    y += l.change == 2u ? 42 : 30;
  } else if (!l.form) {
    ui_text(UI_MARGIN, y, "computer asks to", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, "sign you in", UF_12, GFX_BLACK);
    y += 30;
  }
  y = label(y, "site");
  y = site_box(y, l.site) + 4;
  y = label(y, l.form ? "profile" : "entry");
  snprintf(s, sizeof(s), "%.15s", l.title[0]);
  ui_text(UI_MARGIN, y, s, UF_16B, GFX_BLACK);
  y += 22;
  unsigned nf = 0;
  for (uint8_t i = 0; i < l.n; i++) nf += l.types[i] != FILL_T_OTHER;
  snprintf(s, sizeof(s), l.form ? "will type %u fields" : "will type", nf);
  y = label(y, s);
  int limit = l.form ? 206 : 192;                        /* keep room for the link line and the countdown */
  unsigned shown = 0;
  for (uint8_t i = 0; i < l.n; i++) {
    if (l.types[i] == FILL_T_OTHER) continue;
    if (y > limit - 12 && shown + 1u < nf) {
      snprintf(s, sizeof(s), "+ %u more", nf - shown);
      y = bullet(y, s, false);
      break;
    }
    y = bullet(y, word(l.types[i]), sensitive(l.types[i]));
    shown++;
  }
  if (!l.form) {
    y += 6;
    ui_text(UI_MARGIN, y, "link", UF_12, GFX_BLACK);
    ui_text_right(UI_W - UI_MARGIN, y, l.link, UF_12, GFX_BLACK);
  }
  countdown("allow");
  keys("DENY", NULL, NULL, "ALLOW", l.holding);
}

static void render_blocked(void)
{
  ui_status_bar("blocked", "phishing?", false);
  int y = UI_TOP + 5;
  warn_sign(UI_W / 2, y, 30);
  y += 36;
  ui_text_center(y, "BLOCKED", UF_20B, GFX_BLACK);
  y += 26;
  y = label(y, "looks like");
  char s[24];
  snprintf(s, sizeof(s), "%.15s", l.looks[0] ? l.looks : "(high risk)");
  ui_text(UI_MARGIN, y, s, UF_14B, GFX_BLACK);
  y += 20;
  y = label(y, "but the site is");
  y = site_box(y, l.site) + 6;
  inverted_box(y, "nothing was", "typed");
  y += 36;
  ui_text(UI_MARGIN, y, "your entry is for", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "a different site.", UF_12, GFX_BLACK);
  keys(NULL, NULL, NULL, "OK", true);
}

static void render_noentry(void)
{
  ui_status_bar("refused", NULL, false);
  int y = UI_TOP + 9;
  ui_text_center(y, l.profile ? "NO PROFILE" : "NO ENTRY", UF_20B, GFX_BLACK);
  y += 26;
  y = label(y, "for the site");
  y = site_box(y, l.site) + 8;
  inverted_box(y, "nothing was", "typed");
  y += 40;
  static const char *const entry_hint[] = { "an entry fills only", "the site it is for.", "to cover subdomains,",
                                            "put *. before the", "site in its URL." };
  static const char *const profile_hint[] = { "no identity profile", "of this kind on the", "device. add one with",
                                              "the companion tool.", "" };
  const char *const *h = l.profile ? profile_hint : entry_hint;
  for (int i = 0; i < 5; i++, y += 12) ui_text(UI_MARGIN, y, h[i], UF_12, GFX_BLACK);
  keys(NULL, NULL, NULL, "OK", true);
}

static void render_typing(void)
{
  char s[24];
  unsigned nf = 0, step = 0;
  for (uint8_t i = 0; i < l.n; i++) {
    if (l.types[i] == FILL_T_OTHER) continue;
    nf++;
    if ((l.done & (1uL << i)) || l.typing == (int8_t)i) step = nf;
  }
  if (l.steps) snprintf(s, sizeof(s), "step %u/%u", (unsigned)l.step, (unsigned)l.steps);   /* flow step strip */
  else snprintf(s, sizeof(s), "%u/%u", step ? step : 1u, nf);
  ui_status_bar("typing", s, false);
  int y = UI_TOP + 1;
  fit_end(l.site, 20, s, sizeof(s));
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%.15s", l.entry);
  ui_text(UI_MARGIN, y + 12, s, UF_14B, GFX_BLACK);
  y += 36;
  unsigned rows = 0, done = 0;
  for (uint8_t i = 0; i < l.n && rows < 7u; i++) {
    if (l.types[i] == FILL_T_OTHER) continue;
    rows++;
    bool cur = l.typing == (int8_t)i, ok = (l.done & (1uL << i)) != 0u;
    done += ok;
    if (cur) {
      gfx_fill_rect(0, y - 2, UI_W, 16, GFX_BLACK);
      ui_text(UI_MARGIN, y, "[>]", UF_12, GFX_WHITE);
      ui_text(UI_MARGIN + 24, y, word(l.types[i]), UF_12, GFX_WHITE);
      ui_text_right(UI_W - UI_MARGIN, y, "typing", UF_12, GFX_WHITE);
    } else {
      ui_text(UI_MARGIN, y, ok ? "[x]" : "[ ]", UF_12, GFX_BLACK);
      ui_text(UI_MARGIN + 24, y, word(l.types[i]), UF_12, GFX_BLACK);
    }
    y += 18;
  }
  y += 6;
  ui_progress(UI_MARGIN, y, UI_W - 2 * UI_MARGIN, 10, (int)(nf ? nf : 1u), (int)done);
  y += 22;
  static const char *const hint[] = { "keep the window in", "front. if the focus", "moves, typing stops.",
                                      "" };
  for (int i = 0; i < 4 && y < 210; i++, y += 12) ui_text(UI_MARGIN, y, hint[i], UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 222, "values never shown", UF_12, GFX_BLACK);
  keys("STOP", NULL, NULL, NULL, false);
}

static void render_done(void)
{
  char s[40];
  ui_status_bar("fill ended", NULL, false);
  int y = UI_TOP + 3;
  fit_end(l.site, 20, s, sizeof(s));
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%.15s", l.entry);
  ui_text(UI_MARGIN, y + 12, s, UF_14B, GFX_BLACK);
  y += 38;
  bool all = true;
  unsigned typed = 0;
  for (uint8_t i = 0; i < l.n; i++) {
    if (l.types[i] == FILL_T_OTHER) continue;
    if (l.done & (1uL << i)) typed++; else all = false;
  }
  y = label(y, "filled");
  if (!typed) ui_text(UI_MARGIN + 9, y, "-", UF_12, GFX_BLACK), y += 12;
  for (uint8_t i = 0; i < l.n && y < 150; i++) {
    if (l.types[i] != FILL_T_OTHER && (l.done & (1uL << i))) y = bullet(y, word(l.types[i]), false);
  }
  y += 6;
  if (all) {
    static const char *const ok[] = { "all fields typed.", "the fill is closed;", "nothing more will", "be typed." };
    for (int i = 0; i < 4; i++, y += 12) ui_text(UI_MARGIN, y, ok[i], UF_12, GFX_BLACK);
  } else {
    y = label(y, "not typed");
    for (uint8_t i = 0; i < l.n && y < 196; i++) {
      if (l.types[i] == FILL_T_OTHER || (l.done & (1uL << i))) continue;
      if (l.partial == (int8_t)i) snprintf(s, sizeof(s), "%.10s %u/%u ch", word(l.types[i]), l.chars_typed, l.chars_total);
      else snprintf(s, sizeof(s), "%s", word(l.types[i]));
      y = bullet(y, s, false);
    }
    y += 4;
    ui_text(UI_MARGIN, y, l.why, UF_12, GFX_BLACK);
    y += 18;
    ui_text(UI_MARGIN, y, "nothing will be", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, "typed later.", UF_12, GFX_BLACK);
  }
  keys(NULL, NULL, NULL, "OK", true);
}

static void render_moved(void)
{
  ui_status_bar("sign in", "moved", false);
  int y = UI_TOP + 9;
  ui_text_center(y, "SIGN-IN MOVED", UF_14B, GFX_BLACK);
  y += 24;
  y = label(y, "from");
  y = site_box(y, l.site) + 4;
  y = label(y, "to");
  y = site_box(y, l.moved_to) + 8;
  inverted_box(y, "nothing was typed", "here");
  y += 40;
  if (l.moved_known) {
    static const char *const h[] = { "a new confirmation", "is needed for the", "other site." };
    for (int i = 0; i < 3; i++, y += 12) ui_text(UI_MARGIN, y, h[i], UF_12, GFX_BLACK);
  } else {                          /* no entry, nothing will ever be typed there */
    ui_text(UI_MARGIN, y, "no entry for this", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, "site: nothing will", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 24, "be typed there.", UF_12, GFX_BLACK);
  }
  keys(NULL, NULL, NULL, "OK", true);
}

static void render_newpw(void)
{
  ui_status_bar("password", "change", false);
  int y = UI_TOP + 9;
  if (ui_band()) {
    y = UI_BAND_TOP;                                   /* the kernel's band: "SAVE CHANGES TO <entry>" */
  } else {
    ui_text_center(y, "NEW PASSWORD", UF_14B, GFX_BLACK);
    y += 24;
  }
  y = label(y, "site");
  y = site_box(y, l.site) + 4;
  y = label(y, "entry");
  y = site_box(y, l.entry) + 8;
  static const char *const h[] = { "did the site accept", "the new password?", "", "yes: hold B4, it", "becomes the new one.",
                                   "no: B1, the old one", "stays." };
  for (int i = 0; i < 7; i++, y += 12) ui_text(UI_MARGIN, y, h[i], UF_12, GFX_BLACK);
  keys("NO", NULL, NULL, "SAVE", l.holding);
}

static void render_pair(void)
{
  ui_status_bar("pair", "link setup", false);
  int y = ui_band() ? UI_BAND_TOP : UI_TOP + 3;
  ui_text(UI_MARGIN, y, "a computer wants an", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "encrypted link.", UF_12, GFX_BLACK);
  y += 32;
  ui_text(UI_MARGIN, y, "compare the code", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "with its screen:", UF_12, GFX_BLACK);
  y += 30;
  char a[4], b[4];
  snprintf(a, sizeof(a), "%.3s", l.sas);
  snprintf(b, sizeof(b), "%.3s", l.sas + 3);
  gfx_rect(UI_MARGIN - 2, y, UI_W - 2 * UI_MARGIN + 4, 80, GFX_BLACK);
  ui_text_center(y + 6, a, UF_32B, GFX_BLACK);
  ui_text_center(y + 42, b, UF_32B, GFX_BLACK);
  y += 92;
  ui_text(UI_MARGIN, y, "same code:", UF_12, GFX_BLACK);
  ui_text_right(UI_W - UI_MARGIN, y, "hold B4", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 12, "different:", UF_12, GFX_BLACK);
  ui_text_right(UI_W - UI_MARGIN, y + 12, "B1", UF_12, GFX_BLACK);
  countdown("same");
  keys("DIFFERENT", NULL, NULL, "SAME", l.holding);
}

static void render_words(void)
{
  ui_status_bar("computer", "restore", false);
  gfx_rect(4, 18, UI_W - 8, 22, GFX_BLACK);
  ui_text_center(22, "BACKUP WORDS", UF_14B, GFX_BLACK);
  char s[22];
  snprintf(s, sizeof(s), "word %u of %u", ui_words_done() + 1u, BACKUP_WORDS);
  ui_text(UI_MARGIN, 44, s, UF_12, GFX_BLACK);
  ui_progress(UI_W - UI_MARGIN - 42, 45, 42, 9, BACKUP_WORDS, ui_words_done());
  if (l.retry && ui_words_done() == 0u) ui_text(UI_MARGIN, 57, "no match, try again:", UF_12, GFX_BLACK);
  else ui_text(UI_MARGIN, 57, "pick its range:", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K0, K0, K0, K0, K0 };
  ui_words_render(74, k);
  ui_hline_dotted(UI_MARGIN, 212, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 217, "hold B1: back", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 230, "hold B2: cancel", UF_12, GFX_BLACK);
  ui_softkeys(k);
}

static void render_progress(void)
{
  ui_status_bar("computer", "restore", false);
  ui_text_center(90, l.what, UF_14B, GFX_BLACK);
  ui_progress(UI_MARGIN + 8, 116, UI_W - 2 * UI_MARGIN - 16, 12, 20, l.percent / 5);
  ui_text_center(140, "a few seconds", UF_12, GFX_BLACK);
  keys(NULL, NULL, NULL, NULL, false);
}

static void render_ask(void)
{
  ui_status_bar("computer", "request", false);
  if (!ui_band()) {                                    /* armed: the kernel's band names the request */
    gfx_rect(4, 18, UI_W - 8, 26, GFX_BLACK);
    if (ui_text_w(l.head, UF_14B) <= UI_W - 12) {
      ui_text_center(24, l.head, UF_14B, GFX_BLACK);
    } else {                                           /* "UPDATE FIRMWARE?": the bold font is too wide */
      ui_text_center(25, l.head, UF_12, GFX_BLACK);
    }
  }
  for (int i = 0; i < LINES; i++) ui_text(UI_MARGIN, 52 + 14 * i, l.line[i], UF_12, GFX_BLACK);
  ui_hline_dotted(UI_MARGIN, 128, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 136, "asked by the", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 149, "computer. not you?", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 162, "press DENY.", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, 186, "hold B4 (0.7 s)", UF_12, GFX_BLACK);   /* buttons.c long_ms */
  ui_text(UI_MARGIN, 199, "to allow", UF_12, GFX_BLACK);
  keys("DENY", NULL, NULL, "ALLOW", true);
}

void ui_link_render(bool full)
{
  (void)full;
  switch (l.mode) {
    case LM_WORDS:    render_words(); break;
    case LM_PROGRESS: render_progress(); break;
    case LM_FILL_ASK: render_fill_ask(); break;
    case LM_BLOCKED:  render_blocked(); break;
    case LM_NOENTRY:  render_noentry(); break;
    case LM_FILL:     render_typing(); break;
    case LM_DONE:     render_done(); break;
    case LM_PAIR:     render_pair(); break;
    case LM_NEWPW:    render_newpw(); break;
    case LM_MOVED:    render_moved(); break;
    default:          render_ask(); break;
  }
}

/* ------------------------------------------------------------------ */
/* Buttons                                                             */

void ui_link_event(const button_evt_t *e)
{
  if (e->button == 4 && e->type == BTN_EVT_DOWN) {
    if ((int32_t)(HAL_GetTick() - l.arm_after) < 0) return;          /* too early, read it first */
    l.armed = true;                                                  /* this screen's own press */
  }
  if (e->button == 4 && e->type == BTN_EVT_LONG && !l.armed) return; /* hold started before this screen */
  switch (l.mode) {
    case LM_WORDS:
      if (l.words == 0) l.words = (int8_t)ui_words_event(e);
      return;
    case LM_PROGRESS:
      return;
    case LM_BLOCKED: case LM_NOENTRY: case LM_DONE: case LM_MOVED:
      if (e->type == BTN_EVT_SHORT) close_to(l.back);
      return;
    case LM_FILL:
      if (e->type == BTN_EVT_SHORT && e->button == 1) l.stop = true;   /* the link ends the fill */
      return;
    case LM_NEWPW:                                  /* explicit answer only, no timeout */
      if (e->button == 4 && e->type == BTN_EVT_DOWN && !l.holding) { l.holding = true; ui_redraw(); }
      if (e->button == 4 && e->type == BTN_EVT_UP && l.holding && l.np_answer == 0) { l.holding = false; ui_redraw(); }
      if (e->type == BTN_EVT_SHORT && e->button == 1) l.np_answer = -1;
      else if (e->type == BTN_EVT_LONG && e->button == 4) l.np_answer = 1;
      return;
    default:
      break;
  }
  /* LM_ASK, LM_FILL_ASK, LM_PAIR: B1 refuses, hold B4 allows; B2 / B3 pick (B2 next, B3 prev) */
  if (l.mode == LM_FILL_ASK && l.nchoice > 1u && e->type == BTN_EVT_SHORT && (e->button == 2 || e->button == 3)) {
    l.sel = (uint8_t)((l.sel + (e->button == 2 ? 1u : l.nchoice - 1u)) % l.nchoice);
    snprintf(l.entry, sizeof(l.entry), "%s", l.title[l.sel]);
    ui_redraw();
    return;
  }
  if (e->button == 4 && l.mode != LM_ASK) {              /* hold bar while B4 is down */
    if (e->type == BTN_EVT_DOWN && !l.holding) { l.holding = true; ui_redraw(); }
    if (e->type == BTN_EVT_UP && l.holding && l.answer == 0) { l.holding = false; ui_redraw(); }
  }
  if (e->type == BTN_EVT_SHORT && e->button == 1) {
    l.answer = -1;
    ui_go(l.back, false);
    l.active = false;
  } else if (e->type == BTN_EVT_LONG && e->button == 4) {
    uint32_t ks = kconfirm_status();
    if ((ks & 1u) != 0u && (ks & 2u) == 0u) {            /* the kernel did not count this hold yet: one more */
      l.unseen = true;
      l.holding = false;
      ui_redraw();
      return;
    }
    l.answer = 1;            /* the link executes it and calls ui_link_done() / ui_link_fill() */
  }
}
