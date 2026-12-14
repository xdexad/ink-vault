/* Vault screens: entry list, entry details, TOTP, typing confirmation
 * (mockups list / entry / totp / confirm). Only shown while unlocked.
 * Secrets: the password is masked and shown only while B2 is held; after
 * that a FULL refresh removes its ghost. Typing needs a long press (B4). */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "cycles.h"
#include "entries.h"
#include "list_sort.h"
#include "main.h"
#include "otp_entry.h"
#include "rtc_clock.h"
#include "audit.h"
#include "autotype.h"
#include "ui.h"
#include "ui_internal.h"
#include "usb.h"
#include "vault.h"
#include "vlog.h"

#define MAX_LIST    (VLOG_ID_ENTRY_END - 1u)   /* every entry the vault can hold (ids 1..446) */
#define TITLE_LEN   20u
#define ROW_PITCH   15
#define LIST_ROWS   15
#define FIELD_SHOW  20u     /* characters of a value that fit on a line */

#define TYPE_DELAY_MS 3000u /* manual typing starts this long after TYPE (focus the field) */
#define BUILD_SLICE_US 4000u /* one slice of a list rebuild in the main loop (USB and the display keep running) */

static struct {
  bool valid;
  uint32_t seq;
  bool sorted;               /* built in A-Z title order (settings: list order) */
  uint16_t count;
  uint16_t ids[MAX_LIST];
  uint8_t type[MAX_LIST];
  bool totp[MAX_LIST];
  uint32_t exp[MAX_LIST];    /* expiry (unix UTC), 0 = none */
  char last4[MAX_LIST][5];   /* a card's last 4 digits (the only part of the number ever shown) */
  uint8_t badge[MAX_LIST];   /* B2/B4: BADGE_* from the binding (app:openvpn -> vpn, app:ssh* -> ssh) */
  bool pin[MAX_LIST];        /* pinned: at the top of the list, a folded corner on the tag */
  char title[MAX_LIST][TITLE_LEN + 1];
  uint16_t sel, top;
  uint16_t cur;              /* list index of the open entry */
  bool reveal;
  uint8_t note_page, note_pages;   /* the page of a long note shown while SHOW is held */
  uint32_t reveal_t;               /* when SHOW went down or the page last turned */
  uint8_t eat, eat_long;           /* buttons whose gesture hid a secret: their events are dropped to its end */
  uint32_t eat_t;                  /* last eaten event (a stuck mask clears itself) */
  uint32_t otp_slot;         /* last drawn 2-second slot */
  ui_screen_t back;          /* screen to return to from the manual_type screen */
  ui_screen_t entry_back;    /* BACK from an entry / its codes: the list, or the password check */
  autotype_action_t act[AUTOTYPE_MAX_ACTIONS];   /* manual_type: what can be typed */
  uint8_t nact, asel;
  uint32_t count_t0;         /* != 0: typing starts TYPE_DELAY_MS after this tick */
  uint16_t type_id;          /* the entry of the manual_type screen, fixed when it opens */
  char type_title[TITLE_LEN + 1];
  uint8_t count_shown;       /* seconds left last drawn */
  struct {                   /* a list rebuild in slices (build_step), finished before anything reads the list */
    bool on;
    uint32_t gen;            /* entry_gen it started from: a change restarts it */
    uint16_t last_id;        /* the last entry read */
    uint16_t n, pinned;
    uint16_t sel_id, cur_id; /* the selection and the open entry follow their entry */
    uint32_t max_us, last_us, slices;   /* the longest slice, the last whole build, slices of it (console) */
    uint32_t t0;
  } b;
} v;

/* ------------------------------------------------------------------ */
/* Entry cache (titles only; secrets are read on demand)               */

enum { BADGE_NONE = 0, BADGE_VPN, BADGE_SSH };

/* Card: last 4 digits and, without an explicit expiry (tag 13), the card's own expiry = the end of
 * month MM/YY (UTC). */
static void card_info(uint16_t id, uint16_t i)
{
  char num[20], e[8];
  entry_want_t w[2] = { { FIELD_CARD_NUMBER, num, sizeof(num), 0, false }, { FIELD_CARD_EXPIRY, e, sizeof(e), 0, false } };
  bool ok = entry_fields(id, w, 2) == VLOG_OK;
  uint16_t l = w[0].len;
  if (ok && l >= 4u) {
    memcpy(v.last4[i], &num[l - 4u], 4);
    v.last4[i][4] = '\0';
  }
  crypto_wipe(num, sizeof(num));
  if (ok && v.exp[i] == 0u && w[1].len == 5u) {
    rtc_datetime_t dt = { 0 };
    unsigned m = (unsigned)((e[0] - '0') * 10 + (e[1] - '0')), yy = (unsigned)((e[3] - '0') * 10 + (e[4] - '0'));
    if (m >= 1u && m <= 12u) {
      dt.year = (uint16_t)(2000u + yy + (m == 12u ? 1u : 0u));
      dt.month = (uint8_t)(m == 12u ? 1u : m + 1u);
      dt.day = 1;
      v.exp[i] = rtc_datetime_to_unix(&dt) - 1u;               /* last second of the month */
    }
  }
}

/* The badge follows the entry's binding: VPN clients and SSH get their own tag. */
static uint8_t badge_of(char *url, uint16_t len)
{
  url[len] = '\0';
  for (uint16_t i = 0; i < len; i++) if (url[i] >= 'A' && url[i] <= 'Z') url[i] = (char)(url[i] + 32);
  if (strncmp(url, "app:ssh", 7) == 0) return BADGE_SSH;
  if (strcmp(url, "app:openvpn") == 0 || strncmp(url, "app:openvpn:", 12) == 0 ||
      strcmp(url, "app:networkmanager") == 0 || strncmp(url, "app:networkmanager:", 19) == 0 ||
      strcmp(url, "app:wireguard") == 0 || strncmp(url, "app:wireguard:", 14) == 0) return BADGE_VPN;
  return BADGE_NONE;
}

/* A-Z order: titles compared without case, equal titles by entry number (the order they were added). */
/* Pinned entries first; then A-Z by title (case ignored) when ctx is non-NULL, else in the order
 * they were added (id); equal titles by id. */
static int cmp_rows(void *ctx, uint16_t a, uint16_t b)
{
  if (v.pin[a] != v.pin[b]) return v.pin[a] ? -1 : 1;
  int c = ctx ? list_title_cmp(v.title[a], v.title[b]) : 0;
  return c != 0 ? c : (int)v.ids[a] - (int)v.ids[b];
}

static void swap_rows(void *ctx, uint16_t a, uint16_t b)
{
  (void)ctx;
  char t[TITLE_LEN + 1], l4[5];
  uint16_t id = v.ids[a]; v.ids[a] = v.ids[b]; v.ids[b] = id;
  uint8_t ty = v.type[a]; v.type[a] = v.type[b]; v.type[b] = ty;
  bool to = v.totp[a]; v.totp[a] = v.totp[b]; v.totp[b] = to;
  uint32_t ex = v.exp[a]; v.exp[a] = v.exp[b]; v.exp[b] = ex;
  uint8_t bd = v.badge[a]; v.badge[a] = v.badge[b]; v.badge[b] = bd;
  bool pn = v.pin[a]; v.pin[a] = v.pin[b]; v.pin[b] = pn;
  memcpy(t, v.title[a], sizeof(t));
  memcpy(v.title[a], v.title[b], sizeof(t));
  memcpy(v.title[b], t, sizeof(t));
  memcpy(l4, v.last4[a], sizeof(l4));
  memcpy(v.last4[a], v.last4[b], sizeof(l4));
  memcpy(v.last4[b], l4, sizeof(l4));
}

static uint16_t index_of(uint16_t id, uint16_t fallback)
{
  for (uint16_t i = 0; i < v.count; i++) if (v.ids[i] == id) return i;
  return fallback;
}

/* One row of the list: the entry's title, type and the few marks the list shows (one decryption). */
static void build_row(uint16_t id, uint16_t i)
{
  uint8_t type = 0;
  (void)vlog_exists(id, &type, NULL);
  char *t = v.title[i];
  char url[48];
  uint8_t ex[4], pn = 0;
  entry_want_t w[5] = { { FIELD_TITLE, t, TITLE_LEN, 0, false }, { FIELD_URL, url, sizeof(url) - 1u, 0, false },
                        { FIELD_EXPIRES, ex, sizeof(ex), 0, false },
                        { FIELD_TOTP_SECRET, NULL, 0, 0, false },       /* one decryption for all five */
                        { FIELD_PINNED, &pn, 1, 0, false } };
  vlog_result_t fr = entry_fields(id, w, 5);
  if (fr != VLOG_OK || w[0].len == 0u) {
    snprintf(t, TITLE_LEN + 1u, "%s #%u", entry_type_name(type), id);
  } else {
    t[w[0].len] = '\0';
  }
  v.ids[i] = id;
  v.type[i] = type;
  v.totp[i] = fr == VLOG_OK && w[3].len != 0u;     /* the secret itself is never read here */
  v.pin[i] = fr == VLOG_OK && w[4].len == 1u && pn == 1u;
  v.badge[i] = (type == ENTRY_PASSWORD) ? badge_of(url, w[1].len) : (uint8_t)BADGE_NONE;
  uint32_t e = w[2].len == 4u ? (uint32_t)ex[0] | (uint32_t)ex[1] << 8 | (uint32_t)ex[2] << 16 | (uint32_t)ex[3] << 24 : 0u;
  v.exp[i] = (e >= ENTRY_EXPIRES_MIN && e <= ENTRY_EXPIRES_MAX) ? e : 0u;   /* as entry_expires() */
  v.last4[i][0] = '\0';
  if (type == ENTRY_CARD) card_info(id, i);
}

/* Start a rebuild: the list is invalid until build_step() has read every entry and sorted them. */
static void build_begin(uint32_t gen)
{
  /* the selection and the open entry follow their entry through a rebuild or a new order */
  /* (also across ui_vault_mark_dirty(); a lock wipes v, so count is 0 then) */
  if (!v.b.on) {
    v.b.sel_id = (v.sel < v.count) ? v.ids[v.sel] : 0u;
    v.b.cur_id = (v.cur < v.count) ? v.ids[v.cur] : 0u;
  }
  v.valid = false;
  v.b.on = true;
  v.b.gen = gen;
  v.b.last_id = 0;
  v.b.n = v.b.pinned = 0;
  v.b.slices = 0;
  v.b.t0 = HAL_GetTick();
}

/* Read entries for at most budget_us (0: to the end), then sort: true when the list is complete. */
static bool build_step(uint32_t budget_us)
{
  uint32_t per_us = SystemCoreClock / 1000000u, c0 = cycles_now();
  v.b.slices++;
  for (;;) {
    uint16_t id = v.b.n < MAX_LIST ? vlog_next(v.b.last_id) : 0u;
    if (id == 0u) break;
    build_row(id, v.b.n);
    v.b.pinned += v.pin[v.b.n];
    v.b.n++;
    v.b.last_id = id;
    if (budget_us != 0u && (cycles_now() - c0) / per_us >= budget_us) {
      uint32_t us = (cycles_now() - c0) / per_us;
      if (us > v.b.max_us) v.b.max_us = us;
      return false;
    }
  }
  v.count = v.b.n;
  v.sorted = ui_sort_az();
  if (v.sorted || v.b.pinned) list_sort(v.count, cmp_rows, swap_rows, v.sorted ? (void *)&v : NULL);
  v.sel = index_of(v.b.sel_id, v.sel);
  v.cur = index_of(v.b.cur_id, v.cur);
  if (v.sel >= v.count) v.sel = v.count ? (uint16_t)(v.count - 1u) : 0u;
  v.seq = v.b.gen;
  v.valid = true;
  v.b.on = false;
  uint32_t us = (cycles_now() - c0) / per_us;
  if (us > v.b.max_us) v.b.max_us = us;
  v.b.last_us = (HAL_GetTick() - v.b.t0) * 1000u;
  return true;
}

static bool cache_stale(uint32_t gen)
{
  return !v.valid || gen != v.seq || v.sorted != ui_sort_az();   /* a fill's history record does not change it */
}

/* Background part (main loop, ui_vault_tick): a stale list is rebuilt slice by slice. */
static void build_poll(void)
{
  if (vault_key() == NULL) return;
  vlog_stats_t st;
  vlog_get_stats(&st);
  if (v.b.on && v.b.gen != st.entry_gen) build_begin(st.entry_gen);   /* changed meanwhile: from the start */
  if (!v.b.on) {
    if (!cache_stale(st.entry_gen)) return;
    build_begin(st.entry_gen);
  }
  (void)build_step(BUILD_SLICE_US);
}

/* Anything that reads the list: a stale or half-built list is completed now. */
static void ensure_cache(void)
{
  vlog_stats_t st;
  vlog_get_stats(&st);
  if (v.b.on && v.b.gen != st.entry_gen) build_begin(st.entry_gen);
  if (!v.b.on && !cache_stale(st.entry_gen)) return;
  if (!v.b.on) build_begin(st.entry_gen);
  (void)build_step(0u);
}

bool ui_vault_building(void)
{
  if (vault_key() == NULL) return false;  /* a lock wipes v; never hold the display without a key */
  if (v.b.on) return true;
  /* stale but not started yet (ui_tick runs once per millisecond, the display on every loop pass): drawing now
   * would build the whole list in one go from the renderer */
  vlog_stats_t st;
  vlog_get_stats(&st);
  return cache_stale(st.entry_gen);
}

void ui_vault_build_stats(uint32_t *max_slice_us, uint32_t *last_build_us, uint32_t *slices, uint16_t *count)
{
  *max_slice_us = v.b.max_us;
  *last_build_us = v.b.last_us;
  *slices = v.b.slices;
  *count = v.count;
  v.b.max_us = 0;
}

void ui_vault_on_unlock(void)
{
  v.valid = false;
  v.b.on = false;
  v.sel = v.top = v.cur = v.count = 0;
  vlog_stats_t st;
  vlog_get_stats(&st);
  build_begin(st.entry_gen);   /* built in slices from the main loop; the first screen waits for it */
}

void ui_vault_on_lock(void)
{
  crypto_wipe(&v, sizeof(v));
}

void ui_vault_hide_secrets(void)
{
  v.reveal = false;
}

bool ui_vault_qr(uint16_t id)
{
  char url[200];
  uint16_t len = 0;
  if (entry_field(id, FIELD_URL, url, sizeof(url) - 1u, &len) != VLOG_OK || len == 0u) return false;
  url[len] = '\0';
  ensure_cache();
  for (uint16_t i = 0; i < v.count; i++) if (v.ids[i] == id) v.sel = v.cur = i;
  bool ok = ui_qr_site(url, UI_ENTRY);
  crypto_wipe(url, sizeof(url));
  return ok;
}

void ui_vault_mark_dirty(void)
{
  if (v.b.on) {                          /* half built: again from the first entry */
    vlog_stats_t st;
    vlog_get_stats(&st);
    build_begin(st.entry_gen);
  }
  v.valid = false;
}

void ui_vault_open_entry_from(uint16_t id, ui_screen_t back)
{
  ensure_cache();
  v.entry_back = back;
  for (uint16_t i = 0; i < v.count; i++) {
    if (v.ids[i] == id) {
      v.sel = v.cur = i;
      v.reveal = false;
      ui_go_clean(v.type[i] == ENTRY_TOTP ? UI_TOTP : UI_ENTRY);
      return;
    }
  }
  ui_go_clean(back);
}

void ui_vault_open_entry(uint16_t id)
{
  ui_vault_open_entry_from(id, UI_LIST);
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
    ui_message("totp", "no TOTP entries", "add one in the", "desktop app.", UI_LIST, 0);
    return;
  }
  v.cur = (uint16_t)i;
  v.otp_slot = 0;
  v.entry_back = UI_LIST;
  ui_go(UI_TOTP, false);
}

static const char *tag(uint8_t type)
{
  switch (type) {
    case ENTRY_PASSWORD: return "pw";
    case ENTRY_TOTP:     return "otp";
    case ENTRY_NOTE:     return "nt";
    case ENTRY_KEY:      return "key";
    case ENTRY_IDENTITY: return "id";
    case ENTRY_CARD:     return "card";
    case ENTRY_PASSKEY:  return "fido";
    default:             return "?";
  }
}

/* The tag in the list box and the entry status bar: the binding's badge first (vpn / ssh). */
static const char *entry_tag(uint16_t i)
{
  if (v.badge[i] == BADGE_VPN) return "vpn";
  if (v.badge[i] == BADGE_SSH) return "ssh";
  return v.totp[i] && v.type[i] != ENTRY_TOTP ? "pw" : tag(v.type[i]);
}

/* Expiry marker: 0 none, 1 plain "12d", 2 inverted box "!5d" / "!5h" / "!". Nothing while the
 * clock is not valid. always: the entry view shows far dates too ("45d"). */
enum { MARK_NONE = 0, MARK_PLAIN, MARK_BOX };

static int expiry_marker(uint32_t exp, bool always, char out[8])
{
  bool valid;
  uint32_t now = ui_now_unix(&valid);
  out[0] = '\0';
  if (exp == 0u || !valid) return MARK_NONE;
  if (exp <= now) { snprintf(out, 8, "!"); return MARK_BOX; }
  uint32_t secs = exp - now;
  if (secs < 86400u) { snprintf(out, 8, "!%luh", (unsigned long)((secs + 3599u) / 3600u)); return MARK_BOX; }
  uint32_t d = (secs + 86399u) / 86400u;
  if (d < (uint32_t)ENTRY_EXPIRY_SOON_DAYS) { snprintf(out, 8, "!%lud", (unsigned long)d); return MARK_BOX; }
  if (d > 30u && !always) return MARK_NONE;
  snprintf(out, 8, "%lud", (unsigned long)(d > 9999u ? 9999u : d));
  return MARK_PLAIN;
}

/* Draws the marker with its right edge at x_right; returns its left x (x_right + 1 if none). */
static int draw_marker(int kind, const char *m, int x_right, int y, bool sel)
{
  int w = ui_text_w(m, UF_12);
  if (kind == MARK_PLAIN) {
    ui_text(x_right + 1 - w, y, m, UF_12, sel ? GFX_WHITE : GFX_BLACK);
    return x_right + 1 - w;
  }
  if (kind == MARK_BOX) {
    int bw = w + 4 > 21 ? w + 4 : 21, x = x_right + 1 - bw;
    gfx_fill_rect(x, y, bw, 12, sel ? GFX_WHITE : GFX_BLACK);
    ui_text(x + (bw - w) / 2, y, m, UF_12, sel ? GFX_BLACK : GFX_WHITE);
    return x;
  }
  return x_right + 1;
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
  uint8_t cpu, ram;
  if (ui_host_numbers(&cpu, &ram)) {
    /* "c24 r67" — 7 characters fit next to the agent mark (8 at most); 100 shows as 99, unknown as "--";
     * the entry count gives way while the numbers are shown */
    char c[4], r[4];
    if (cpu <= 100u) snprintf(c, sizeof(c), "%u", cpu > 99u ? 99u : cpu); else snprintf(c, sizeof(c), "--");
    if (ram <= 100u) snprintf(r, sizeof(r), "%u", ram > 99u ? 99u : ram); else snprintf(r, sizeof(r), "--");
    snprintf(s, sizeof(s), "c%s r%s", c, r);
  } else {
    snprintf(s, sizeof(s), "%u", v.count);
  }
  ui_status_bar("~/vault", s, ui_is_geek());

  if (v.count == 0u) {
    ui_text_center(60, "no entries yet", UF_14B, GFX_BLACK);
    ui_text_center(84, "add them in the", UF_12, GFX_BLACK);
    ui_text_center(97, "desktop app.", UF_12, GFX_BLACK);
  }
  if (v.sel < v.top) v.top = v.sel;
  if (v.sel >= v.top + LIST_ROWS) v.top = (uint16_t)(v.sel - LIST_ROWS + 1u);

  for (int r = 0; r < LIST_ROWS && v.top + r < v.count; r++) {
    int i = v.top + r, y = UI_TOP + 1 + r * ROW_PITCH;
    bool sel = (i == v.sel);
    if (sel) gfx_fill_rect(2, y - 1, 120, ROW_PITCH - 1, GFX_BLACK);
    gfx_color_t box = sel ? GFX_WHITE : GFX_BLACK, txt = sel ? GFX_BLACK : GFX_WHITE;
    gfx_fill_rect(3, y, 27, 12, box);                  /* one 27 px column (also "card") */
    const char *tg = entry_tag((uint16_t)i);
    ui_text(3 + (27 - ui_text_w(tg, UF_12)) / 2, y, tg, UF_12, txt);
    if (v.pin[i]) {                                    /* pinned: a folded top-right corner */
      for (int d = 0; d < 5; d++) gfx_fill_rect(29 - d, y + d, d + 1, 1, sel ? GFX_BLACK : GFX_WHITE);
    }
    char t[TITLE_LEN + 1], m[8];
    int mk = expiry_marker(v.exp[i], false, m);
    if (v.type[i] == ENTRY_CARD && mk != MARK_BOX && v.last4[i][0]) {   /* "•1111" unless boxed */
      snprintf(m, sizeof(m), "\x01%s", v.last4[i]);
      mk = MARK_PLAIN;
    }
    int mx = draw_marker(mk, m, 121, y, sel);
    unsigned maxc = mk == MARK_NONE ? 15u : (unsigned)((mx - 3 - 34) / 6);
    snprintf(t, sizeof(t), "%.15s", v.title[i]);
    if (strlen(t) > maxc && maxc > 0u) {
      t[maxc - 1u] = '\x05';                     /* ellipsis */
      t[maxc] = '\0';
    }
    ui_text(34, y, t, UF_12, sel ? GFX_WHITE : GFX_BLACK);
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

/* Identity profile: who and where (birth date / ID number are not shown). */
static void render_identity(void)
{
  char s[64], a[32], b[32];
  uint16_t id = v.ids[v.cur];
  uint8_t kind = 0;
  uint16_t l = 0;
  (void)entry_field(id, FIELD_ID_PROFILE, &kind, 1, &l);
  ui_status_bar("~/vault/", kind == 2u ? "work" : "personal", false);
  snprintf(s, sizeof(s), "%.15s", v.title[v.cur]);
  ui_text(UI_MARGIN, 20, s, UF_16B, GFX_BLACK);
  static const struct { entry_field_t f; const char *label; } rows[] = {
    { FIELD_ID_STREET, "street" }, { FIELD_ID_CITY, "city" }, { FIELD_ID_POSTAL, "postal code" },
    { FIELD_ID_COUNTRY, "country" }, { FIELD_ID_PHONE, "phone" }, { FIELD_ID_EMAIL, "e-mail" },
  };
  int y = 42;
  field_str(id, FIELD_ID_GIVEN, a, sizeof(a));
  field_str(id, FIELD_ID_FAMILY, b, sizeof(b));
  if (a[0] || b[0]) {
    y = ui_field(y, "name");
    snprintf(s, sizeof(s), "%s%s%s", a, a[0] && b[0] ? " " : "", b);
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  for (size_t i = 0; i < sizeof(rows) / sizeof(rows[0]) && y < 200; i++) {
    field_str(id, rows[i].f, s, sizeof(s));
    if (!s[0]) continue;
    y = ui_field(y, rows[i].label);
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  ui_key_t k[5] = { K_NONE, { "BACK", UK_NORMAL, -1 }, K_NONE, K_NONE, { "TYPE", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

/* Payment card: never more than the last 4 digits; no SHOW, no manual TYPE. */
static void render_card(void)
{
  char s[40], m[8];
  uint16_t id = v.ids[v.cur];
  ui_status_bar("~/vault/", "card", false);
  snprintf(s, sizeof(s), "%.15s", v.title[v.cur]);
  ui_text(UI_MARGIN, 20, s, UF_16B, GFX_BLACK);
  int y = 42;
  field_str(id, FIELD_CARD_HOLDER, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "holder");
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  y = ui_field(y, "number");
  snprintf(s, sizeof(s), "\x01\x01\x01\x01 \x01\x01\x01\x01 \x01\x01\x01\x01 %s", v.last4[v.cur]);
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  y += 16;
  field_str(id, FIELD_CARD_EXPIRY, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "expires");
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    int mk = expiry_marker(v.exp[v.cur], true, m);
    (void)draw_marker(mk, m, 123, y, false);
    y += 16;
  }
  y = ui_field(y, "security code (CVV)");
  ui_text(UI_MARGIN, y, "not stored", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "you type it", UF_12, GFX_BLACK);
  y += 29;
  y = ui_field(y, "use");
  ui_text(UI_MARGIN, y, "any shop, asks", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "every time", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, { "BACK", UK_NORMAL, -1 }, K_NONE, K_NONE, K_NONE };
  ui_softkeys(k);
}

/* Passkey (FIDO2, fido_auth.c): site and user; the key itself exists only inside the chip. */
static void render_passkey(void)
{
  char s[64];
  uint16_t id = v.ids[v.cur];
  ui_status_bar("~/vault/", "fido", false);
  snprintf(s, sizeof(s), "%.15s", v.title[v.cur]);
  ui_text(UI_MARGIN, 20, s, UF_16B, GFX_BLACK);
  int y = 42;
  field_str(id, FIELD_USER, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "user");
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  field_str(id, FIELD_FIDO_RP, s, sizeof(s));
  y = ui_field(y, "site");
  fit(s);
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  y += 16;
  y = ui_field(y, "passkey");
  ui_text(UI_MARGIN, y, "signs on this", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "device only, B4", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 26, "hold each time", UF_12, GFX_BLACK);
  ui_key_t k[5] = { K_NONE, { "BACK", UK_NORMAL, -1 }, K_NONE, K_NONE, K_NONE };
  ui_softkeys(k);
}

/* Hold BACK on an entry: pin it to the top of the list, or unpin it. Writes the entry record
 * (field FIELD_PINNED); nothing secret is read. */
static void toggle_pin(void)
{
  uint16_t id = v.ids[v.cur];
  if (v.type[v.cur] == ENTRY_KEY) {                     /* key records are the kernel's own: never changed here */
    ui_message("pin", "a key cannot be", "pinned", "", UI_ENTRY, 1500);
    return;
  }
  uint8_t one = 1u;          /* in RAM: the kernel refuses field data anywhere else (a fault) */
  bool on = !v.pin[v.cur];
  entry_field_desc_t f = { FIELD_PINNED, on ? 1u : 0u, on ? &one : NULL };
  vlog_result_t r = entry_update(&id, 0u, &f, 1u);
  if (r != VLOG_OK) {
    ui_message("pin", "not saved:", vlog_result_name(r), "", UI_ENTRY, 0);
    return;
  }
  ensure_cache();          /* the entry changed: rebuilt and re-sorted, cur / sel follow the entry by id */
  ui_message("pin", on ? "pinned: at the" : "unpinned", on ? "top of the list" : "", "", UI_ENTRY, 1500);
}

#define NOTE_PAGE_MS 4000u   /* a note longer than the screen turns a page this often while SHOW is held */

/* Next line of a note, wrapped at FIELD_SHOW characters and at line breaks; bytes outside
 * printable ASCII show as '?'. Advances *o. */
static void note_line(const char *n, uint16_t len, uint16_t *o, char line[FIELD_SHOW + 1u])
{
  uint16_t k = 0;
  while (*o < len && k < FIELD_SHOW && n[*o] != '\n') {
    char c = n[(*o)++];
    line[k++] = (c >= 0x20 && c < 0x7F) ? c : (c == '\t' ? ' ' : '?');
  }
  if (*o < len && n[*o] == '\n') (*o)++;                          /* the break itself */
  else if (*o < len && k == FIELD_SHOW && n[*o] == ' ') (*o)++;   /* a space at the wrap */
  line[k] = '\0';
}

/* The note from y down to y_max, page v.note_page of it; sets v.note_pages (pages of the lines
 * that fit). Returns the y below the text. Called only while SHOW is held. */
static int draw_note(const char *n, uint16_t len, int y, int y_max)
{
  char line[FIELD_SHOW + 1u];
  int per = y_max - y >= 12 ? (y_max - y - 12) / 13 + 1 : 1, total = 0;
  for (uint16_t o = 0; o < len; total++) note_line(n, len, &o, line);
  v.note_pages = (uint8_t)(total > per ? (total + per - 1) / per : 1);
  if (v.note_page >= v.note_pages) v.note_page = 0;
  uint16_t o = 0;
  for (int i = 0; i < v.note_page * per && o < len; i++) note_line(n, len, &o, line);
  for (int i = 0; i < per && o < len; i++) {
    note_line(n, len, &o, line);
    ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
    y += 13;
  }
  crypto_wipe(line, sizeof(line));
  return y;
}

/* " 3 d ago " style age of the password on its label line (nothing when the date or the clock is
 * unknown). The date is public: FIELD_CHANGED, stamped by the device when the password changes. */
static void password_age(uint16_t id, int y_label)
{
  uint8_t b[4];
  uint16_t l = 0;
  bool valid = false;
  uint32_t now = ui_now_unix(&valid);
  if (!valid || entry_field(id, FIELD_CHANGED, b, sizeof(b), &l) != VLOG_OK || l != 4u) return;
  uint32_t t = (uint32_t)b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 | (uint32_t)b[3] << 24;
  if (t < ENTRY_EXPIRES_MIN || t > now) return;
  uint32_t d = (now - t) / 86400u;
  char s[20];
  if (d == 0u) snprintf(s, sizeof(s), " today ");
  else if (d < 60u) snprintf(s, sizeof(s), " %lu d ago ", (unsigned long)d);
  else if (d < 730u) snprintf(s, sizeof(s), " %lu mo ago ", (unsigned long)(d / 30u));
  else snprintf(s, sizeof(s), " %lu y ago ", (unsigned long)(d / 365u));
  int w = ui_text_w(s, UF_12);
  gfx_fill_rect(UI_W - UI_MARGIN - w, y_label, w, 12, GFX_WHITE);
  ui_text_right(UI_W - UI_MARGIN, y_label, s, UF_12, GFX_BLACK);
}

static void render_entry(void)
{
  char s[64];
  uint16_t id = v.ids[v.cur];
  if (v.type[v.cur] == ENTRY_IDENTITY) {
    render_identity();
    return;
  }
  if (v.type[v.cur] == ENTRY_CARD) {
    render_card();
    return;
  }
  if (v.type[v.cur] == ENTRY_PASSKEY) {
    render_passkey();
    return;
  }
  ui_status_bar("~/vault/", entry_tag(v.cur), false);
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
    int y_label = y;
    y = ui_field(y, "password");
    password_age(id, y_label);               /* " 3 d ago" on the label line */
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
  uint32_t tags = 0;                         /* change-password state and whether there is a note, never the values */
  (void)entry_summary(id, &tags, NULL, 0, NULL);
  bool note = (tags & (1uL << FIELD_NOTES)) != 0u;
  if (tags & ((1uL << FIELD_PW_NEW) | (1uL << FIELD_PW_OLD))) {
    ui_text(UI_MARGIN, y - 2, (tags & (1uL << FIELD_PW_NEW)) ? "new password pending" : "old password kept", UF_12,
            GFX_BLACK);
    y += 14;
  }
  field_str(id, FIELD_URL, s, sizeof(s));
  if (s[0]) {
    y = ui_field(y, "url");
    fit(s);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    y += 16;
  }
  if (v.exp[v.cur] != 0u) {                         /* expiry */
    static const char *const mo[12] = { "jan", "feb", "mar", "apr", "may", "jun",
                                        "jul", "aug", "sep", "oct", "nov", "dec" };
    rtc_datetime_t dt;
    char m[8];
    rtc_unix_to_datetime(v.exp[v.cur], &dt);        /* UTC date: the app stores midnight UTC */
    y = ui_field(y, "expires");
    snprintf(s, sizeof(s), "%u %s %u", dt.day, mo[(dt.month - 1u) % 12u], dt.year);
    ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    int mk = expiry_marker(v.exp[v.cur], true, m);
    (void)draw_marker(mk, m, 123, y, false);
    bool valid;
    uint32_t now = ui_now_unix(&valid);
    if (!valid) {
      y += 13;
      ui_text(UI_MARGIN, y, "clock not set", UF_12, GFX_BLACK);
    } else if (v.exp[v.cur] <= now) {
      uint32_t ago = (now - v.exp[v.cur]) / 86400u;
      y += 13;
      if (ago == 0u) snprintf(s, sizeof(s), "expired today");
      else snprintf(s, sizeof(s), "expired %lu day%s ago", (unsigned long)ago, ago == 1u ? "" : "s");
      ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
    }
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
  if (note) {
    int y_label = y;
    y = ui_field(y, "note");
    if (v.reveal) {                                 /* the note while SHOW is held; the typing hint gives way */
      static char nt[ENTRY_NOTES_MAX + 1u];         /* long notes (a key file) page on their own */
      uint16_t nl = 0;
      if (entry_field(id, FIELD_NOTES, nt, sizeof(nt) - 1u, &nl) != VLOG_OK) nl = 0;
      y = draw_note(nt, nl, y, 244);
      crypto_wipe(nt, sizeof(nt));
      if (v.note_pages > 1u) {                      /* "1/2" on the label line; pages turn on their own */
        snprintf(s, sizeof(s), " %u/%u ", (unsigned)v.note_page + 1u, (unsigned)v.note_pages);
        int w = ui_text_w(s, UF_12);
        gfx_fill_rect(UI_W - UI_MARGIN - w, y_label, w, 12, GFX_WHITE);
        ui_text_right(UI_W - UI_MARGIN, y_label, s, UF_12, GFX_BLACK);
      }
    } else {
      ui_text(UI_MARGIN, y, "hold SHOW to read", UF_12, GFX_BLACK);
      y += 16;
    }
  }
  if (!(note && v.reveal) && y <= 212) {
    y = ui_field(y, "type");
    ui_text(UI_MARGIN, y, "user Tab pass Enter", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 16, "keyboard: US layout", UF_12, GFX_BLACK);
  }

  ui_key_t k[5] = { K_NONE, { "BACK", UK_NORMAL, -1 }, { "SHOW", v.reveal ? UK_PRIMARY : UK_NORMAL, -1 },
                    { "OTP", UK_NORMAL, -1 }, { "TYPE", UK_NORMAL, -1 } };
  if (!v.totp[v.cur]) {
    field_str(id, FIELD_URL, s, sizeof(s));        /* B3 shows the site as a QR code */
    k[3] = (strncmp(s, "https://", 8) == 0 || strncmp(s, "http://", 7) == 0) ? (ui_key_t){ "QR", UK_NORMAL, -1 }
                                                                             : K_NONE;
  }
  if (plen == 0u && !note) k[2] = K_NONE;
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

/* manual_type: pick what to type, focus the field on the computer,
 * press TYPE; typing starts TYPE_DELAY_MS later (B3 cancels). */
static void render_confirm(void)
{
  char s[40];
  uint16_t id = v.type_id;               /* the entry this screen types (fixed when it opened) */
  uint8_t type = 0;
  (void)vlog_exists(id, &type, NULL);
  ui_status_bar("typing", "manual", false);
  snprintf(s, sizeof(s), "%.15s", v.type_title);
  ui_text(UI_MARGIN, 20, s, UF_16B, GFX_BLACK);
  char u[32];
  field_str(id, type == ENTRY_IDENTITY ? FIELD_ID_EMAIL : FIELD_USER, u, sizeof(u));
  fit(u);
  ui_text(UI_MARGIN, 38, u, UF_12, GFX_BLACK);
  ui_hline_dotted(UI_MARGIN, 53, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, 57, "type:", UF_12, GFX_BLACK);
  int y = 71;
  uint8_t first = v.asel >= 7u ? (uint8_t)(v.asel - 6u) : 0u;      /* 7 rows visible */
  for (uint8_t i = first; i < v.nact && y < 71 + 7 * 14; i++, y += 14) {
    bool sel = i == v.asel;
    if (sel) gfx_fill_rect(2, y - 1, UI_W - 4, 13, GFX_BLACK);
    snprintf(s, sizeof(s), "%s %s", sel ? ">" : " ", autotype_label(&v.act[i]));
    ui_text(UI_MARGIN, y, s, UF_12, sel ? GFX_WHITE : GFX_BLACK);
  }
  if (v.nact == 0u) ui_text(UI_MARGIN, 71, "  nothing to type", UF_12, GFX_BLACK);
  ui_hline_dotted(UI_MARGIN, 172, UI_W - 2 * UI_MARGIN);
  if (v.count_t0) {
    uint32_t el = HAL_GetTick() - v.count_t0;
    unsigned left = el >= TYPE_DELAY_MS ? 0u : (unsigned)((TYPE_DELAY_MS - el + 999u) / 1000u);
    snprintf(s, sizeof(s), "typing in %u s", left);
    ui_text_center(182, s, UF_14B, GFX_BLACK);
    ui_text(UI_MARGIN, 204, "keep the focus on", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, 217, "the field. B3: stop", UF_12, GFX_BLACK);
  } else {
    ui_text(UI_MARGIN, 177, "focus the field on", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, 190, "the computer, then", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, 203, "press TYPE: typing", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, 216, "starts after 3 s.", UF_12, GFX_BLACK);
    if (!usb_is_configured()) ui_text(UI_MARGIN, 229, "USB: no host!", UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, { UI_SYM_UP " up", UK_NORMAL, -1 }, { UI_SYM_DOWN " down", UK_NORMAL, -1 },
                    { v.count_t0 ? "STOP" : "BACK", UK_NORMAL, -1 }, { "TYPE", UK_PRIMARY, -1 } };
  if (v.count_t0 || v.nact == 0u) { k[1] = K_NONE; k[2] = K_NONE; k[4] = K_NONE; }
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
  static char out[AUTOTYPE_TEXT_MAX + 1u];
  size_t n = 0;
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  v.count_t0 = 0;
  /* The entry confirmed on this screen, by the id taken then: a list rebuild meanwhile (in slices, from the
   * main loop) may move or half-write the rows, and a deleted entry no longer reads (nothing is typed). */
  uint16_t id = v.type_id;
  if (!usb_is_configured()) {
    ui_message("typing", "no computer", "connect the USB", "cable (CN13)", v.back, 0);
    return;
  }
  if (v.asel >= v.nact || !autotype_text(id, &v.act[v.asel], t, valid, out, sizeof(out), &n)) {
    ui_message("typing", "nothing typed", v.asel < v.nact && v.act[v.asel].kind == AT_CODE && !valid ? "clock not set" : "",
               "", v.back, 0);
    return;
  }
  size_t q = usb_kbd_type(out, n);
  crypto_wipe(out, sizeof(out));
  if (q != n) {
    usb_kbd_abort();
    ui_message("typing", "typing failed", "nothing typed", "", v.back, 0);
  } else {
    /* audit: typed from the device menu, no computer request (no domain, no field values) */
    audit_add(AUDIT_MANUAL, 0, 0, "", v.type_title, NULL, 0, 0, 0, autotype_label(&v.act[v.asel]));
    ui_message_anim(IVG_ANIM_TYPING2, "typing", "typing...", "keep the focus", "on the field", v.back, 3500);
  }
}

/* Open manual_type for the current entry; prefer an action of this kind. */
static void open_manual(ui_screen_t back, uint8_t prefer)
{
  v.type_id = v.ids[v.cur];              /* this screen's entry, by id: list rows may move before typing */
  memcpy(v.type_title, v.title[v.cur], sizeof(v.type_title));
  v.nact = autotype_actions(v.type_id, v.act, AUTOTYPE_MAX_ACTIONS);
  v.asel = 0;
  for (uint8_t i = 0; i < v.nact; i++) {
    if (v.act[i].kind == prefer) { v.asel = i; break; }
  }
  v.count_t0 = 0;
  v.back = back;
  ui_go(UI_CONFIRM, false);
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

/* Initial of a row for the letter jump: ASCII letters folded to lower case. */
static unsigned initial(uint16_t i)
{
  unsigned c = (unsigned char)v.title[i][0];
  return (c >= 'A' && c <= 'Z') ? c + 32u : c;
}

/* Hold B3 on the list: to the first row whose initial is the next one in A-Z order after the selected
 * row's (wrapping to the smallest). In A-Z order that is the next letter group. */
static void jump_letter(void)
{
  if (v.count < 2u) return;
  unsigned c0 = initial(v.sel), next = 0x100u, lowest = 0x100u;
  for (uint16_t i = 0; i < v.count; i++) {
    unsigned c = initial(i);
    if (c < lowest) lowest = c;
    if (c > c0 && c < next) next = c;
  }
  if (next == 0x100u) next = lowest;
  /* the first such row below the pinned ones (the pinned rows at the top keep their own order) */
  for (uint16_t k = 0; k < 2u * v.count; k++) {
    uint16_t i = (uint16_t)(k % v.count);
    if (initial(i) == next && (k >= v.count || !v.pin[i])) {
      v.sel = i;
      if (v.sel < v.top || v.sel >= v.top + LIST_ROWS) v.top = v.sel;   /* the group starts at the top */
      ui_redraw();
      return;
    }
  }
}

uint16_t ui_vault_list(uint16_t *ids, uint16_t max)
{
  ensure_cache();
  uint16_t n = v.count < max ? v.count : max;
  for (uint16_t i = 0; i < n; i++) ids[i] = v.ids[i];
  return v.count;
}

const char *ui_vault_list_title(uint16_t i)
{
  return i < v.count ? v.title[i] : "";
}

bool ui_vault_list_pinned(uint16_t i)
{
  return i < v.count && v.pin[i];
}

uint16_t ui_vault_list_sel(void)
{
  return v.sel;
}

static ui_screen_t entry_back(void)
{
  return v.entry_back == UI_PWCHECK ? UI_PWCHECK : UI_LIST;
}

void ui_vault_event(ui_screen_t s, const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_LONG || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (v.b.on) ensure_cache();            /* a button during a rebuild: finish it first (rows are half written) */
  switch (s) {
    case UI_LIST: {
      /* holding B1 / B2: one row per repeat, a page per repeat after 2 s (446 entries) */
      static uint8_t reps;
      if (e->type == BTN_EVT_DOWN) reps = 0;
      if (e->type == BTN_EVT_REPEAT && reps < 255u) reps++;
      int d = (e->type == BTN_EVT_REPEAT && reps > 8u) ? LIST_ROWS : 1;
      if (step && e->button == 1) move_sel(-d);
      if (step && e->button == 2) move_sel(+d);
      if (shortp && e->button == 3) ui_menu_open();
      if (e->type == BTN_EVT_LONG && e->button == 3) jump_letter();   /* hold MENU: next initial */
      if (shortp && e->button == 4 && v.count) {
        v.cur = v.sel;
        v.reveal = false;
        v.entry_back = UI_LIST;
        if (v.type[v.cur] == ENTRY_TOTP) {
          v.otp_slot = 0;
          ui_go(UI_TOTP, false);
        } else {
          ui_go(UI_ENTRY, false);
        }
      }
      break;
    }

    case UI_ENTRY: {
      uint8_t bit = (e->button >= 1u && e->button <= 4u) ? (uint8_t)(1u << (e->button - 1u)) : 0u;
      if (bit && (v.eat & bit)) {                      /* the rest of a gesture that hid a secret: drop it */
        v.eat_t = HAL_GetTick();
        if (e->type == BTN_EVT_LONG || e->type == BTN_EVT_REPEAT) v.eat_long |= bit;
        if (e->type == BTN_EVT_SHORT || e->type == BTN_EVT_DOUBLE ||
            (e->type == BTN_EVT_UP && (v.eat_long & bit))) {
          v.eat &= (uint8_t)~bit;
          v.eat_long &= (uint8_t)~bit;
        }
        break;
      }
      if (v.reveal && e->button != 2) {                /* another key while a secret is shown: hide it, nothing else */
        v.reveal = false;
        v.eat |= (uint8_t)(bit | 0x2u);                /* that key's gesture and SHOW's own, to their ends */
        v.eat_long = 0x2u;                             /* SHOW was held: its gesture ends with its release */
        v.eat_t = HAL_GetTick();
        ui_go_clean(UI_ENTRY);
        break;
      }
      if (e->type == BTN_EVT_LONG && e->button == 1) { toggle_pin(); break; }   /* hold BACK: pin / unpin */
      if (v.type[v.cur] == ENTRY_CARD || v.type[v.cur] == ENTRY_PASSKEY) {   /* card, passkey: BACK only */
        if (shortp && e->button == 1) ui_go(entry_back(), false);
        break;
      }
      if (e->button == 2 && e->type == BTN_EVT_DOWN) {
        v.reveal = true;
        v.note_page = 0;
        v.note_pages = 1;
        v.reveal_t = HAL_GetTick();
        ui_redraw();
      }
      if (e->button == 2 && e->type == BTN_EVT_UP && v.reveal) {
        v.reveal = false;
        ui_go_clean(UI_ENTRY);          /* fast B/W cleanup: no ghost of the password */
      }
      if (shortp && e->button == 1) ui_go(entry_back(), false);
      if (shortp && e->button == 3 && v.totp[v.cur]) { v.otp_slot = 0; ui_go(UI_TOTP, false); }
      else if (shortp && e->button == 3) (void)ui_vault_qr(v.ids[v.cur]);
      if (shortp && e->button == 4) open_manual(UI_ENTRY, AT_LOGIN);
      break;
    }

    case UI_TOTP:
      if (shortp && (e->button == 1 || e->button == 2)) {
        int i = find_totp(v.cur, e->button == 1 ? -1 : 1);
        if (i >= 0) v.cur = (uint16_t)i;
        ui_redraw();
      }
      if (shortp && e->button == 3) ui_go(entry_back(), false);
      if (shortp && e->button == 4) open_manual(UI_TOTP, AT_CODE);
      break;

    case UI_CONFIRM:                              /* manual_type */
      if (v.count_t0) {                           /* counting down: only STOP */
        if (shortp && (e->button == 3 || e->button == 1)) { v.count_t0 = 0; ui_redraw(); }
        break;
      }
      if (step && e->button == 1 && v.asel > 0u) { v.asel--; ui_redraw(); }
      if (step && e->button == 2 && v.asel + 1u < v.nact) { v.asel++; ui_redraw(); }
      if (shortp && e->button == 3) ui_go(v.back, false);
      if ((shortp || e->type == BTN_EVT_LONG) && e->button == 4 && v.nact) {
        if (!usb_is_configured()) {
          ui_message("typing", "no computer", "connect the USB", "cable (CN13)", v.back, 0);
        } else {
          v.count_t0 = HAL_GetTick();
          if (v.count_t0 == 0u) v.count_t0 = 1u;
          v.count_shown = 0xFFu;
          ui_redraw();
        }
      }
      break;

    default:
      break;
  }
}

void ui_vault_tick(ui_screen_t s)
{
  build_poll();
  if (v.count_t0 && (s != UI_CONFIRM || vault_key() == NULL)) v.count_t0 = 0;   /* left or locked: no typing */
  if (s == UI_CONFIRM && v.count_t0) {
    uint32_t el = HAL_GetTick() - v.count_t0;
    if (el >= TYPE_DELAY_MS) {
      do_type();
    } else {
      uint8_t left = (uint8_t)((TYPE_DELAY_MS - el + 999u) / 1000u);
      if (left != v.count_shown) {
        v.count_shown = left;
        ui_redraw();
      }
    }
    return;
  }
  if (v.eat && HAL_GetTick() - v.eat_t > 1500u) {      /* a gesture that never ended (a chord, a lock) */
    bool held = false;
    for (uint8_t b = 1; b <= 4u; b++) held = held || ((v.eat & (1u << (b - 1u))) && buttons_is_pressed(b));
    if (!held) v.eat = v.eat_long = 0u;
  }
  if (v.reveal && !buttons_is_pressed(2)) {   /* SHOW is up (its release went to another screen): hide */
    v.reveal = false;
    if (s == UI_ENTRY) ui_go_clean(UI_ENTRY);
    return;
  }
  if (s == UI_ENTRY && v.reveal && v.note_pages > 1u && HAL_GetTick() - v.reveal_t >= NOTE_PAGE_MS) {
    v.reveal_t = HAL_GetTick();          /* a long note: the next page while SHOW stays held */
    v.note_page = (uint8_t)((v.note_page + 1u) % v.note_pages);
    ui_redraw();
    return;
  }
  if ((s != UI_TOTP && !(s == UI_ENTRY && v.totp[v.cur])) || vault_key() == NULL) return;
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  if (valid && t / 2u != v.otp_slot) {
    v.otp_slot = t / 2u;                 /* one PARTIAL refresh every 2 s */
    ui_redraw();
  }
}
