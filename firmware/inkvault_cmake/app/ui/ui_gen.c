/* Password generator screens (mockup gen): the generated password, its
 * entropy and options; an options editor; SAVE stores it as a new vault
 * entry and opens that entry. The password lives only in RAM until saved,
 * is wiped when the screen is left or the vault locks, and leaving the
 * screen uses a FULL refresh so no ghost of it stays on the panel. */
#include <stdio.h>
#include <string.h>

#include "crypto.h"
#include "entries.h"
#include "pwgen.h"
#include "rtc_clock.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"
#include "secret_ram.h"

/* Length steps of the options editor (B4 cycles through them). */
static const uint8_t len_steps[] = { 8, 10, 12, 14, 16, 20, 24, 28, 32, 40, 48, 64 };

enum { OPT_MODE = 0, OPT_LEN, OPT_LOWER, OPT_UPPER, OPT_DIGITS, OPT_SYMBOLS, OPT_AMBIG, OPT_COUNT };

static struct {
  bool init;
  pwgen_opts_t o;
  char pw[PWGEN_OUT_MAX];
  size_t len;
  bool have;
  bool failed;
  uint8_t opt;           /* cursor in the options editor */
} g SECRET_RAM_APP;

static bool rng(void *buf, size_t len) { return crypto_random(buf, len); }

void ui_gen_wipe(void)
{
  crypto_wipe(g.pw, sizeof(g.pw));
  g.len = 0;
  g.have = false;
}

static void ensure_init(void)
{
  if (!g.init) {
    g.o = ui_settings()->gen;            /* persistent options (settings word) */
    g.init = true;
  }
}

void ui_gen_reload_options(void)
{
  g.init = false;
  ensure_init();
}

/* Store the options if they changed (one state record). */
static void persist_options(void)
{
  settings_t *st = ui_settings();
  if (memcmp(&st->gen, &g.o, sizeof(g.o)) != 0) {
    st->gen = g.o;
    ui_settings_mark();
    (void)ui_settings_commit(true);
  }
}

static void generate(void)
{
  ensure_init();
  g.have = pwgen_generate(&g.o, rng, g.pw, sizeof(g.pw), &g.len);
  g.failed = !g.have;
}

void ui_gen_open(void)
{
  generate();
  ui_go(UI_GEN, false);
}

void ui_gen_get_options(pwgen_opts_t *o)
{
  ensure_init();
  *o = g.o;
}

bool ui_gen_set_options(const pwgen_opts_t *o)
{
  if (!pwgen_valid(o)) return false;
  ensure_init();
  g.o = *o;
  persist_options();
  if (ui_current() == UI_GEN) generate();
  if (ui_current() == UI_GEN || ui_current() == UI_GENOPT) ui_redraw();
  return true;
}

/* ------------------------------------------------------------------ */
/* Rendering                                                           */

static const ui_key_t K_NONE = { NULL, UK_NORMAL, -1 };

/* Password box: 16B font (14 per line) up to 42 characters, else 12 px
 * (20 per line). Passphrases break after a separator when possible.
 * Returns the y below the box. */
static int draw_password(int y)
{
  ui_font_t f = g.len <= 42u ? UF_16B : UF_12;
  size_t per = f == UF_16B ? 14u : 20u;
  int lh = f == UF_16B ? 18 : 13;
  int lines = 0;
  size_t starts[8], lens[8];
  for (size_t s = 0; s < g.len && lines < 8;) {
    size_t n = g.len - s;
    if (n > per) {
      n = per;
      if (g.o.mode == PWGEN_WORDS) {
        size_t k = n;
        while (k > 0u && g.pw[s + k - 1u] != PWGEN_SEPARATOR) k--;
        if (k > 0u) n = k;
      }
    }
    starts[lines] = s;
    lens[lines] = n;
    lines++;
    s += n;
  }
  if (lines == 0) lines = 1, starts[0] = 0, lens[0] = 0;
  int h = lines * lh + 6;
  gfx_rect(UI_MARGIN - 2, y, UI_W - 2 * UI_MARGIN + 4, h, GFX_BLACK);
  for (int i = 0; i < lines; i++) {
    char line[24];
    memcpy(line, g.pw + starts[i], lens[i]);
    line[lens[i]] = '\0';
    ui_text(UI_MARGIN + 2, y + 3 + i * lh, line, f, GFX_BLACK);
    crypto_wipe(line, sizeof(line));
  }
  return y + h;
}

static void entropy_line(int y, uint16_t bits)
{
  char s[16];
  ui_text(UI_MARGIN, y, "entropy", UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%u bit", bits);
  ui_text_right(UI_W - UI_MARGIN, y, s, UF_12, GFX_BLACK);
  int filled = bits >= 160u ? 16 : (int)(bits / 10u);
  ui_progress(UI_MARGIN, y + 14, UI_W - 2 * UI_MARGIN, 10, 16, filled);
}

static void render_gen(bool full)
{
  char s[32], d[20];
  ui_status_bar("gen --trng", NULL, false);
  pwgen_describe(&g.o, d, sizeof(d));
  snprintf(s, sizeof(s), "$ gen %s", d);
  ui_text(UI_MARGIN, UI_TOP + 2, s, UF_12, GFX_BLACK);

  int y = UI_TOP + 18;
  if (g.failed) {
    ui_text_center(y + 8, "RNG FAILED", UF_14B, GFX_BLACK);
    y += 40;
  } else {
    y = draw_password(y) + 8;
  }
  entropy_line(y, pwgen_entropy_bits(&g.o));
  y += 32;

  pwgen_opts_t alt = g.o;
  if (g.o.mode == PWGEN_CHARS) {
    static const char *const label[5] = { "a-z", "A-Z", "0-9", "#!@", "no 0O1lI" };
    for (int i = 0; i < 5; i++) {
      bool on = i < 4 ? (g.o.classes & (1u << i)) != 0u : g.o.no_ambiguous;
      ui_text(UI_MARGIN, y, on ? "[x]" : "[ ]", UF_12, GFX_BLACK);
      ui_text(UI_MARGIN + 24, y, label[i], UF_12, GFX_BLACK);
      y += 12;
    }
    alt.mode = PWGEN_WORDS;
    snprintf(s, sizeof(s), "or: diceware %uw", alt.words);
  } else {
    ui_text(UI_MARGIN, y, "eff large list", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 12, "7776 words", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 24, "12.9 bit / word", UF_12, GFX_BLACK);
    y += 36;
    alt.mode = PWGEN_CHARS;
    snprintf(s, sizeof(s), "or: %u chars", alt.length);
  }
  y += 8;
  ui_text(UI_MARGIN, y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "  = %u bit", pwgen_entropy_bits(&alt));
  ui_text(UI_MARGIN, y + 12, s, UF_12, GFX_BLACK);
  if (ui_is_geek()) ui_asset(IVG_FOX_MINI, 0, UI_W - 20, y - 6, full, false);

  ui_key_t k[5] = { K_NONE, { "AGAIN", UK_NORMAL, -1 }, { "OPTS", UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 }, { "SAVE", UK_NORMAL, -1 } };
  if (!g.have) k[4] = K_NONE;
  ui_softkeys(k);
}

static bool opt_visible(uint8_t i)
{
  return g.o.mode == PWGEN_CHARS || i <= OPT_LEN;
}

static void render_opts(void)
{
  static const char *const cls_key[4] = { "a-z", "A-Z", "0-9", "symbols" };
  char v[16];
  ui_status_bar("gen options", NULL, false);
  int y = UI_TOP + 2, row = 0;
  for (uint8_t i = 0; i < OPT_COUNT; i++) {
    if (!opt_visible(i)) continue;
    const char *key = "";
    switch (i) {
      case OPT_MODE: key = "mode"; snprintf(v, sizeof(v), g.o.mode == PWGEN_WORDS ? "diceware" : "chars"); break;
      case OPT_LEN:
        key = g.o.mode == PWGEN_WORDS ? "words" : "length";
        snprintf(v, sizeof(v), "%u", g.o.mode == PWGEN_WORDS ? g.o.words : g.o.length);
        break;
      case OPT_AMBIG: key = "no 0O1lI"; snprintf(v, sizeof(v), "%s", g.o.no_ambiguous ? "[x]" : "[ ]"); break;
      default:
        key = cls_key[i - OPT_LOWER];
        snprintf(v, sizeof(v), "%s", (g.o.classes & (1u << (i - OPT_LOWER))) ? "[x]" : "[ ]");
        break;
    }
    ui_row(y + row * UI_ROW_PITCH, key, v, i == g.opt);
    row++;
  }
  y += row * UI_ROW_PITCH + 6;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  y += 8;
  entropy_line(y, pwgen_entropy_bits(&g.o));
  y += 32;
  if (g.o.mode == PWGEN_CHARS) {
    char a[80];
    uint8_t n = pwgen_alphabet(&g.o, a);
    snprintf(v, sizeof(v), "%u symbols", n);
    ui_text(UI_MARGIN, y, v, UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 16, "symbol set:", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 29, PWGEN_SYMBOL_SET, UF_12, GFX_BLACK);
  } else {
    ui_text(UI_MARGIN, y, "words joined by '-'", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 13, "EFF list, CC BY 3.0", UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { K_NONE, { UI_SYM_UP " up", UK_NORMAL, -1 }, { UI_SYM_DOWN " down", UK_NORMAL, -1 },
                    { "DONE", UK_NORMAL, -1 }, { "CHANGE", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_gen_render(ui_screen_t s, bool full)
{
  if (vault_key() == NULL) {
    ui_status_bar("locked", NULL, false);
    return;
  }
  if (s == UI_GEN) render_gen(full); else render_opts();
}

/* ------------------------------------------------------------------ */
/* Events                                                              */

static void save(void)
{
  char title[24];
  bool valid;
  uint32_t t = ui_now_unix(&valid);
  if (valid) {
    rtc_datetime_t dt;
    rtc_unix_to_datetime((uint32_t)((int32_t)t + (int32_t)ui_tz() * 60), &dt);
    snprintf(title, sizeof(title), "gen %02u%02u-%02u%02u", dt.month, dt.day, dt.hour, dt.min);
  } else {
    snprintf(title, sizeof(title), "gen #%lu", (unsigned long)(vault_state_seq() & 0xFFFFu));
  }
  entry_field_desc_t f[2] = {
    { FIELD_TITLE, (uint16_t)strlen(title), title },
    { FIELD_PASSWORD, (uint16_t)g.len, g.pw },
  };
  uint16_t id = 0;
  vlog_result_t r = entry_write(&id, ENTRY_PASSWORD, f, 2);
  ui_gen_wipe();
  if (r != VLOG_OK) {
    ui_message("gen", "save FAILED", vlog_result_name(r), "", UI_LIST, 0);
    return;
  }
  ui_vault_open_entry(id);              /* fast B/W cleanup: removes the password ghost */
}

static void change_opt(void)
{
  switch (g.opt) {
    case OPT_MODE:
      g.o.mode = g.o.mode == PWGEN_WORDS ? PWGEN_CHARS : PWGEN_WORDS;
      break;
    case OPT_LEN:
      if (g.o.mode == PWGEN_WORDS) {
        g.o.words = g.o.words >= PWGEN_WORDS_MAX ? PWGEN_WORDS_MIN : (uint8_t)(g.o.words + 1u);
      } else {
        unsigned i = 0;
        while (i < sizeof(len_steps) && len_steps[i] <= g.o.length) i++;
        g.o.length = len_steps[i % sizeof(len_steps)];
      }
      break;
    case OPT_AMBIG:
      g.o.no_ambiguous = !g.o.no_ambiguous;
      break;
    default: {
      uint8_t bit = (uint8_t)(1u << (g.opt - OPT_LOWER));
      if ((g.o.classes & ~bit) != 0u) g.o.classes ^= bit;   /* keep at least one class */
      break;
    }
  }
}

static void move_opt(int d)
{
  int i = g.opt;
  do {
    i += d;
  } while (i >= 0 && i < OPT_COUNT && !opt_visible((uint8_t)i));
  if (i >= 0 && i < OPT_COUNT) g.opt = (uint8_t)i;
}

void ui_gen_event(ui_screen_t s, const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_gen_wipe();
    ui_go(UI_LOCK, true);
    return;
  }
  if (s == UI_GEN) {
    if (shortp && e->button == 1) { generate(); ui_redraw(); }
    if (shortp && e->button == 2) { g.opt = OPT_MODE; ui_go(UI_GENOPT, false); }   /* ghost cleaned on exit */
    if (shortp && e->button == 3) { ui_gen_wipe(); ui_go_clean(UI_MENU); }
    if (shortp && e->button == 4 && g.have) save();
    return;
  }
  /* options editor */
  if (step && e->button == 1) { move_opt(-1); ui_redraw(); }
  if (step && e->button == 2) { move_opt(+1); ui_redraw(); }
  if (step && e->button == 4) { change_opt(); ui_redraw(); }
  if (shortp && e->button == 3) { persist_options(); generate(); ui_go(UI_GEN, false); }
}
