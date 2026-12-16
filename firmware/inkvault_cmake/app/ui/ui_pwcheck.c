/* Password check (menu "password check"): entries whose password another entry
 * has too (same letter = same password), then weak ones (short, one kind of
 * character, well known, contains the user name). The kernel compares the
 * passwords (pwcheck.c); this screen gets ids and flags only and shows titles.
 * OPEN shows the entry; BACK there returns here. Reachable only while
 * unlocked. */
#include <stdio.h>
#include <string.h>

#include "entries.h"
#include "pwcheck.h"
#include "pwscan.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define PER_PAGE 7

static pwscan_t r;
static uint16_t sel, first;
static bool ok;

/* Vix's mood (ui_vix.c): whether the check would list anything, without the screen. Ids and flags only. */
bool ui_pwcheck_counts(uint16_t *bad, uint16_t *old)
{
  if (!pwscan_run(&r)) return false;
  *bad = (uint16_t)(r.reused + r.weak);
  *old = r.old;
  return true;
}

void ui_pwcheck_open(void)
{
  ok = pwscan_run(&r);
  sel = first = 0;
  ui_go(UI_PWCHECK, false);
}

/* Title cut to fit w pixels ("Northwind Ba.."). */
static void title_of(uint16_t id, char *out, uint32_t size, int w)
{
  uint16_t l = 0;
  if (entry_field(id, FIELD_TITLE, out, (uint16_t)(size - 1u), &l) != VLOG_OK) l = 0;
  out[l] = '\0';
  if (l == 0u) snprintf(out, size, "#%u", id);
  size_t n = strlen(out);
  while (n > 2u && ui_text_w(out, UF_12) > w) {
    n--;
    out[n - 2u] = '.';
    out[n - 1u] = '.';
    out[n] = '\0';
  }
}

static char letter(uint8_t g)
{
  return g <= 26u ? (char)('A' + g - 1) : '*';
}

void ui_pwcheck_render(bool full)
{
  ui_status_bar("passwords", NULL, false);
  int y = UI_TOP + 4;
  char line[32];
  snprintf(line, sizeof(line), "%u checked", r.checked);
  ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
  if (!ok || r.n == 0u) {
    ui_text(UI_MARGIN, y + 16, ok ? "no reused, weak or" : "vault locked.", UF_12, GFX_BLACK);
    if (ok) ui_text(UI_MARGIN, y + 28, "old password found.", UF_12, GFX_BLACK);
  } else {
    snprintf(line, sizeof(line), "%u reused", r.reused);
    ui_text(UI_MARGIN, y + 12, line, UF_12, r.reused && full ? GFX_RED : GFX_BLACK);
    snprintf(line, sizeof(line), "%u weak", r.weak);
    ui_text(UI_MARGIN, y + 24, line, UF_12, r.weak && full ? GFX_RED : GFX_BLACK);
    snprintf(line, sizeof(line), "%u old", r.old);
    ui_text_right(UI_W - UI_MARGIN, y + 12, line, UF_12, GFX_BLACK);
    if (r.n == PWSCAN_ROWS) {                            /* more than the list holds */
      snprintf(line, sizeof(line), "%u listed", r.n);
      ui_text_right(UI_W - UI_MARGIN, y + 24, line, UF_12, GFX_BLACK);
    }
    y += 40;
    ui_hline_dotted(UI_MARGIN, y - 3, UI_W - 2 * UI_MARGIN);
    for (uint16_t i = first; i < r.n && i < first + PER_PAGE; i++) {
      char t[40], v[4];
      title_of(r.row[i].id, t, sizeof(t), UI_W - 2 * UI_MARGIN - 18);
      if (r.row[i].group) snprintf(v, sizeof(v), "=%c", letter(r.row[i].group));
      else snprintf(v, sizeof(v), (r.row[i].flags & PWCHECK_WEAK) ? "!" : "~");   /* ~ old */
      ui_row(y + (int)(i - first) * UI_ROW_PITCH, t, v, i == sel);
    }
    y += PER_PAGE * UI_ROW_PITCH + 4;
    ui_hline_dotted(UI_MARGIN, y - 2, UI_W - 2 * UI_MARGIN);
    const pwscan_row_t *s = &r.row[sel];
    static const struct { uint8_t bit; const char *text; } why[] = {
      { PWCHECK_COMMON, "well known" }, { PWCHECK_USER, "has the user name" },
      { PWCHECK_SHORT, "under 8 characters" }, { PWCHECK_SIMPLE, "one character type" },
      { PWCHECK_OLD, "set over a year ago" },
    };
    int ly = y + 2;
    if (s->group) {
      snprintf(line, sizeof(line), "same password: %c", letter(s->group));
      ui_text(UI_MARGIN, ly, line, UF_12, GFX_BLACK);
      ly += 12;
    } else {
      ui_text(UI_MARGIN, ly, (s->flags & PWCHECK_WEAK) ? "weak password:" : "old password:", UF_12, GFX_BLACK);
      ly += 12;
    }
    for (uint32_t k = 0; k < sizeof(why) / sizeof(why[0]); k++) {
      if (!(s->flags & why[k].bit)) continue;
      ui_text(UI_MARGIN, ly, why[k].text, UF_12, GFX_BLACK);
      ly += 12;
    }
  }
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { r.n ? UI_SYM_UP " up" : NULL, UK_NORMAL, -1 },
                    { r.n ? UI_SYM_DOWN " down" : NULL, UK_NORMAL, -1 }, { "BACK", UK_NORMAL, -1 },
                    { r.n ? "OPEN" : NULL, UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_pwcheck_event(const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (step && e->button == 1 && sel > 0u) {
    sel--;
    if (sel < first) first = sel;
    ui_redraw();
  }
  if (step && e->button == 2 && sel + 1u < r.n) {
    sel++;
    if (sel >= first + PER_PAGE) first = (uint16_t)(sel - PER_PAGE + 1u);
    ui_redraw();
  }
  if (shortp && e->button == 3) ui_menu_open();
  if (shortp && e->button == 4 && r.n) ui_vault_open_entry_from(r.row[sel].id, UI_PWCHECK);
}
