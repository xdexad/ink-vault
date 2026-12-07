/* History screen (menu "history"): the audit log of fills, newest first. Shows time, result,
 * domain and entry title or the reason; never a secret. Reachable only while unlocked. */
#include <stdio.h>
#include <string.h>

#include "audit.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define PER_PAGE  5
#define REC_H     40

static uint32_t top;            /* number of the newest record shown (0 = the newest there is) */

void ui_history_open(void)
{
  top = 0;
  ui_go(UI_HISTORY, false);
}

/* Text that fits the width; a long one keeps its end ("..ample.org"), where the real site is. */
static void fit_end(int y, const char *s, ui_font_t f)
{
  int w = UI_W - 2 * UI_MARGIN;
  if (ui_text_w(s, f) <= w) {
    ui_text(UI_MARGIN, y, s, f, GFX_BLACK);
    return;
  }
  char b[AUDIT_DOMAIN_MAX + 3u];
  size_t l = strlen(s);
  for (size_t k = 1; k < l; k++) {
    snprintf(b, sizeof(b), "..%s", s + k);
    if (ui_text_w(b, f) <= w) break;
  }
  ui_text(UI_MARGIN, y, b, f, GFX_BLACK);
}

/* Text that fits the width, cut at the end ("refused on the de.."): titles and notes. */
static void fit_start(int y, const char *s, ui_font_t f)
{
  int w = UI_W - 2 * UI_MARGIN;
  char b[AUDIT_TITLE_MAX + 3u];
  snprintf(b, sizeof(b), "%s", s);
  size_t l = strlen(b);
  while (l > 0u && ui_text_w(b, f) > w) {
    l--;
    if (l >= 2u) { b[l - 2u] = '.'; b[l - 1u] = '.'; }
    b[l] = '\0';
  }
  ui_text(UI_MARGIN, y, b, f, GFX_BLACK);
}

void ui_history_render(bool full)
{
  (void)full;
  uint32_t last = audit_last();
  if (top == 0u || top > last) top = last;
  ui_status_bar("history", NULL, false);
  int y = UI_TOP + 2;
  if (last == 0u) {
    ui_text(UI_MARGIN, y + 4, "nothing typed or", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 16, "refused yet.", UF_12, GFX_BLACK);
  }
  int16_t tz = ui_tz();
  for (int i = 0; i < PER_PAGE && top >= (uint32_t)i + 1u && last != 0u; i++) {
    audit_rec_t r;
    uint32_t no = top - (uint32_t)i;
    if (last - no >= AUDIT_SLOTS || !audit_get(no, &r)) break;
    char line[48];
    if (r.time_valid) {
      uint32_t t = r.time + (uint32_t)((int32_t)tz * 60);
      snprintf(line, sizeof(line), "%02lu:%02lu %s", (unsigned long)((t / 3600u) % 24u),
               (unsigned long)((t / 60u) % 60u), audit_result_name(r.result));
    } else {
      snprintf(line, sizeof(line), "--:-- %s", audit_result_name(r.result));
    }
    ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
    fit_end(y + 12, r.domain[0] ? r.domain : "(no site)", UF_12);
    fit_start(y + 24, r.title[0] ? r.title : r.note, UF_12);
    y += REC_H;
    ui_hline_dotted(UI_MARGIN, y - 4, UI_W - 2 * UI_MARGIN);
  }
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { UI_SYM_UP " newer", UK_NORMAL, -1 },
                    { UI_SYM_DOWN " older", UK_NORMAL, -1 }, { "BACK", UK_NORMAL, -1 },
                    { NULL, UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_history_event(const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  uint32_t last = audit_last();
  if (top == 0u || top > last) top = last;
  if (step && e->button == 1 && top < last) { top++; ui_redraw(); }
  if (step && e->button == 2 && top > 1u && last - (top - 1u) < AUDIT_SLOTS) { top--; ui_redraw(); }
  if (shortp && e->button == 3) ui_menu_open();
}
