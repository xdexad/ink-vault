/* Paired computers (menu "computers", builds with the encrypted link): the
 * computers that may resume the encrypted link without a new pairing code,
 * newest first, with the pairing date and a short id. Holding B4 forgets all of
 * them (the next connection needs the 6-digit code again) and ends the current
 * encrypted session. Reachable only while unlocked. */
#include <stdio.h>

#include "link_pairs.h"
#include "rtc_clock.h"
#include "link_secure.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

static struct {
  link_pair_info_t list[LINK_PAIRS_MAX];
  uint8_t n;
  bool armed;          /* B4 went down on this screen (a hold from before does not count) */
  bool failed;
} p;

void ui_pairs_open(void)
{
  p.n = link_pairs_list(p.list);
  p.armed = false;
  p.failed = false;
  ui_go(UI_PAIRS, false);
}

const char *ui_pairs_count_str(void)
{
  static char s[8];
  link_pair_info_t l[LINK_PAIRS_MAX];
  uint8_t n = link_pairs_list(l);
  if (n == 0u) return "none";
  snprintf(s, sizeof(s), "%u", (unsigned)n);
  return s;
}

void ui_pairs_render(bool full)
{
  (void)full;
  ui_status_bar("computers", p.failed ? "ERROR" : NULL, false);
  int y = UI_TOP + 2;
  if (p.n == 0u) {
    ui_text(UI_MARGIN, y + 4, "no paired computer.", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 20, "The desktop app pairs", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 32, "with a 6-digit code", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 44, "shown on both sides.", UF_12, GFX_BLACK);
  }
  for (uint8_t i = 0; i < p.n; i++) {
    char id[24], when[24];
    snprintf(id, sizeof(id), "#%02X%02X%02X%02X", p.list[i].id[0], p.list[i].id[1], p.list[i].id[2], p.list[i].id[3]);
    if (p.list[i].created != 0u) {
      rtc_datetime_t dt;
      rtc_unix_to_datetime((uint32_t)((int32_t)p.list[i].created + (int32_t)ui_tz() * 60), &dt);
      snprintf(when, sizeof(when), "%04u-%02u-%02u", dt.year, dt.month, dt.day);
    } else {
      snprintf(when, sizeof(when), "date unknown");
    }
    ui_row(y + i * UI_ROW_PITCH, id, when, false);
  }
  y += (int)LINK_PAIRS_MAX * UI_ROW_PITCH + 8;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  ui_text(UI_MARGIN, y + 8, "They open the encrypted", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 20, "link after an unlock", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 32, "without a new code.", UF_12, GFX_BLACK);
  if (p.n != 0u) {
    ui_text(UI_MARGIN, y + 50, "hold FORGET: all of", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 62, "them need the code", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 74, "again.", UF_12, GFX_BLACK);
  }
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 }, { p.n ? "FORGET" : NULL, UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_pairs_event(const button_evt_t *e)
{
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (e->button == 4 && e->type == BTN_EVT_DOWN) p.armed = true;
  if (e->button == 4 && e->type == BTN_EVT_LONG && p.armed && p.n != 0u) {
    p.armed = false;
    p.failed = !link_pairs_forget();
    if (!p.failed) link_secure_end();          /* the current session goes with them */
    p.n = link_pairs_list(p.list);
    ui_redraw();
    return;
  }
  if (e->type == BTN_EVT_SHORT && e->button == 3) ui_menu_open();
}
