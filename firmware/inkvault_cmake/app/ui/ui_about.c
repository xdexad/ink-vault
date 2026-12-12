/* About screen (menu "about", settings "firmware"): name, version, project
 * link, thanks, licenses and how full the vault is (entries, share of the
 * flash store holding live records) and the device fingerprint, so the owner can
 * write it down (fp_art.h; geek mode: the code only). In geek mode Vix sits there and wags (B4 plays
 * the animation again). Shows no secrets, reachable only while unlocked. */
#include <stdio.h>

#include "backup.h"
#include "ui_internal.h"
#include "ui.h"
#include "vault.h"
#include "vlog.h"
#include "version.h"

static ui_screen_t back_to;

void ui_about_open(ui_screen_t back)
{
  back_to = back;
  ui_go(UI_ABOUT, false);
}

/* "24 entries, 3% full": entries a backup would hold, and live records (entries, history,
 * device records) against the whole flash store, rounded up so a nonempty store never
 * shows 0 %. */
void ui_storage_str(char *out, unsigned size)
{
  vlog_stats_t st;
  vlog_get_stats(&st);
  uint32_t total = st.live_bytes + st.stale_bytes + st.free_bytes;
  uint32_t pct = total ? (st.live_bytes * 100u + total - 1u) / total : 0u;
  unsigned e = backup_entry_count();
  snprintf(out, size, "%u entr%s, %lu%% full", e, e == 1u ? "y" : "ies", (unsigned long)pct);
}

void ui_about_render(bool full)
{
  bool geek = ui_is_geek();
  ui_status_bar("about", "v" FW_VERSION, geek);
  int y;
  if (geek) {
    ui_anim_sprite(IVG_ANIM_SIT_IDLE, 14, 16, 2);
    y = 116;
  } else {
    ui_logo(IVG_LOGO_DROP, 49, 24, full);                /* About, ink drop */
    y = 72;
  }
  ui_text_center(y, "InkVault", UF_20B, GFX_BLACK);
  y += 22;
  /* geek: Vix takes the room of the fingerprint block, the code replaces the tagline */
  ui_text_center(y, geek ? ui_fp_line() : "offline vault + 2FA", UF_12, GFX_BLACK);
  y += 16;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  y += geek ? 3 : 5;
  int pitch = geek ? 12 : 13;                            /* geek: Vix takes the room of a line */
  static const char *const lines[] = {
    "STM32C5A3 Cortex-M33",
    "github.com/xdexad",
    "  /ink-vault",
    "thanks: ST, Elektor",
    "MIT; Terminus OFL;",
    "EFF wordlist CC BY",
  };
  unsigned n = sizeof(lines) / sizeof(lines[0]);
  for (unsigned i = 0; i < n; i++) {
    ui_text(UI_MARGIN, y + pitch * (int)i, lines[i], UF_12, GFX_BLACK);
  }
  char line[24];
  ui_storage_str(line, sizeof(line));
  ui_text(UI_MARGIN, y + pitch * (int)n, line, UF_12, GFX_BLACK);
  if (!geek) ui_fp_block(208, "write it down");   /* device fingerprint: 208..241 */

  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 }, { geek ? "WAG" : NULL, UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_about_event(const button_evt_t *e)
{
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (e->type != BTN_EVT_SHORT) return;
  if (e->button == 3) ui_go(back_to, false);
  if (e->button == 4 && ui_is_geek()) (void)ui_anim_replay(2);
}
