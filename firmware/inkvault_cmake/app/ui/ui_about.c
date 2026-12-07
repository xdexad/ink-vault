/* About screen (menu "about", settings "firmware"): name, version, project
 * link, thanks and licenses. In geek mode Vix sits there and wags (B4 plays
 * the animation again). Shows no secrets, reachable only while unlocked. */
#include <stdio.h>

#include "ui_internal.h"
#include "vault.h"
#include "version.h"

static ui_screen_t back_to;

void ui_about_open(ui_screen_t back)
{
  back_to = back;
  ui_go(UI_ABOUT, false);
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
  ui_text_center(y, "offline vault + 2FA", UF_12, GFX_BLACK);
  y += 16;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  y += 5;
  static const char *const lines[] = {
    "STM32C5A3 Cortex-M33",
    "github.com/xdexad",
    "  /ink-vault",
    "thanks: ST, Elektor",
    "MIT; Terminus OFL;",
    "EFF wordlist CC BY",
  };
  for (unsigned i = 0; i < sizeof(lines) / sizeof(lines[0]); i++) {
    ui_text(UI_MARGIN, y + 13 * (int)i, lines[i], UF_12, GFX_BLACK);
  }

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
