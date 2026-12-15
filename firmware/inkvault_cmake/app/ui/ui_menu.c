/* Main menu (B3 on the entry list): tools and settings, rows in the style
 * of the settings mockup. Only reachable while unlocked. */
#include <stdio.h>

#include "ui.h"
#include "ui_internal.h"
#include "vault.h"
#include "vdrive.h"
#include "version.h"
#if INKVAULT_GAMES
#include "defrag.h"
#include "firewall.h"
#include "packer.h"
#include "stack.h"
#include "worm.h"
#endif

typedef struct {
  const char *label;
  const char *value;
  void (*action)(void);
} item_t;

static void open_totp(void) { ui_vault_open_totp(); }
static void open_about(void) { ui_about_open(UI_MENU); }
static void open_drive(void) { ui_drive_open(UI_MENU); }
static void open_focus(void) { (void)ui_focus_open_menu(); }

static const item_t items[] = {
  { "generator",  NULL,   ui_gen_open },
  { "2FA codes",  NULL,   open_totp },
  { "backup words", NULL, ui_backup_open },
  { "history",    NULL,   ui_history_open },
  { "password check", NULL, ui_pwcheck_open },
  { "drive files", NULL,  open_drive },              /* value: shown / count, filled in when drawn */
  { "focus timer", NULL,  open_focus },
#if INKVAULT_SECURE_LINK
  { "computers",  NULL,   ui_pairs_open },          /* value: count, filled in when drawn */
#endif
#if INKVAULT_GAMES
  { "stack",     NULL,   stack_open },
  { "firewall",   NULL,   firewall_open },
  { "defrag",     NULL,   defrag_open },
  { "worm",       NULL,   worm_open },
  { "packer",     NULL,   packer_open },
#endif
  { "settings",   NULL,   ui_settings_open },
  { "about",      "v" FW_VERSION_SHORT, open_about },
  { "lock now",   NULL,   ui_lock },
};
#define N_ITEMS ((int)(sizeof(items) / sizeof(items[0])))
#define ROWS_MAX ((UI_BOTTOM - UI_TOP - 2) / UI_ROW_PITCH)   /* rows that fit: more items scroll */

static int sel, top;

void ui_menu_open(void)
{
  sel = top = 0;
  ui_go(UI_MENU, false);
}

void ui_menu_render(bool full)
{
  (void)full;
  ui_status_bar("menu", NULL, ui_is_geek());
  int y = UI_TOP + 2;
  int rows = N_ITEMS < ROWS_MAX ? N_ITEMS : ROWS_MAX;
  if (sel < top) top = sel;
  if (sel >= top + rows) top = sel - rows + 1;
  for (int r = 0; r < rows; r++) {
    int i = top + r;
    const char *v = items[i].value;
#if INKVAULT_SECURE_LINK
    if (items[i].action == ui_pairs_open) v = ui_pairs_count_str();
#endif
    if (items[i].action == open_drive) v = vdrive_files_shown() ? "shown" : NULL;
    ui_row(y + r * UI_ROW_PITCH, items[i].label, v, i == sel);
  }
  y += rows * UI_ROW_PITCH + 6;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  /* the hint lines only while they clear the soft keys (14 rows leave room for none) */
  if (y + 8 + 12 <= UI_BOTTOM) ui_text(UI_MARGIN, y + 8, "B3+B4: lock", UF_12, GFX_BLACK);
  if (y + 21 + 12 <= UI_BOTTOM) ui_text(UI_MARGIN, y + 21, "from any screen", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { UI_SYM_UP " up", UK_NORMAL, -1 },
                    { UI_SYM_DOWN " down", UK_NORMAL, -1 }, { "BACK", UK_NORMAL, -1 },
                    { "OPEN", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_menu_event(const button_evt_t *e)
{
  bool shortp = (e->type == BTN_EVT_SHORT);
  bool step = shortp || e->type == BTN_EVT_REPEAT;
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (step && e->button == 1 && sel > 0) { sel--; ui_redraw(); }
  if (step && e->button == 2 && sel < N_ITEMS - 1) { sel++; ui_redraw(); }
  if (shortp && e->button == 3) ui_go(UI_LIST, false);
  if (shortp && e->button == 4) items[sel].action();
}
