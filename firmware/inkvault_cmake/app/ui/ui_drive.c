/* Drive screen (menu "drive files"): how many vault files the USB drive can show (vdrive.h) and whether it
 * shows them. Holding B4 shows them until the vault locks; B4 again hides them. A file's content leaves the
 * device only when the computer reads it, so the hold is the owner's consent to that. No secrets on screen. */
#include <stdio.h>

#include "ui.h"
#include "ui_internal.h"
#include "usb_msc.h"
#include "vault.h"
#include "vdrive.h"

static ui_screen_t back_to;

void ui_drive_open(ui_screen_t back)
{
  back_to = back;
  ui_go(UI_DRIVE, false);
}

void ui_drive_render(bool full)
{
  (void)full;
  bool on = vdrive_files_shown();
  int n = vdrive_file_count();
  char line[24];
  ui_status_bar("drive", on ? "files shown" : NULL, ui_is_geek());
  int y = UI_TOP + 6;
  if (n < 0) snprintf(line, sizeof(line), "reading the vault");
  else snprintf(line, sizeof(line), "%d vault file%s", n, n == 1 ? "" : "s");
  ui_text(UI_MARGIN, y, line, UF_16B, GFX_BLACK);
  y += 22;
  ui_text(UI_MARGIN, y, on ? "on the USB drive" : "not on the drive", UF_12, GFX_BLACK);
  y += 13;
  ui_text(UI_MARGIN, y, usb_msc_present() ? "drive: inserted" : "drive: ejected", UF_12, GFX_BLACK);
  y += 18;
  ui_hline_dotted(UI_MARGIN, y, UI_W - 2 * UI_MARGIN);
  y += 6;
  static const char *const help[] = {
    "a vault file is a",
    "note bound to",
    "file:<name>, e.g.",
    "file:office.ovpn",
    "",
    "shown files can be",
    "read by any program",
    "on the computer,",
    "until the vault",
    "locks.",
  };
  for (unsigned i = 0; i < sizeof(help) / sizeof(help[0]); i++) ui_text(UI_MARGIN, y + 13 * (int)i, help[i], UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 },
                    { on ? "HIDE" : (n > 0 ? "hold: SHOW" : NULL), on ? UK_NORMAL : UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void ui_drive_event(const button_evt_t *e)
{
  if (vault_key() == NULL) {
    ui_go(UI_LOCK, true);
    return;
  }
  if (e->type == BTN_EVT_SHORT && e->button == 3) {
    ui_go(back_to, false);
  } else if (e->button == 4 && vdrive_files_shown() && e->type == BTN_EVT_SHORT) {
    vdrive_files_hide();
    ui_redraw();
  } else if (e->button == 4 && !vdrive_files_shown() && e->type == BTN_EVT_LONG && vdrive_file_count() > 0) {
    vdrive_files_show();                 /* the drive is re-inserted with the files in a moment */
    ui_redraw();
  }
}
