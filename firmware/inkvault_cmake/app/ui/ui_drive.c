/* Drive screen (menu "drive files"): the vault files the USB drive can show (vdrive.h), a small file manager.
 *
 *   list   B1 / B2 move, B4 opens the selected file, hold B4 shows all files on the drive (or hides them),
 *          B3 back. A file's content leaves the device only when the computer reads it, so the hold is the
 *          owner's consent to that.
 *   file   name, size, entry title and id; B1 opens the entry, B4 asks to delete it, B3 back to the list.
 *   delete the kernel's band names the entry; hold B4 deletes it (vlog_delete takes the hold), B3 keeps it.
 *   incoming a file the computer wrote on the drive (vdrive_incoming) takes over a calm screen once: hold B4
 *          saves it as a vault file, B3 drops it (both re-insert the drive).
 *
 * Never a file's content on screen: only names, sizes and titles (the entry view has its own rules). */
#include <stdio.h>
#include <string.h>

#include "display.h"
#include "entries.h"
#include "kconfirm.h"
#include "ui.h"
#include "ui_internal.h"
#include "usb_msc.h"
#include "vault.h"
#include "vdrive.h"
#include "vlog.h"

#define LIST_ROWS 9

static ui_screen_t back_to;
static struct {
  enum { D_LIST = 0, D_FILE, D_DELETE, D_INCOMING } mode;
  uint8_t sel, top;
  uint16_t id, size;                     /* the opened file */
  char name[VDRIVE_NAME_MAX + 1u];
  bool offered;                          /* the pending incoming file was shown */
  ui_screen_t incoming_back;
} d;

/* Main loop: a file the computer wrote takes over a calm screen once (list, idle, menu, the drive screen). */
void ui_drive_tick(void)
{
  char name[VDRIVE_NAME_MAX + 1u];
  uint16_t size;
  bool big;
  if (!vdrive_incoming(name, &size, &big)) {
    d.offered = false;
    return;
  }
  if (d.offered || display_busy()) return;
  ui_screen_t s = ui_current();
  if (s != UI_LIST && s != UI_IDLE && s != UI_MENU && !(s == UI_DRIVE && d.mode == D_LIST)) return;
  d.offered = true;
  if (s != UI_DRIVE) {
    back_to = UI_LIST;
    d.incoming_back = s == UI_IDLE ? UI_LIST : s;
  } else {
    d.incoming_back = UI_DRIVE;
  }
  d.mode = D_INCOMING;
  if (s == UI_DRIVE) ui_redraw(); else ui_go(UI_DRIVE, false);
}

void ui_drive_open(ui_screen_t back)
{
  back_to = back;
  bool offered = d.offered;
  memset(&d, 0, sizeof(d));
  d.offered = offered;
  ui_go(UI_DRIVE, false);
}

static void size_str(uint16_t b, char *out, size_t max)
{
  if (b < 1024u) snprintf(out, max, "%u B", b);
  else snprintf(out, max, "%u.%u KB", b / 1024u, (b % 1024u) * 10u / 1024u);
}

/* The name cut to what fits a row (19 characters, "~" at the cut). */
static void short_name(const char *n, char *out, size_t cols)
{
  size_t len = strlen(n);
  if (len <= cols) {
    memcpy(out, n, len + 1u);
    return;
  }
  memcpy(out, n, cols - 1u);
  out[cols - 1u] = '~';
  out[cols] = '\0';
}

static void render_list(void)
{
  bool on = vdrive_files_shown();
  int n = vdrive_file_count();
  char line[28], nm[24], sz[12];
  ui_status_bar("drive", on ? "files shown" : NULL, ui_is_geek());
  int y = UI_TOP + 2;
  if (n < 0) snprintf(line, sizeof(line), "reading the vault");
  else snprintf(line, sizeof(line), "%d vault file%s", n, n == 1 ? "" : "s");
  ui_text(UI_MARGIN, y, line, UF_14B, GFX_BLACK);
  y += 16;
  snprintf(line, sizeof(line), "%s, %s", on ? "on the drive" : "not on drive", usb_msc_present() ? "inserted" : "ejected");
  ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
  y += 15;
  if (n > 0) {
    if (d.sel >= (uint8_t)n) d.sel = (uint8_t)(n - 1);
    if (d.sel < d.top) d.top = d.sel;
    if (d.sel >= d.top + LIST_ROWS) d.top = (uint8_t)(d.sel - LIST_ROWS + 1);
    for (uint8_t r = 0; r < LIST_ROWS && d.top + r < (uint8_t)n; r++) {
      uint16_t id, size;
      char name[VDRIVE_NAME_MAX + 1u];
      if (!vdrive_file((uint8_t)(d.top + r), &id, &size, name)) break;
      short_name(name, nm, 13);
      size_str(size, sz, sizeof(sz));
      ui_row(y + r * UI_ROW_PITCH, nm, sz, d.top + r == d.sel);
    }
    y += LIST_ROWS * UI_ROW_PITCH + 3;
    if (d.top > 0u) ui_text_right(UI_W - UI_MARGIN, UI_TOP + 2, UI_SYM_UP, UF_12, GFX_BLACK);
    if (d.top + LIST_ROWS < (uint8_t)n) ui_text_right(UI_W - UI_MARGIN, y - 14, UI_SYM_DOWN, UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y, "B4 open, hold B4:", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 13, on ? "hide from the drive" : "show on the drive", UF_12, GFX_BLACK);
  } else {
    static const char *const help[] = {
      "a vault file is a", "note bound to", "file:<name>, e.g.", "file:office.ovpn", "",
      "shown files can be", "read by any program", "on the computer,", "until the vault", "locks.",
    };
    for (unsigned i = 0; i < sizeof(help) / sizeof(help[0]); i++) {
      ui_text(UI_MARGIN, y + 13 * (int)i, help[i], UF_12, GFX_BLACK);
    }
  }
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { n > 0 ? UI_SYM_UP : NULL, UK_NORMAL, -1 },
                    { n > 0 ? UI_SYM_DOWN : NULL, UK_NORMAL, -1 }, { "BACK", UK_NORMAL, -1 },
                    { n > 0 ? "OPEN" : NULL, UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

/* A file the computer wrote on the drive: save it as a vault file (hold B4) or drop it (B3). */
static void render_incoming(void)
{
  char name[VDRIVE_NAME_MAX + 1u], line[28], sz[12];
  uint16_t size = 0;
  bool big = false;
  ui_status_bar("drive", "new file", ui_is_geek());
  int y = UI_TOP + 4;
  if (!vdrive_incoming(name, &size, &big)) {
    ui_text(UI_MARGIN, y, "nothing new", UF_14B, GFX_BLACK);
    ui_key_t k0[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                       { "BACK", UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 } };
    ui_softkeys(k0);
    return;
  }
  gfx_fill_rect(0, y, UI_W, 14, GFX_BLACK);
  ui_text_center(y + 1, "FILE FROM COMPUTER", UF_12, GFX_WHITE);
  y += 20;
  size_t len = strlen(name);
  for (size_t o = 0; o < len && o < 40u; o += 20u) {
    snprintf(line, sizeof(line), "%.20s", name + o);
    ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
    y += 13;
  }
  y += 4;
  size_str(size, sz, sizeof(sz));
  (void)ui_field(y, "size");
  ui_text_right(UI_W - UI_MARGIN, y, sz, UF_12, GFX_BLACK);
  y += 22;
  static const char *const save[] = { "written to the USB", "drive. Hold B4 to", "keep it in the vault", "as a vault file;", "B3 drops it." };
  static const char *const big_l[] = { "too big for a vault", "file (3900 bytes", "at most). B3 drops", "it.", "" };
  const char *const *t = big ? big_l : save;
  for (int i = 0; i < 5; i++) ui_text(UI_MARGIN, y + 13 * i, t[i], UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "DROP", UK_NORMAL, -1 }, { big ? NULL : "hold: SAVE", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

static void render_file(void)
{
  char line[28], sz[12];
  bool del = d.mode == D_DELETE;
  int y = del ? UI_BAND_TOP : UI_TOP + 4;
  if (!del) ui_status_bar("drive file", NULL, ui_is_geek());
  /* the name in pieces of 20 characters (up to 40) */
  size_t len = strlen(d.name);
  for (size_t o = 0; o < len && o < 40u; o += 20u) {
    snprintf(line, sizeof(line), "%.20s", d.name + o);
    ui_text(UI_MARGIN, y, line, UF_12, GFX_BLACK);
    y += 13;
  }
  y += 4;
  size_str(d.size, sz, sizeof(sz));
  (void)ui_field(y, "size");
  ui_text_right(UI_W - UI_MARGIN, y, sz, UF_12, GFX_BLACK);
  y += 16;
  char title[21];
  uint16_t tl = 0;
  uint32_t tags = 0;
  if (entry_summary(d.id, &tags, title, (uint16_t)(sizeof(title) - 1u), &tl) != VLOG_OK) tl = 0;
  title[tl] = '\0';
  (void)ui_field(y, "entry");
  snprintf(line, sizeof(line), "#%u", d.id);
  ui_text_right(UI_W - UI_MARGIN, y, line, UF_12, GFX_BLACK);
  y += 14;
  ui_text(UI_MARGIN, y, title, UF_12, GFX_BLACK);
  y += 20;
  if (del) {
    ui_text(UI_MARGIN, y, "delete this file?", UF_14B, GFX_BLACK);
    ui_text(UI_MARGIN, y + 18, "check the black band", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 31, "at the top, then", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 44, "hold B4 (0.7 s)", UF_12, GFX_BLACK);
    ui_text(UI_MARGIN, y + 64, "B3: keep it", UF_12, GFX_BLACK);
    ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                      { "KEEP", UK_NORMAL, -1 }, { "hold: DELETE", UK_PRIMARY, -1 } };
    ui_softkeys(k);
    return;
  }
  ui_text(UI_MARGIN, y, "the content stays on", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 13, "the device: ENTRY", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 26, "opens it, or show", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 39, "it on the drive", UF_12, GFX_BLACK);
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { "ENTRY", UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 },
                    { "BACK", UK_NORMAL, -1 }, { "DELETE", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void ui_drive_state(char *out, unsigned max)
{
  static const char *const m[] = { "list", "file", "delete", "incoming" };
  snprintf(out, max, "mode %s, row %u, file %s (#%u)", m[d.mode], d.sel + 1u, d.mode == D_LIST ? "-" : d.name, d.id);
}

void ui_drive_render(bool full)
{
  (void)full;
  if (d.mode == D_LIST) render_list();
  else if (d.mode == D_INCOMING) render_incoming();
  else render_file();
}

/* The opened file is still the same vault file (a scan after a change may have moved or removed it). */
static bool file_still_there(void)
{
  int n = vdrive_file_count();
  for (int i = 0; i < n; i++) {
    uint16_t id, size;
    char name[VDRIVE_NAME_MAX + 1u];
    if (vdrive_file((uint8_t)i, &id, &size, name) && id == d.id && strcmp(name, d.name) == 0) return true;
  }
  return false;
}

void ui_drive_event(const button_evt_t *e)
{
  if (vault_key() == NULL) {
    kconfirm_cancel();
    ui_go(UI_LOCK, true);
    return;
  }
  bool shortp = e->type == BTN_EVT_SHORT, longp = e->type == BTN_EVT_LONG;
  int n = vdrive_file_count();
  if (d.mode == D_INCOMING) {
    char name[VDRIVE_NAME_MAX + 1u];
    uint16_t size = 0;
    bool big = false;
    bool have = vdrive_incoming(name, &size, &big);
    if (shortp && e->button == 3) {
      vdrive_incoming_drop();
      d.mode = D_LIST;
      ui_go(d.incoming_back, false);
    } else if (longp && e->button == 4 && have && !big) {
      uint16_t id = 0;
      vlog_result_t r = vdrive_incoming_save(&id);
      d.mode = D_LIST;
      ui_vault_mark_dirty();
      if (r == VLOG_OK) ui_message("drive", "saved in the vault", name, "menu > drive files", UI_DRIVE, 2500u);
      else ui_message("drive", "not saved", vlog_result_name(r), "", UI_DRIVE, 2500u);
    }
    return;
  }
  if (d.mode == D_LIST) {
    if (shortp && e->button == 3) {
      ui_go(back_to, false);
    } else if (shortp && e->button == 1 && d.sel > 0u) {
      d.sel--;
      ui_redraw();
    } else if (shortp && e->button == 2 && n > 0 && d.sel + 1 < n) {
      d.sel++;
      ui_redraw();
    } else if (shortp && e->button == 4 && n > 0 && vdrive_file(d.sel, &d.id, &d.size, d.name)) {
      d.mode = D_FILE;
      ui_redraw();
    } else if (longp && e->button == 4 && vdrive_files_shown()) {
      vdrive_files_hide();
      ui_redraw();
    } else if (longp && e->button == 4 && n > 0) {
      vdrive_files_show();               /* the drive is re-inserted with the files in a moment */
      ui_redraw();
    }
    return;
  }
  if (d.mode == D_FILE) {
    if (shortp && e->button == 3) {
      d.mode = D_LIST;
      ui_redraw();
    } else if (shortp && e->button == 1) {
      (void)ui_open_entry(d.id);
    } else if (shortp && e->button == 4) {
      if (!file_still_there()) {
        d.mode = D_LIST;
        ui_redraw();
        return;
      }
      d.mode = D_DELETE;
      kconfirm_arm(KC_OP_DELETE, d.id);
      ui_redraw();
    }
    return;
  }
  /* D_DELETE */
  if (shortp && e->button == 3) {
    kconfirm_cancel();
    d.mode = D_FILE;
    ui_redraw();
  } else if (longp && e->button == 4) {
    vlog_result_t r = file_still_there() ? vlog_delete(d.id) : VLOG_ERR_NOT_FOUND;
    kconfirm_cancel();
    d.mode = D_LIST;
    if (r == VLOG_OK) {
      ui_vault_mark_dirty();
      ui_message("drive", "file deleted", d.name, "", UI_DRIVE, 2000u);
    } else {
      ui_message("drive", "not deleted", r == VLOG_ERR_LOCKED ? "hold not seen" : vlog_result_name(r), "", UI_DRIVE,
                 2500u);
    }
  }
}
