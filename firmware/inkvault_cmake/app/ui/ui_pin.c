/* Grid PIN entry :
 * a random 4x4 grid of the hex symbols 0-9 A-F is shown; the user presses
 * the button of the symbol's ROW, then the button of its COLUMN. Buttons map
 * to rows/columns by their position in the 2x2 block (quadrant markers on
 * screen and soft keys). The grid is reshuffled with the TRNG for every
 * symbol, so watching the fingers reveals nothing.
 *
 * Left chord (B1+B2) = back (undo row choice or last symbol); right chord
 * (B3+B4) = cancel. The entered symbols are never drawn.
 *
 * Change PIN (settings): the current PIN is checked like an unlock (the
 * vault is locked and unlocked again, so a wrong PIN costs an attempt and
 * leaves the vault locked), then the new PIN is entered twice. */
#include <string.h>

#include "crypto.h"
#include "ui_internal.h"
#include "vault.h"

#define PIN_LEN  VAULT_PIN_LEN
#define CELL     25
#define GRID_X   24
#define GRID_Y   66

static const char hex[] = "0123456789ABCDEF";

static struct {
  ui_pin_mode_t mode;
  ui_screen_t after;
  uint8_t grid[16];      /* symbol value at each cell */
  char pin[PIN_LEN + 1];
  char first[PIN_LEN + 1];
  uint8_t n;
  int8_t row;            /* -1 = choosing a row */
  bool mismatch;         /* create: the two entries differed */
} p;

static void wipe(void)
{
  crypto_wipe(p.pin, sizeof(p.pin));
  crypto_wipe(p.first, sizeof(p.first));
  crypto_wipe(p.grid, sizeof(p.grid));
  p.n = 0;
  p.row = -1;
}

/* Unbiased random index below n (n <= 16) from TRNG bytes. */
static uint8_t rand_below(uint8_t n)
{
  /* limit must be 16-bit: for n = 16 it is 256 (an 8-bit limit would be 0 and
   * the loop would never end). */
  uint16_t limit = (uint16_t)(256u - (256u % n));
  uint8_t r;
  do {
    if (!crypto_random(&r, 1)) r = 0;   /* RNG failure: deterministic but still a permutation */
  } while (r >= limit);
  return (uint8_t)(r % n);
}

static void shuffle(void)
{
  for (uint8_t i = 0; i < 16u; i++) p.grid[i] = i;
  for (uint8_t i = 15; i > 0; i--) {
    uint8_t j = rand_below((uint8_t)(i + 1u));
    uint8_t t = p.grid[i];
    p.grid[i] = p.grid[j];
    p.grid[j] = t;
  }
  p.row = -1;
}

void ui_pin_start(ui_pin_mode_t mode, ui_screen_t after_unlock)
{
  wipe();
  p.mode = mode;
  p.after = after_unlock;
  if (mode == PIN_CREATE1 || mode == PIN_CHANGE_OLD || mode == PIN_UPDATE || mode == PIN_DURESS1) p.mismatch = false;
  shuffle();
  ui_go(UI_PIN, false);
}

void ui_pin_cancel(void)
{
  wipe();
}

static void unlock_failed(vault_result_t r, ui_screen_t back)
{
  switch (r) {
    case VAULT_ERR_BAD_PIN:
      ui_go(UI_DENIED, true);
      break;
    case VAULT_ERR_WIPED: {
      /* the settings went with the vault: defaults, except the display mode
       * (not a secret), so geek mode shows Vix's ghost on the wiped screen */
      bool geek = ui_is_geek();
      ui_settings_load();
      ui_settings()->geek = geek;
      ui_go(UI_WIPED, true);
      break;
    }
    default:
      ui_message("unlock", "unlock FAILED", vault_result_name(r), "", back, 0);
      break;
  }
}

/* Change PIN: the three steps after the current PIN was entered. */
static void finish_change(void)
{
  if (p.mode == PIN_CHANGE_OLD) {
    vault_lock();                         /* check it exactly like an unlock */
    vault_result_t r = vault_unlock(p.pin);
    wipe();
    if (r != VAULT_OK) {
      ui_vault_on_lock();
      ui_gen_wipe();
      unlock_failed(r, UI_LOCK);
      return;
    }
    p.mode = PIN_CHANGE1;
    p.mismatch = false;
    shuffle();
    ui_redraw();
    return;
  }
  if (p.mode == PIN_CHANGE1) {
    memcpy(p.first, p.pin, sizeof(p.first));
    crypto_wipe(p.pin, sizeof(p.pin));
    p.n = 0;
    p.mode = PIN_CHANGE2;
    shuffle();
    ui_redraw();
    return;
  }
  bool same = crypto_equal(p.first, p.pin, PIN_LEN);
  vault_result_t r = same ? vault_change_pin(p.pin) : VAULT_ERR_PIN_FORMAT;
  wipe();
  if (!same) {
    p.mismatch = true;
    p.mode = PIN_CHANGE1;
    shuffle();
    ui_redraw();
  } else if (r == VAULT_OK) {
    ui_message("pin", "PIN changed", "use the new PIN", "from now on", UI_SETTINGS, 3000);
  } else {
    ui_message("pin", "change FAILED", vault_result_name(r), "old PIN still valid", UI_SETTINGS, 0);
  }
}

static void finish(void)
{
  p.pin[PIN_LEN] = '\0';
  if (p.mode == PIN_UPDATE) {
    vault_lock();                         /* check it exactly like an unlock (a wrong PIN counts) */
    vault_result_t r = vault_unlock(p.pin);
    wipe();
    if (r != VAULT_OK) {
      ui_vault_on_lock();
      ui_gen_wipe();
      unlock_failed(r, UI_LOCK);
      return;
    }
    ui_update_start();
    return;
  }
  if (p.mode == PIN_DURESS1) {
    memcpy(p.first, p.pin, sizeof(p.first));
    crypto_wipe(p.pin, sizeof(p.pin));
    p.n = 0;
    p.mode = PIN_DURESS2;
    shuffle();
    ui_redraw();
    return;
  }
  if (p.mode == PIN_DURESS2) {
    bool same = crypto_equal(p.first, p.pin, PIN_LEN);
    vault_result_t r = same ? vault_set_duress(p.pin) : VAULT_ERR_PIN_FORMAT;
    wipe();
    if (!same) {
      p.mismatch = true;
      p.mode = PIN_DURESS1;
      shuffle();
      ui_redraw();
    } else if (r == VAULT_OK) {
      ui_message("duress PIN", "duress PIN set", "it erases the vault,", "opens an empty one", UI_SETTINGS, 4000);
    } else {
      ui_message("duress PIN", "not set", vault_result_name(r), "", UI_SETTINGS, 0);
    }
    return;
  }
  if (p.mode >= PIN_CHANGE_OLD) {
    finish_change();
    return;
  }
  if (p.mode == PIN_CREATE1) {
    memcpy(p.first, p.pin, sizeof(p.first));
    crypto_wipe(p.pin, sizeof(p.pin));
    p.n = 0;
    p.mode = PIN_CREATE2;
    shuffle();
    ui_redraw();
    return;
  }
  if (p.mode == PIN_CREATE2) {
    bool same = crypto_equal(p.first, p.pin, PIN_LEN);
    vault_result_t r = same ? vault_create(p.pin) : VAULT_ERR_PIN_FORMAT;
    wipe();
    if (!same) {
      p.mismatch = true;
      p.mode = PIN_CREATE1;
      shuffle();
      ui_redraw();
    } else if (r == VAULT_OK) {
      ui_settings_mark();                 /* keep the current settings in the new vault */
      (void)ui_settings_commit(true);
      ui_vault_on_unlock();
      ui_message("vault", "vault created", "PIN set", "keep a backup!", UI_LIST, 4000);
    } else {
      ui_message("vault", "create FAILED", vault_result_name(r), "", UI_NOVAULT, 0);
    }
    return;
  }

  vault_result_t r = vault_unlock(p.pin);
  wipe();
  if (r == VAULT_OK) {
    ui_vault_on_unlock();
    if (p.after == UI_TOTP) ui_vault_open_totp(); else ui_go(UI_LIST, false);
  } else {
    unlock_failed(r, UI_LOCK);
  }
}

void ui_pin_event(const button_evt_t *e)
{
  if (e->type == BTN_EVT_CHORD) {
    if (e->mask == (BUTTON_MASK(1) | BUTTON_MASK(2))) {          /* back */
      if (p.row >= 0) {
        p.row = -1;
      } else if (p.n > 0u) {
        p.pin[--p.n] = 0;
        shuffle();
      }
      ui_redraw();
    } else if (e->mask == (BUTTON_MASK(3) | BUTTON_MASK(4))) {   /* cancel */
      bool change = p.mode >= PIN_CHANGE_OLD;
      wipe();
      if (change && vault_state() == VAULT_UNLOCKED) ui_go(UI_SETTINGS, false);
      else ui_go(vault_state() == VAULT_NONE ? UI_NOVAULT : UI_LOCK, false);
    }
    return;
  }
  if (e->type != BTN_EVT_SHORT) return;

  int q = ui_button_quad(e->button);
  if (p.row < 0) {
    p.row = (int8_t)q;
    ui_redraw();
    return;
  }
  p.pin[p.n++] = hex[p.grid[p.row * 4 + q]];
  if (p.n >= PIN_LEN) {
    finish();
  } else {
    shuffle();
    ui_redraw();
  }
}

void ui_pin_render(bool full)
{
  char s[24];
  static const char *const titles[] = { "unlock", "new PIN", "repeat PIN", "current PIN", "new PIN", "repeat PIN",
                                        "update: PIN", "duress PIN", "repeat duress" };
  const char *title = titles[p.mode];
  if (p.mode == PIN_UNLOCK || p.mode == PIN_CHANGE_OLD || p.mode == PIN_UPDATE) {
    s[0] = 't'; s[1] = 'r'; s[2] = 'i'; s[3] = 'e'; s[4] = 's'; s[5] = ' ';
    s[6] = (char)('0' + vault_attempts_left());
    s[7] = '\0';
  } else {
    strcpy(s, (p.mode == PIN_CREATE1 || p.mode == PIN_CHANGE1 || p.mode == PIN_DURESS1) ? "1/2" : "2/2");
  }
  ui_status_bar(title, s, false);

  /* "PIN" + progress boxes: filled = entered, underline = current */
  ui_text(UI_MARGIN, 20, "PIN", UF_16B, GFX_BLACK);
  for (uint8_t i = 0; i < PIN_LEN; i++) {
    int x = 34 + i * 15, y = 22;
    if (i < p.n) {
      gfx_fill_rect(x, y, 11, 11, GFX_BLACK);
    } else {
      gfx_rect(x, y, 11, 11, GFX_BLACK);
    }
    if (i == p.n) gfx_hline(x, y + 13, 11, GFX_BLACK);
  }
  if (p.mismatch && (p.mode == PIN_CREATE1 || p.mode == PIN_CHANGE1 || p.mode == PIN_DURESS1)) {
    ui_text(UI_MARGIN, 40, "PINs differ, retry", UF_12, GFX_BLACK);
  } else {
    ui_text(UI_MARGIN, 40, p.row < 0 ? "pick ROW of symbol" : "pick COLUMN", UF_12, GFX_BLACK);
  }

  /* markers: rows (left) while choosing a row, columns (top) afterwards */
  for (int i = 0; i < 4; i++) {
    if (p.row < 0) {
      ui_quad_icon(8, GRID_Y + i * CELL + 8, i, GFX_BLACK);
    } else {
      ui_quad_icon(GRID_X + i * CELL + 8, GRID_Y - 11, i, GFX_BLACK);
    }
  }
  for (int r = 0; r < 4; r++) {
    for (int c = 0; c < 4; c++) {
      int x = GRID_X + c * CELL, y = GRID_Y + r * CELL;
      char ch[2] = { hex[p.grid[r * 4 + c]], 0 };
      bool sel = (p.row == r);
      if (sel) {
        gfx_fill_rect(x + 1, y + 1, CELL - 2, CELL - 2, GFX_BLACK);
      } else if (p.row < 0) {
        gfx_rect(x, y, CELL + 1, CELL + 1, GFX_BLACK);
      } else {
        ui_hline_dotted(x, y, CELL);
        ui_hline_dotted(x, y + CELL, CELL);
        for (int k = 0; k < CELL; k += 2) {
          gfx_pixel(x, y + k, GFX_BLACK);
          gfx_pixel(x + CELL, y + k, GFX_BLACK);
        }
      }
      ui_text(x + (CELL - 12) / 2 + 1, y + 1, ch, UF_24B, sel ? GFX_WHITE : GFX_BLACK);
    }
  }

  int y = GRID_Y + 4 * CELL + 10;
  if (ui_is_geek()) {
    ui_asset(IVG_FOX_MINI, 0, UI_MARGIN, y, full, false);
    ui_text(24, y, "eyes covered :)", UF_12, GFX_BLACK);
  } else {
    ui_text(UI_MARGIN, y, "grid reshuffles", UF_12, GFX_BLACK);
  }
  ui_text(UI_MARGIN, y + 20, "B1+B2 back", UF_12, GFX_BLACK);
  ui_text(UI_MARGIN, y + 33, "B3+B4 cancel", UF_12, GFX_BLACK);

  const char *lbl = p.row < 0 ? "ROW" : "COL";
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { lbl, UK_NORMAL, UI_Q_B1 }, { lbl, UK_NORMAL, UI_Q_B2 },
                    { lbl, UK_NORMAL, UI_Q_B3 }, { lbl, UK_NORMAL, UI_Q_B4 } };
  ui_softkeys(k);
}

/* Development: the grid as shown on screen (row-major), for scripted tests. */
void ui_pin_debug_grid(char out[17])
{
  for (int i = 0; i < 16; i++) out[i] = hex[p.grid[i]];
  out[16] = '\0';
}
