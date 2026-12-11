/* Falling-blocks game screen, see tetris.h; game logic in tetris_logic.c. */
#include "tetris.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "display.h"
#include "games.h"
#include "main.h"
#include "tetris_logic.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define CELL      10
#define WELL_X    1               /* inner well: x 1..100, y 18..217 */
#define WELL_Y    UI_TOP
#define SIDE_X    104
#define PREV_CELL 5

static struct {
  bool on;
  uint32_t t_step;
  uint32_t best;                  /* best score since boot (RAM only) */
  tt_game_t g;
} t;

static void new_game(void)
{
  uint32_t seed = 0;
  (void)crypto_random(&seed, sizeof(seed));   /* 0 on failure: the logic uses a constant */
  tt_new(&t.g, seed);
  t.t_step = HAL_GetTick();
  t.on = true;
}

void tetris_open(void)
{
  if (vault_state() != VAULT_UNLOCKED) return;
  new_game();
  games_set(GAME_TETRIS);
  ui_go(UI_GAME, false);
}

void tetris_stop(void)
{
  if (t.g.score > t.best) t.best = t.g.score;
  memset(&t.g, 0, sizeof(t.g));
  t.on = false;
}

static void quit(void)
{
  tetris_stop();
  ui_menu_open();
}

/* ------------------------------------------------------------------ */

static void draw_cell(int x, int y, uint8_t v, bool falling)
{
  int px = WELL_X + x * CELL + 1, py = WELL_Y + y * CELL + 1;
  if (!v) return;
  if (falling) {                  /* the falling piece: outline + core, locked blocks are solid */
    gfx_rect(px, py, CELL - 2, CELL - 2, GFX_BLACK);
    gfx_fill_rect(px + 2, py + 2, CELL - 6, CELL - 6, GFX_BLACK);
  } else {
    gfx_fill_rect(px, py, CELL - 2, CELL - 2, GFX_BLACK);
  }
}

void tetris_render(bool full)
{
  (void)full;
  char s[16];
  snprintf(s, sizeof(s), "%lu", (unsigned long)t.g.score);
  ui_status_bar("tetris", s, false);
  gfx_rect(WELL_X - 1, WELL_Y - 1, TT_W * CELL + 2, TT_H * CELL + 2, GFX_BLACK);
  for (int y = 0; y < TT_H; y++) {
    for (int x = 0; x < TT_W; x++) {
      uint8_t v = tt_cell(&t.g, x, y);
      draw_cell(x, y, v, v != 0u && t.g.cell[y][x] == 0u);
    }
  }
  /* right column: next piece, lines, level, best */
  ui_text(SIDE_X, WELL_Y + 2, "next", UF_12, GFX_BLACK);
  for (int y = 0; y < 2; y++)
    for (int x = 0; x < 4; x++)
      if (tt_shape_cell(t.g.next, 0, x, y))
        gfx_fill_rect(SIDE_X + x * PREV_CELL, WELL_Y + 18 + y * PREV_CELL, PREV_CELL - 1, PREV_CELL - 1, GFX_BLACK);
  ui_text(SIDE_X, WELL_Y + 36, "rows", UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%u", t.g.lines);
  ui_text(SIDE_X, WELL_Y + 49, s, UF_12, GFX_BLACK);
  ui_text(SIDE_X, WELL_Y + 68, "lvl", UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%u", t.g.level);
  ui_text(SIDE_X, WELL_Y + 81, s, UF_12, GFX_BLACK);
  ui_text(SIDE_X, WELL_Y + 100, "best", UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%lu", (unsigned long)(t.g.score > t.best ? t.g.score : t.best));
  ui_text(SIDE_X, WELL_Y + 113, s, UF_12, GFX_BLACK);

  if (t.g.over) {
    gfx_fill_rect(8, 90, 86, 50, GFX_WHITE);
    gfx_rect(8, 90, 86, 50, GFX_BLACK);
    ui_text_center(97, "GAME OVER", UF_14B, GFX_BLACK);
    snprintf(s, sizeof(s), "score %lu", (unsigned long)t.g.score);
    ui_text_center(118, s, UF_12, GFX_BLACK);
    ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { "QUIT", UK_NORMAL, -1 },
                      { NULL, UK_NORMAL, -1 }, { "AGAIN", UK_PRIMARY, -1 } };
    ui_softkeys(k);
    return;
  }
  ui_text(UI_MARGIN, WELL_Y + TT_H * CELL + 6, "B2+B3 together: quit", UF_12, GFX_BLACK);
  /* top row drop (B1) / turn (B4), bottom row left (B2) / right (B3) */
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { "DROP", UK_PRIMARY, -1 }, { "LEFT", UK_NORMAL, -1 },
                    { "RIGHT", UK_NORMAL, -1 }, { "TURN", UK_NORMAL, -1 } };
  ui_softkeys(k);
}

void tetris_event(const button_evt_t *e)
{
  if (!t.on || vault_state() != VAULT_UNLOCKED) {
    quit();
    return;
  }
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(2) | BUTTON_MASK(3))) {   /* both lower keys */
    quit();
    return;
  }
  if (e->type != BTN_EVT_SHORT) return;
  if (t.g.over) {
    if (e->button == 4) { new_game(); ui_redraw(); }
    else if (e->button == 2) quit();
    return;
  }
  bool changed = false;
  switch (e->button) {                        /* B1 drop, B2 left, B3 right, B4 turn */
    case 1: tt_drop(&t.g); t.t_step = HAL_GetTick(); changed = true; break;
    case 2: changed = tt_move(&t.g, -1); break;
    case 3: changed = tt_move(&t.g, 1); break;
    case 4: changed = tt_rotate(&t.g); break;
    default: break;
  }
  if (changed) ui_redraw();
}

void tetris_tick(void)
{
  if (!t.on) {
    if (ui_current() == UI_GAME) ui_menu_open();   /* came back after a request: the game is over */
    return;
  }
  if (vault_state() != VAULT_UNLOCKED) {      /* the vault closed under the game: full UI lock */
    tetris_stop();
    if (ui_current() == UI_GAME) ui_lock();
    return;
  }
  if (ui_current() != UI_GAME) {              /* lock, idle screen, companion request: end now */
    tetris_stop();
    return;
  }
  uint32_t now = HAL_GetTick();
  if (t.g.over || display_busy() || now - t.t_step < tt_gravity_ms(&t.g)) return;
  t.t_step = now;
  (void)tt_step(&t.g);
  ui_redraw();
}

/* ------------------------------------------------------------------ */

void tetris_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "start";
  if (strcmp(sub, "start") == 0) {
    if (vault_state() != VAULT_UNLOCKED) {
      console_puts("tetris: unlock the vault first\n");
      return;
    }
    ui_screen_t cur = ui_current();
    if (cur != UI_LIST && cur != UI_MENU && cur != UI_GAME) {
      console_printf("tetris: open the entry list or the menu first (screen %s)\n", ui_screen_name());
      return;
    }
    tetris_open();
    console_puts("tetris: started (B1 drop, B2 left, B3 right, B4 turn, B2+B3 quits)\n");
  } else if (strcmp(sub, "state") == 0) {
    console_printf("tetris: %s, score %lu, lines %u, level %u, next %u%s\n", t.on ? "running" : "off",
                   (unsigned long)t.g.score, t.g.lines, t.g.level, t.g.next, t.g.over ? ", GAME OVER" : "");
    if (!t.on) return;
    for (int y = 0; y < TT_H; y++) {
      char row[TT_W + 3];
      row[0] = '|';
      for (int x = 0; x < TT_W; x++) {
        uint8_t v = tt_cell(&t.g, x, y);
        row[x + 1] = !v ? '.' : t.g.cell[y][x] ? '#' : '@';
      }
      row[TT_W + 1] = '|';
      row[TT_W + 2] = '\0';
      console_printf("  %s\n", row);
    }
  } else if (strcmp(sub, "quit") == 0) {
    if (t.on && ui_current() == UI_GAME) quit(); else tetris_stop();
    console_puts("tetris: off\n");
  } else {
    console_puts("usage: tetris [start|state|quit]\n");
  }
}
