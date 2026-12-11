/* "defrag" game screen, see defrag.h; game logic in defrag_logic.c. */
#include "defrag.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "defrag_logic.h"
#include "display.h"
#include "games.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define CELL    8
#define FIELD_Y UI_TOP                    /* grid: y 18..209 */
#define INFO_Y  (FIELD_Y + DF_H * CELL + 3)

static struct {
  bool on, paused;
  uint32_t t_step;
  uint32_t best;                          /* best score since boot (RAM only) */
  df_game_t g;
} d;

/* Original drawings for this game: 16 x 8 blocks, an 8 x 8 ball and burst; '#' = black. */
typedef const char *const block_t[8];
static block_t SOLID = {                   /* two hits left: a dense, still encrypted block */
  "################", "#.#.#.#.#.#.#.##", "################", "##.#.#.#.#.#.#.#",
  "################", "#.#.#.#.#.#.#.##", "################", "................" };
static block_t FRAG = {                    /* one hit left: a loose fragment */
  "################", "#..............#", "#.##..##..##...#", "#..............#",
  "#...##..##..##.#", "#..............#", "################", "................" };
static block_t BAD = {                     /* a bad sector: never breaks */
  "################", "##............##", "#.##........##.#", "#...###..###...#",
  "#...###..###...#", "#.##........##.#", "################", "................" };
typedef const char *const sprite_t[8];
static sprite_t BALL = { "........", "..####..", ".######.", ".######.", ".######.", ".######.", "..####..", "........" };
static sprite_t BURST = { "#..#..#.", ".#.#.#..", "..###...", "###.###.", "..###...", ".#.#.#..", "#..#..#.", "........" };

static void bitmap(const char *const *rows, int w, int px, int py)
{
  for (int y = 0; y < 8; y++)
    for (int x = 0; x < w; x++)
      if (rows[y][x] == '#') gfx_pixel(px + x, py + y, GFX_BLACK);
}

static void new_game(void)
{
  uint32_t seed = 0;
  (void)crypto_random(&seed, sizeof(seed));   /* 0 on failure: the logic uses a constant */
  df_new(&d.g, seed);
  d.t_step = HAL_GetTick();
  d.paused = false;
  d.on = true;
}

void defrag_open(void)
{
  if (vault_state() != VAULT_UNLOCKED) return;
  new_game();
  games_set(GAME_DEFRAG);
  ui_go(UI_GAME, false);
}

void defrag_stop(void)
{
  if (d.g.score > d.best) d.best = d.g.score;
  memset(&d.g, 0, sizeof(d.g));
  d.on = false;
}

static void quit(void)
{
  defrag_stop();
  ui_menu_open();
}

/* ------------------------------------------------------------------ */

void defrag_render(bool full)
{
  (void)full;
  char s[24];
  const df_game_t *g = &d.g;
  snprintf(s, sizeof(s), "%lu", (unsigned long)g->score);
  ui_status_bar("defrag", s, false);
  for (int r = 0; r < DF_ROWS; r++)
    for (int c = 0; c < DF_COLS; c++) {
      uint8_t b = g->block[r][c];
      if (!b) continue;
      bitmap(b == DF_BAD ? BAD : b >= 2u ? SOLID : FRAG, 16, c * 2 * CELL, FIELD_Y + (DF_TOP + r) * CELL);
    }
  if (g->hit_x >= 0 && !df_block_at(g, g->hit_x, g->hit_y))
    bitmap(BURST, 8, g->hit_x * CELL, FIELD_Y + g->hit_y * CELL);
  if (!g->over) bitmap(BALL, 8, g->bx * CELL, FIELD_Y + g->by * CELL);
  /* the read head: a bar with a gap in the middle, inverted right after a lost ball */
  int hx = g->px * CELL, hy = FIELD_Y + (DF_H - 1) * CELL + 1;
  gfx_fill_rect(hx, hy, DF_PAD * CELL, 6, GFX_BLACK);
  if (!g->lost) gfx_fill_rect(hx + DF_PAD * CELL / 2 - 3, hy + 2, 6, 2, GFX_WHITE);
  else gfx_fill_rect(hx + 2, hy + 2, DF_PAD * CELL - 4, 2, GFX_WHITE);
  gfx_hline(0, FIELD_Y + DF_H * CELL + 1, UI_W, GFX_BLACK);

  snprintf(s, sizeof(s), "level %u", g->level);
  ui_text(UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "balls %u", g->lives);
  ui_text_right(UI_W - UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "best %lu", (unsigned long)(g->score > d.best ? g->score : d.best));
  ui_text(UI_MARGIN, INFO_Y + 13, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "%d left", df_left(g));
  ui_text_right(UI_W - UI_MARGIN, INFO_Y + 13, s, UF_12, GFX_BLACK);

  if (g->over || d.paused) {
    gfx_fill_rect(10, 80, 108, 50, GFX_WHITE);
    gfx_rect(10, 80, 108, 50, GFX_BLACK);
    ui_text_center(87, g->over ? "GAME OVER" : "PAUSED", UF_14B, GFX_BLACK);
    if (g->over) snprintf(s, sizeof(s), "score %lu", (unsigned long)g->score);
    else snprintf(s, sizeof(s), "B1 continues");
    ui_text_center(108, s, UF_12, GFX_BLACK);
  }
  if (g->over) {
    ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { NULL, UK_NORMAL, -1 }, { "QUIT", UK_NORMAL, -1 },
                      { NULL, UK_NORMAL, -1 }, { "AGAIN", UK_PRIMARY, -1 } };
    ui_softkeys(k);
    return;
  }
  /* top row pause (B1) / launch (B4), bottom row left (B2) / right (B3); B2+B3 together quits */
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { d.paused ? "GO" : "PAUSE", UK_NORMAL, -1 }, { "LEFT", UK_NORMAL, -1 },
                    { "RIGHT", UK_NORMAL, -1 }, { g->stuck ? "LAUNCH" : NULL, UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void defrag_event(const button_evt_t *e)
{
  if (!d.on || vault_state() != VAULT_UNLOCKED) {
    quit();
    return;
  }
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(2) | BUTTON_MASK(3))) {   /* both lower keys */
    quit();
    return;
  }
  bool shortp = e->type == BTN_EVT_SHORT, step = shortp || e->type == BTN_EVT_REPEAT;
  if (d.g.over) {
    if (shortp && e->button == 4) { new_game(); ui_redraw(); }
    else if (shortp && e->button == 2) quit();
    return;
  }
  if (shortp && e->button == 1) {
    d.paused = !d.paused;
    d.t_step = HAL_GetTick();
    ui_redraw();
    return;
  }
  if (d.paused) return;
  bool changed = false;
  if (step && e->button == 2) changed = df_move(&d.g, -1);
  else if (step && e->button == 3) changed = df_move(&d.g, 1);
  else if (shortp && e->button == 4) {
    changed = df_launch(&d.g);
    if (changed) d.t_step = HAL_GetTick();
  }
  if (changed) ui_redraw();
}

void defrag_tick(void)
{
  if (!d.on) {
    if (ui_current() == UI_GAME) ui_menu_open();   /* came back after a request: the game is over */
    return;
  }
  if (vault_state() != VAULT_UNLOCKED) {      /* the vault closed under the game: full UI lock */
    defrag_stop();
    if (ui_current() == UI_GAME) ui_lock();
    return;
  }
  if (ui_current() != UI_GAME) {              /* lock, idle screen, companion request: end now */
    defrag_stop();
    return;
  }
  uint32_t now = HAL_GetTick();
  if (d.g.over || d.paused || d.g.stuck || display_busy() || now - d.t_step < df_period_ms(&d.g)) return;
  d.t_step = now;
  df_step(&d.g);
  if (d.g.over && d.g.score > d.best) d.best = d.g.score;
  ui_redraw();
}

/* ------------------------------------------------------------------ */

static char cell_char(const df_game_t *g, int x, int y)
{
  if (!g->over && x == g->bx && y == g->by) return 'o';
  unsigned b = df_block_at(g, x, y);
  if (b) return b == DF_BAD ? 'X' : (char)('0' + b);
  if (y == DF_H - 1 && x >= g->px && x < g->px + DF_PAD) return '=';
  return '.';
}

void defrag_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "start";
  if (strcmp(sub, "start") == 0) {
    if (vault_state() != VAULT_UNLOCKED) {
      console_puts("defrag: unlock the vault first\n");
      return;
    }
    ui_screen_t cur = ui_current();
    if (cur != UI_LIST && cur != UI_MENU && cur != UI_GAME) {
      console_printf("defrag: open the entry list or the menu first (screen %s)\n", ui_screen_name());
      return;
    }
    defrag_open();
    console_puts("defrag: started (B2 left, B3 right, B4 launch, B1 pause, B2+B3 quits)\n");
  } else if (strcmp(sub, "state") == 0) {
    const df_game_t *g = &d.g;
    console_printf("defrag: %s, score %lu, level %u, balls %u, blocks %d, head %d, ball %d %d %s, step %lu%s%s\n",
                   d.on ? "running" : "off", (unsigned long)g->score, g->level, g->lives, df_left(g), g->px,
                   g->bx, g->by, g->stuck ? "resting" : "moving", (unsigned long)g->steps,
                   d.paused ? ", PAUSED" : "", g->over ? ", GAME OVER" : "");
    if (!d.on) return;
    for (int y = 0; y < DF_H; y++) {
      char row[DF_W + 3];
      row[0] = '|';
      for (int x = 0; x < DF_W; x++) row[x + 1] = cell_char(g, x, y);
      row[DF_W + 1] = '|';
      row[DF_W + 2] = '\0';
      console_printf("  %s\n", row);
    }
  } else if (strcmp(sub, "quit") == 0) {
    if (d.on && ui_current() == UI_GAME) quit(); else defrag_stop();
    console_puts("defrag: off\n");
  } else {
    console_puts("usage: defrag [start|state|quit]\n");
  }
}
