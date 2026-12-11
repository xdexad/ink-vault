/* "firewall" game screen, see firewall.h; game logic in firewall_logic.c. */
#include "firewall.h"

#include <stdio.h>
#include <string.h>

#include "console.h"
#include "crypto.h"
#include "display.h"
#include "firewall_logic.h"
#include "games.h"
#include "main.h"
#include "ui.h"
#include "ui_internal.h"
#include "vault.h"

#define CELL    8
#define FIELD_Y UI_TOP                    /* grid: y 18..209 */
#define INFO_Y  (FIELD_Y + FW_H * CELL + 3)

static struct {
  bool on, paused;
  uint32_t t_step;
  uint32_t best;                          /* best score since boot (RAM only) */
  fw_game_t g;
} f;

/* 8 x 8 sprites, two frames where they move; '#' = black. Original drawings for this game. */
typedef const char *const sprite_t[8];
static sprite_t WORM[2] = {
  { "........", "......##", ".##...#.", "#..#.#..", "#...#...", "........", "........", "........" },
  { "........", "........", "......##", ".##..#..", "#..##...", "#.......", "........", "........" },
};
static sprite_t HOOK[2] = {
  { "...##...", "....#...", "....#...", "#...#...", "##..#...", ".#..#...", "..##....", "........" },
  { "..##....", "...#....", "....#...", "#...#...", "##..#...", ".#..#...", "..##....", "........" },
};
static sprite_t BUG[2] = {
  { "..#..#..", "...##...", ".######.", "##.##.##", ".######.", "#.####.#", "..#..#..", ".#....#." },
  { ".#....#.", "...##...", ".######.", "##.##.##", ".######.", ".######.", "#.#..#.#", "#......#" },
};
static sprite_t CANNON = { "...##...", "...##...", "..####..", ".######.", "##.##.##", "###..###", "########", "########" };
static sprite_t BURST = { "#..#..#.", ".#.#.#..", "..###...", "###.###.", "..###...", ".#.#.#..", "#..#..#.", "........" };
static sprite_t PACKET = { "........", "########", "##....##", "#.#..#.#", "#..##..#", "#......#", "########", "........" };
static sprite_t BRICK[2] = {
  { "#.#.#.#.", ".#...#..", "#.#.#.#.", "...#...#", "#.#.#.#.", ".#...#..", "#.#.#.#.", "...#...#" },   /* 1 hit left */
  { "########", "#...#...", "########", "..#...#.", "########", "#...#...", "########", "..#...#." },
};

static void sprite(sprite_t s, int cx, int cy, bool invert)
{
  int x0 = cx * CELL, y0 = FIELD_Y + cy * CELL;
  if (invert) gfx_fill_rect(x0, y0, CELL, CELL, GFX_BLACK);
  for (int y = 0; y < 8; y++)
    for (int x = 0; x < 8; x++)
      if (s[y][x] == '#') gfx_pixel(x0 + x, y0 + y, invert ? GFX_WHITE : GFX_BLACK);
}

static void new_game(void)
{
  uint32_t seed = 0;
  (void)crypto_random(&seed, sizeof(seed));   /* 0 on failure: the logic uses a constant */
  fw_new(&f.g, seed);
  f.t_step = HAL_GetTick();
  f.paused = false;
  f.on = true;
}

void firewall_open(void)
{
  if (vault_state() != VAULT_UNLOCKED) return;
  new_game();
  games_set(GAME_FIREWALL);
  ui_go(UI_GAME, false);
}

void firewall_stop(void)
{
  if (f.g.score > f.best) f.best = f.g.score;
  memset(&f.g, 0, sizeof(f.g));
  f.on = false;
}

static void quit(void)
{
  firewall_stop();
  ui_menu_open();
}

/* ------------------------------------------------------------------ */

void firewall_render(bool full)
{
  (void)full;
  char s[24];
  const fw_game_t *g = &f.g;
  snprintf(s, sizeof(s), "%lu", (unsigned long)g->score);
  ui_status_bar("firewall", s, false);
  unsigned fr = g->steps & 1u;
  for (int y = 0; y < FW_H; y++)
    for (int x = 0; x < FW_W; x++) {
      int k = fw_enemy_at(g, x, y);
      if (k == 0) sprite(WORM[fr], x, y, false);
      else if (k == 1) sprite(HOOK[fr], x, y, false);
      else if (k >= 2) sprite(BUG[fr], x, y, false);
    }
  for (int r = 0; r < 2; r++)
    for (int x = 0; x < FW_W; x++)
      if (g->wall[r][x]) sprite(BRICK[g->wall[r][x] >= FW_WALL_HP ? 1 : 0], x, FW_WALL_Y + r, false);
  if (g->bonus.on) sprite(PACKET, g->bonus.x, g->bonus.y, false);
  if (g->last_kill && fw_enemy_at(g, g->kill_x, g->kill_y) < 0) sprite(BURST, g->kill_x, g->kill_y, false);
  for (int b = 0; b < FW_BOMBS; b++) {        /* a falling bug: a short zigzag */
    if (!g->bomb[b].on) continue;
    int x0 = g->bomb[b].x * CELL + 3, y0 = FIELD_Y + g->bomb[b].y * CELL;
    for (int i = 0; i < 7; i++) gfx_pixel(x0 + ((i + (int)fr) % 3 == 1 ? 1 : 0), y0 + i, GFX_BLACK);
  }
  if (g->shot.on) gfx_fill_rect(g->shot.x * CELL + 3, FIELD_Y + g->shot.y * CELL + 1, 2, 6, GFX_BLACK);
  sprite(CANNON, g->px, FW_H - 1, g->hit != 0u);   /* inverted right after a hit */
  gfx_hline(0, FIELD_Y + FW_H * CELL + 1, UI_W, GFX_BLACK);

  snprintf(s, sizeof(s), "wave %u", g->wave);
  ui_text(UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "lives %u", g->lives);
  ui_text_right(UI_W - UI_MARGIN, INFO_Y, s, UF_12, GFX_BLACK);
  snprintf(s, sizeof(s), "best %lu", (unsigned long)(g->score > f.best ? g->score : f.best));
  ui_text(UI_MARGIN, INFO_Y + 13, s, UF_12, GFX_BLACK);

  if (g->over || f.paused) {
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
  /* top row pause (B1) / fire (B4), bottom row left (B2) / right (B3); B2+B3 together quits */
  ui_key_t k[5] = { { NULL, UK_NORMAL, -1 }, { f.paused ? "GO" : "PAUSE", UK_NORMAL, -1 }, { "LEFT", UK_NORMAL, -1 },
                    { "RIGHT", UK_NORMAL, -1 }, { "FIRE", UK_PRIMARY, -1 } };
  ui_softkeys(k);
}

void firewall_event(const button_evt_t *e)
{
  if (!f.on || vault_state() != VAULT_UNLOCKED) {
    quit();
    return;
  }
  if (e->type == BTN_EVT_CHORD && e->mask == (BUTTON_MASK(2) | BUTTON_MASK(3))) {   /* both lower keys */
    quit();
    return;
  }
  bool shortp = e->type == BTN_EVT_SHORT, step = shortp || e->type == BTN_EVT_REPEAT;
  if (f.g.over) {
    if (shortp && e->button == 4) { new_game(); ui_redraw(); }
    else if (shortp && e->button == 2) quit();
    return;
  }
  if (shortp && e->button == 1) {
    f.paused = !f.paused;
    f.t_step = HAL_GetTick();
    ui_redraw();
    return;
  }
  if (f.paused) return;
  bool changed = false;
  if (step && e->button == 2) changed = fw_move(&f.g, -1);
  else if (step && e->button == 3) changed = fw_move(&f.g, 1);
  else if (step && e->button == 4) changed = fw_fire(&f.g);
  if (changed) ui_redraw();
}

void firewall_tick(void)
{
  if (!f.on) {
    if (ui_current() == UI_GAME) ui_menu_open();   /* came back after a request: the game is over */
    return;
  }
  if (vault_state() != VAULT_UNLOCKED) {      /* the vault closed under the game: full UI lock */
    firewall_stop();
    if (ui_current() == UI_GAME) ui_lock();
    return;
  }
  if (ui_current() != UI_GAME) {              /* lock, idle screen, companion request: end now */
    firewall_stop();
    return;
  }
  uint32_t now = HAL_GetTick();
  if (f.g.over || f.paused || display_busy() || now - f.t_step < fw_period_ms(&f.g)) return;
  f.t_step = now;
  fw_step(&f.g);
  if (f.g.over && f.g.score > f.best) f.best = f.g.score;
  ui_redraw();
}

/* ------------------------------------------------------------------ */

static char cell_char(const fw_game_t *g, int x, int y)
{
  int k = fw_enemy_at(g, x, y);
  if (k >= 0) return "WHB"[k];
  if (g->shot.on && g->shot.x == x && g->shot.y == y) return '|';
  for (int b = 0; b < FW_BOMBS; b++)
    if (g->bomb[b].on && g->bomb[b].x == x && g->bomb[b].y == y) return 'v';
  if (g->bonus.on && g->bonus.x == x && g->bonus.y == y) return '@';
  if ((y == FW_WALL_Y || y == FW_WALL_Y + 1) && g->wall[y - FW_WALL_Y][x])
    return g->wall[y - FW_WALL_Y][x] >= FW_WALL_HP ? '=' : '-';
  if (y == FW_H - 1 && x == g->px) return '^';
  return '.';
}

void firewall_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "start";
  if (strcmp(sub, "start") == 0) {
    if (vault_state() != VAULT_UNLOCKED) {
      console_puts("firewall: unlock the vault first\n");
      return;
    }
    ui_screen_t cur = ui_current();
    if (cur != UI_LIST && cur != UI_MENU && cur != UI_GAME) {
      console_printf("firewall: open the entry list or the menu first (screen %s)\n", ui_screen_name());
      return;
    }
    firewall_open();
    console_puts("firewall: started (B2 left, B3 right, B4 fire, B1 pause, B2+B3 quits)\n");
  } else if (strcmp(sub, "state") == 0) {
    const fw_game_t *g = &f.g;
    console_printf("firewall: %s, score %lu, wave %u, lives %u, enemies %d, cannon %d, step %lu%s%s\n",
                   f.on ? "running" : "off", (unsigned long)g->score, g->wave, g->lives, fw_alive(g), g->px,
                   (unsigned long)g->steps, f.paused ? ", PAUSED" : "", g->over ? ", GAME OVER" : "");
    if (!f.on) return;
    for (int y = 0; y < FW_H; y++) {
      char row[FW_W + 3];
      row[0] = '|';
      for (int x = 0; x < FW_W; x++) row[x + 1] = cell_char(g, x, y);
      row[FW_W + 1] = '|';
      row[FW_W + 2] = '\0';
      console_printf("  %s\n", row);
    }
  } else if (strcmp(sub, "quit") == 0) {
    if (f.on && ui_current() == UI_GAME) quit(); else firewall_stop();
    console_puts("firewall: off\n");
  } else {
    console_puts("usage: firewall [start|state|quit]\n");
  }
}
