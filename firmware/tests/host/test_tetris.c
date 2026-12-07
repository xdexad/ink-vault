/* Host tests for the falling-blocks game logic (app/games/tetris_logic.c):
 * shapes, rotation + wall kicks, collisions, line clears, scoring, game over,
 * and a random-play run that checks the well invariants.
 * Build and run: firmware/tests/host/run.sh (or the gcc line in run_tetris.sh) */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "tetris_logic.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static int count_shape(uint8_t k, uint8_t r)
{
  int n = 0;
  for (int y = 0; y < 4; y++)
    for (int x = 0; x < 4; x++) n += tt_shape_cell(k, r, x, y);
  return n;
}

/* Normalised cell set of a shape (shifted to the top-left), as a 16-bit mask. */
static unsigned norm(uint8_t k, uint8_t r, int rotate90)
{
  int xs[4], ys[4], n = 0;
  for (int y = 0; y < 4; y++)
    for (int x = 0; x < 4; x++)
      if (tt_shape_cell(k, r, x, y)) {
        xs[n] = rotate90 ? 3 - y : x;    /* clockwise: (x, y) -> (3 - y, x) */
        ys[n] = rotate90 ? x : y;
        n++;
      }
  int mx = 9, my = 9;
  for (int i = 0; i < n; i++) { if (xs[i] < mx) mx = xs[i]; if (ys[i] < my) my = ys[i]; }
  unsigned m = 0;
  for (int i = 0; i < n; i++) m |= 1u << ((ys[i] - my) * 4 + (xs[i] - mx));
  return m;
}

static void test_shapes(void)
{
  for (uint8_t k = 0; k < TT_PIECES; k++) {
    for (uint8_t r = 0; r < 4; r++) {
      CHECK(count_shape(k, r) == 4, "piece %u rot %u has %d cells", k, r, count_shape(k, r));
      CHECK(norm(k, r, 1) == norm(k, (uint8_t)((r + 1) & 3), 0), "piece %u rot %u -> %u is not a 90 degree turn", k, r,
            (r + 1) & 3);
    }
  }
}

static int filled(const tt_game_t *g)
{
  int n = 0;
  for (int y = 0; y < TT_H; y++)
    for (int x = 0; x < TT_W; x++) n += g->cell[y][x] != 0;
  return n;
}

static void test_moves_and_walls(void)
{
  tt_game_t g;
  tt_new(&g, 12345);
  g.piece = 0; g.rot = 0; g.px = 3; g.py = 0;          /* I, horizontal in row 1 of its box */
  int moves = 0;
  while (tt_move(&g, -1)) moves++;
  CHECK(g.px == 0 && moves == 3, "I stops at the left wall (px %d)", g.px);
  while (tt_move(&g, 1)) {}
  CHECK(g.px == 6, "I stops at the right wall (px %d)", g.px);
  /* vertical I at the right wall: rotating back to horizontal needs a kick */
  g.rot = 1; g.px = 7;                                  /* cells in column px+2 = 9 */
  CHECK(tt_cell(&g, 9, 0) && !tt_cell(&g, 8, 0), "vertical I in the last column");
  CHECK(tt_rotate(&g) && g.rot == 2 && g.px == 6, "wall kick to the left (px %d rot %u)", g.px, g.rot);
  /* blocked rotation: surround a vertical I so that no kick fits */
  tt_new(&g, 7);
  g.piece = 0; g.rot = 1; g.px = 3; g.py = 10;          /* column 5, rows 10..13 */
  for (int y = 10; y < 14; y++)
    for (int x = 0; x < TT_W; x++)
      if (x != 5) g.cell[y][x] = 1;
  CHECK(!tt_rotate(&g) && g.rot == 1, "rotation blocked in a one-wide shaft");
  CHECK(!tt_move(&g, -1) && !tt_move(&g, 1), "no sideways move in the shaft");
}

static void test_line_clear(void)
{
  tt_game_t g;
  tt_new(&g, 99);
  /* bottom 4 rows full except column 9; a vertical I drops into it: 4 lines */
  for (int y = TT_H - 4; y < TT_H; y++)
    for (int x = 0; x < 9; x++) g.cell[y][x] = 2;
  g.cell[TT_H - 5][0] = 3;                              /* one block above survives and falls 4 rows */
  g.piece = 0; g.rot = 1; g.px = 7; g.py = 0;           /* column 9 */
  tt_drop(&g);
  CHECK(g.last_clear == 4 && g.lines == 4, "four lines (%u)", g.last_clear);
  CHECK(filled(&g) == 1 && g.cell[TT_H - 1][0] == 3, "rows above moved down");
  CHECK(g.score >= 800u, "tetris scores 800 (+ drop) (%lu)", (unsigned long)g.score);
  /* single line in the middle of the stack keeps the rows below */
  tt_new(&g, 5);
  for (int x = 0; x < TT_W; x++) g.cell[TT_H - 1][x] = (x == 4) ? 0 : 1;   /* row 19 has a hole */
  for (int x = 0; x < TT_W; x++) g.cell[TT_H - 2][x] = (x < 4) ? 1 : 0;    /* row 18 partial */
  g.piece = 1; g.rot = 0; g.px = 3; g.py = 0;           /* O: columns 4, 5 */
  for (int x = 6; x < TT_W; x++) g.cell[TT_H - 2][x] = 1;
  /* row 18: 0..3 and 6..9 filled; O fills 4,5 in rows 17/18 (blocked by row 19 at column 5) */
  tt_drop(&g);
  CHECK(g.last_clear == 1, "one line (%u)", g.last_clear);
  CHECK(g.cell[TT_H - 1][4] == 0 && g.cell[TT_H - 1][0] == 1, "bottom row with its hole kept");
  CHECK(g.cell[TT_H - 2][4] == 2 && g.cell[TT_H - 2][5] == 2 && g.cell[TT_H - 2][0] == 0, "O top half moved down");
}

static void test_game_over(void)
{
  tt_game_t g;
  tt_new(&g, 3);
  for (int y = 0; y < TT_H; y++)
    for (int x = 0; x < TT_W; x++) g.cell[y][x] = (x == 0) ? 0 : 1;   /* nothing fits at the spawn */
  tt_drop(&g);
  CHECK(g.over, "game over when the spawn is blocked");
  CHECK(!tt_move(&g, 1) && !tt_rotate(&g) && !tt_step(&g), "no moves after game over");
}

static void test_random_play(void)
{
  for (uint32_t seed = 1; seed <= 300; seed++) {
    tt_game_t g;
    tt_new(&g, seed * 2654435761u);
    srand(seed);
    int pieces = 0, steps = 0;
    while (!g.over && steps < 20000) {
      int a = rand() % 6;
      if (a == 0) tt_move(&g, -1);
      else if (a == 1) tt_move(&g, 1);
      else if (a == 2) tt_rotate(&g);
      else if (a == 3 && rand() % 4 == 0) { tt_drop(&g); pieces++; }
      else if (tt_step(&g)) pieces++;
      steps++;
      for (int y = 0; y < TT_H; y++) {
        bool full = true;
        for (int x = 0; x < TT_W; x++) {
          CHECK(g.cell[y][x] <= TT_PIECES, "bad cell");
          if (!g.cell[y][x]) full = false;
        }
        CHECK(!full, "a full row stayed (seed %u)", seed);
      }
      CHECK(g.piece < TT_PIECES && g.next < TT_PIECES && g.rot < 4, "piece state");
    }
    CHECK(g.over || steps == 20000, "loop");
    CHECK(tt_gravity_ms(&g) >= 600u && tt_gravity_ms(&g) <= 1000u, "gravity");
  }
  /* all seven pieces appear */
  tt_game_t g;
  tt_new(&g, 42);
  unsigned seen = 0;
  for (int i = 0; i < 200; i++) {
    seen |= 1u << g.next;
    memset(g.cell, 0, sizeof(g.cell));
    tt_drop(&g);
  }
  CHECK(seen == 0x7Fu, "all pieces show up (0x%02X)", seen);
}

int main(void)
{
  test_shapes();
  test_moves_and_walls();
  test_line_clear();
  test_game_over();
  test_random_play();
  printf("test_tetris: %s (%d failures)\n", fails ? "FAILED" : "ok", fails);
  return fails ? 1 : 0;
}
