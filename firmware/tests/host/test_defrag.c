/* Host tests for the "defrag" game logic (app/games/defrag_logic.c): start state, head moves,
 * launch, walls, blocks (one and two hits, bad sectors, corners), the head's angles and spin,
 * losing a ball, game over, level clears, and scripted play checking the invariants. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "defrag_logic.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static void clear_blocks(df_game_t *g)
{
  memset(g->block, 0, sizeof(g->block));
}

static void test_start(void)
{
  df_game_t g;
  df_new(&g, 1);
  CHECK(g.lives == DF_LIVES && g.level == 1 && g.score == 0 && !g.over && g.stuck, "start state");
  CHECK(df_left(&g) == 24, "blocks %d", df_left(&g));
  CHECK(df_block_at(&g, 0, DF_TOP) == 0 && df_block_at(&g, 0, DF_TOP + 1) == 2 && df_block_at(&g, 15, DF_TOP + 2) == 1,
        "layout of level 1");
  CHECK(df_block_at(&g, -1, DF_TOP + 1) == 0 && df_block_at(&g, DF_W, DF_TOP + 1) == 0, "outside the grid");
  CHECK(g.px == (DF_W - DF_PAD) / 2 && g.by == DF_H - 2 && g.bx >= g.px && g.bx < g.px + DF_PAD, "ball on the head");
  CHECK(df_period_ms(&g) == 800u, "period %u", (unsigned)df_period_ms(&g));
  df_game_t a, b;
  df_new(&a, 0);
  CHECK(a.rng != 0, "seed 0 replaced");
  df_new(&a, 99);
  df_new(&b, 99);
  df_launch(&a);
  df_launch(&b);
  for (int i = 0; i < 300; i++) {
    df_step(&a);
    df_step(&b);
  }
  CHECK(memcmp(&a, &b, sizeof(a)) == 0, "deterministic for one seed");
}

static void test_moves_and_launch(void)
{
  df_game_t g;
  df_new(&g, 5);
  int x0 = g.px;
  CHECK(df_move(&g, -1) && g.px == x0 - DF_PAD_STEP && g.bx == g.px + 1, "left, the ball follows");
  while (df_move(&g, -1)) {}
  CHECK(g.px == 0 && !df_move(&g, -1), "left edge");
  while (df_move(&g, 1)) {}
  CHECK(g.px == DF_W - DF_PAD && !df_move(&g, 1), "right edge");
  CHECK(!df_move(&g, 0) && !df_move(&g, 2), "only -1 / +1");
  uint32_t s = g.steps;
  df_step(&g);
  CHECK(g.stuck && g.by == DF_H - 2 && g.steps == s + 1, "a resting ball stays");
  CHECK(df_launch(&g) && !g.stuck && g.dy == -1, "launch");
  CHECK(!df_launch(&g), "launch only once");
  df_new(&g, 5);
  df_move(&g, 1);
  df_launch(&g);
  CHECK(g.dx == 1, "launch takes the head's last move (dx %d)", g.dx);
}

static void test_walls(void)
{
  df_game_t g;
  df_new(&g, 3);
  clear_blocks(&g);
  g.block[DF_ROWS - 1][DF_COLS - 1] = 1;             /* keep the level running */
  g.stuck = false;
  g.bx = 0; g.by = 12; g.dx = -1; g.dy = -1;
  df_step(&g);
  CHECK(g.dx == 1 && g.bx == 2 && g.by == 10, "left wall (%d,%d dx %d)", g.bx, g.by, g.dx);
  g.bx = DF_W - 1; g.by = 12; g.dx = 1; g.dy = -1;
  df_step(&g);
  CHECK(g.dx == -1 && g.bx == DF_W - 3, "right wall (%d)", g.bx);
  g.bx = 6; g.by = 0; g.dx = 1; g.dy = -1;
  df_step(&g);
  CHECK(g.dy == 1 && g.by == 2, "ceiling (%d dy %d)", g.by, g.dy);
}

static void test_blocks(void)
{
  df_game_t g;
  df_new(&g, 3);
  clear_blocks(&g);
  g.block[0][3] = 1;                                  /* cells 6-7 of row DF_TOP */
  g.block[4][0] = 1;                                  /* a second block keeps the level running */
  g.stuck = false;
  g.bx = 6; g.by = DF_TOP + 1; g.dx = 1; g.dy = -1;   /* straight under it */
  uint32_t s0 = g.score;
  df_step(&g);
  CHECK(g.block[0][3] == 0 && g.dy == 1, "hit from below breaks and bounces");
  CHECK(g.score == s0 + 10u * DF_ROWS, "top-row points (%lu)", (unsigned long)(g.score - s0));
  CHECK(g.hit_x == 6 && g.hit_y == DF_TOP, "hit cell (%d,%d)", g.hit_x, g.hit_y);
  /* two hits */
  g.block[0][3] = 2;
  g.bx = 6; g.by = DF_TOP + 1; g.dx = 1; g.dy = -1;
  s0 = g.score;
  df_step(&g);
  CHECK(g.block[0][3] == 1 && g.score == s0 + 5u, "first of two hits");
  /* bad sector: bounces, no points, never breaks, does not count */
  g.block[0][3] = DF_BAD;
  CHECK(df_left(&g) == 1, "bad sectors do not count (%d)", df_left(&g));
  g.bx = 6; g.by = DF_TOP + 1; g.dx = 1; g.dy = -1;
  s0 = g.score;
  df_step(&g);
  CHECK(g.block[0][3] == DF_BAD && g.score == s0 && g.dy == 1 && g.hit_x == -1, "bad sector");
  /* side hit */
  clear_blocks(&g);
  g.block[2][4] = 1;                                  /* cells 8-9, row DF_TOP+2 */
  g.block[4][7] = 1;
  g.bx = 7; g.by = DF_TOP + 2; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.block[2][4] == 0 && g.dx == -1, "side hit reverses dx");
  /* corner */
  clear_blocks(&g);
  g.block[2][4] = 1;
  g.block[4][7] = 1;
  g.bx = 7; g.by = DF_TOP + 1; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.block[2][4] == 0 && g.dx == -1 && g.dy == -1, "corner sends it straight back (dx %d dy %d)", g.dx, g.dy);
}

static void test_head(void)
{
  df_game_t g;
  df_new(&g, 8);
  g.stuck = false;
  int y = DF_H - 2;                                   /* the row above the head */
  /* left edge of the head: goes left */
  g.px = 6; g.bx = 5; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.dy == -1 && g.dx == -1 && g.lives == DF_LIVES, "left edge bounce (dx %d)", g.dx);
  /* right edge: goes right */
  g.px = 6; g.bx = 8; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.dy == -1 && g.dx == 1, "right edge bounce (dx %d)", g.dx);
  /* middle keeps the way */
  g.px = 6; g.bx = 6; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.dy == -1 && g.dx == 0, "middle sends it straight up (dx %d)", g.dx);
  /* straight up into a block and straight back down */
  clear_blocks(&g);
  g.block[4][3] = 1;                                  /* cells 6-7 of row DF_TOP+4 */
  g.block[0][0] = 1;
  g.bx = 7; g.by = DF_TOP + 6; g.dx = 0; g.dy = -1;
  df_step(&g);
  CHECK(g.block[4][3] == 0 && g.dy == 1 && g.dx == 0 && g.bx == 7, "vertical hit (%d,%d dx %d)", g.bx, g.by, g.dx);
  df_new(&g, 8);
  g.stuck = false;
  /* spin from the last move */
  g.px = 6; g.bx = 6; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  g.last_move = -1;
  df_step(&g);
  CHECK(g.dx == -1 && g.last_move == 0, "spin from a move (dx %d)", g.dx);
  /* corner forgiveness: one cell beside the head */
  g.px = 6; g.bx = 4; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.dy == -1 && g.lives == DF_LIVES, "one cell left of the head still bounces");
  /* miss */
  g.px = 0; g.bx = 10; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.lives == DF_LIVES - 1 && g.stuck && g.lost > 0 && !g.over, "miss costs a ball");
  CHECK(g.by == DF_H - 2 && g.bx == g.px + 1, "the next ball rests on the head");
  /* game over */
  g.lives = 1;
  g.stuck = false;
  g.px = 0; g.bx = 10; g.by = (int8_t)y; g.dx = 1; g.dy = 1;
  df_step(&g);
  CHECK(g.over && g.lives == 0, "game over");
  CHECK(!df_move(&g, 1) && !df_launch(&g), "nothing after game over");
  uint32_t s = g.steps;
  df_step(&g);
  CHECK(g.steps == s, "no steps after game over");
}

static void test_level_clear(void)
{
  df_game_t g;
  df_new(&g, 4);
  clear_blocks(&g);
  g.block[0][3] = 1;
  g.stuck = false;
  g.bx = 6; g.by = DF_TOP + 1; g.dx = 1; g.dy = -1;
  uint32_t s0 = g.score;
  df_step(&g);
  CHECK(g.level == 2 && g.stuck && df_left(&g) > 0, "level 2 after the last block");
  CHECK(g.score == s0 + 10u * DF_ROWS + 100u, "level bonus (%lu)", (unsigned long)(g.score - s0));
  int bad = 0;
  for (int r = 0; r < DF_ROWS; r++)
    for (int c = 0; c < DF_COLS; c++) bad += g.block[r][c] == DF_BAD;
  CHECK(bad == 2, "level 2 has bad sectors (%d)", bad);
  CHECK(df_period_ms(&g) == 750u, "level 2 is faster");
  g.level = 9;
  CHECK(df_period_ms(&g) == 600u, "never below 600 ms");
}

/* A player that reads where the ball will reach the head's row (walls folded in, blocks
 * ignored) and puts the head there early, so the ball leaves by the left edge, the middle or the
 * right edge (a choice that changes after a block hit or a few empty bounces); up to two presses per step. */
static void play(df_game_t *g, uint32_t *r)
{
  if (g->stuck) {
    *r = *r * 1103515245u + 12345u;
    if ((*r >> 16) & 1u) df_move(g, ((*r >> 17) & 1u) ? 1 : -1);
    df_launch(g);
    return;
  }
  int rows = g->dy > 0 ? (DF_H - 2 - g->by) : (g->by + DF_H - 2);
  int period = 2 * (DF_W - 1), x = (g->bx + g->dx * rows) % period;
  if (x < 0) x += period;
  if (x >= DF_W) x = period - x;
  int dx = g->dx;                                    /* direction at arrival (walls ignored here) */
  int nx = x + dx;
  if (nx < 0 || nx >= DF_W) nx = x - dx;
  unsigned kind = (unsigned)(g->score / 5u + *r + g->idle / 2u) % 3u;   /* no hits for a while: another angle */
  const int rels[3][2] = { { 0, -1 }, { 1, 2 }, { 3, 4 } };
  int want = g->px;
  for (int k = 0; k < 2; k++) {
    int p = nx - rels[kind][k];
    if ((p & 1) == 0 && p >= 0 && p <= DF_W - DF_PAD) { want = p; break; }
  }
  if (want == g->px && (nx - g->px < -1 || nx - g->px > DF_PAD)) {   /* no exact spot: just catch it */
    want = nx - 1 - ((nx - 1) & 1);
    if (want < 0) want = 0;
    if (want > DF_W - DF_PAD) want = DF_W - DF_PAD;
  }
  for (int k = 0; k < 2 && g->px != want; k++)
    if (!df_move(g, want < g->px ? -1 : 1)) break;
}


/* Every breakable block of every layout can be reached: a search over the ways the ball can
 * leave the head (any landing cell, then left / straight / right as the head allows) with only
 * that block and the bad sectors in place. */
static bool reaches(df_game_t *base, int tr, int tc)
{
  static bool seen[DF_W][3];
  memset(seen, 0, sizeof(seen));
  int qx[DF_W * 3], qd[DF_W * 3], n = 0;
  for (int px = 0; px <= DF_W - DF_PAD; px += 2)     /* launch from rest: x = px + 1, dx -1 / +1 */
    for (int d = -1; d <= 1; d += 2)
      if (!seen[px + 1][d + 1]) { seen[px + 1][d + 1] = true; qx[n] = px + 1; qd[n] = d; n++; }
  for (int i = 0; i < n; i++) {
    df_game_t g = *base;
    g.stuck = false;
    g.bx = (int8_t)qx[i]; g.by = DF_H - 2; g.dx = (int8_t)qd[i]; g.dy = -1;
    g.hit_x = -1;
    for (int k = 0; k < 400; k++) {
      if (!df_ball_cell(&g)) break;
      if (g.hit_x >= 0 && g.hit_y - DF_TOP == tr && g.hit_x / 2 == tc) return true;
      if (g.by == DF_H - 2 && g.dy > 0) {             /* back at the head: every way out it allows */
        int in = g.dx, nx = g.bx + in;
        if (nx < 0 || nx >= DF_W) nx = g.bx - in;
        for (int d = -1; d <= 1; d++) {
          bool ok = d != 0;                             /* sideways: a move of the head just before */
          for (int px = 0; px <= DF_W - DF_PAD && !ok; px += 2) ok = nx - px == 1 || nx - px == 2;
          int x = g.bx;
          if (ok && !seen[x][d + 1]) { seen[x][d + 1] = true; qx[n] = x; qd[n] = d; n++; }
        }
        break;
      }
    }
  }
  return false;
}

static void test_reachable(void)
{
  for (int level = 1; level <= DF_LEVELS; level++) {
    df_game_t full;                                   /* reach the layout through level clears */
    df_new(&full, 1);
    while (full.level < level) {
      memset(full.block, 0, sizeof(full.block));
      full.block[0][0] = 1;
      full.stuck = false;
      full.bx = 0; full.by = DF_TOP + 1; full.dx = 1; full.dy = -1;
      df_step(&full);
    }
    for (int r = 0; r < DF_ROWS; r++)
      for (int c = 0; c < DF_COLS; c++) {
        if (full.block[r][c] == 0 || full.block[r][c] == DF_BAD) continue;
        df_game_t one = full;
        for (int r2 = 0; r2 < DF_ROWS; r2++)
          for (int c2 = 0; c2 < DF_COLS; c2++)
            if (one.block[r2][c2] != DF_BAD && !(r2 == r && c2 == c)) one.block[r2][c2] = 0;
        one.block[r][c] = 1;
        CHECK(reaches(&one, r, c), "level %d: block row %d col %d cannot be reached", level, r, c);
      }
  }
}

static void test_play(void)
{
  int cleared = 0, games = 200, three = 0;   /* the player below only varies its angle */
  long max_steps = 0;
  for (int s = 1; s <= games; s++) {
    df_game_t g;
    df_new(&g, (uint32_t)s * 2654435761u);
    uint32_t r = (uint32_t)s;
    for (int i = 0; i < 20000 && !g.over && g.level <= 3; i++) {
      play(&g, &r);
      uint32_t before = g.score;
      df_step(&g);
      CHECK(g.score >= before, "score never drops");
      CHECK(g.over || (g.bx >= 0 && g.bx < DF_W && g.by >= 0 && g.by <= DF_H - 2), "ball inside (%d,%d)", g.bx, g.by);
      CHECK(g.over || df_block_at(&g, g.bx, g.by) == 0, "ball never inside a block");
      CHECK(g.px >= 0 && g.px <= DF_W - DF_PAD, "head inside");
      if (fails > 20) return;
    }
    if (g.level >= 2) {
      cleared++;
      if ((long)g.steps > max_steps) max_steps = (long)g.steps;
    }
    if (g.level > 3) three++;
  }
  printf("defrag: level 1 cleared in %d of %d games, three levels in %d\n", cleared, games, three);
  CHECK(cleared >= games * 9 / 10, "a steady player clears level 1 (%d of %d)", cleared, games);
  CHECK(three >= games / 10, "and some all three layouts (%d)", three);   /* it does not aim at blocks */
}

int main(void)
{
  test_start();
  test_moves_and_launch();
  test_walls();
  test_blocks();
  test_head();
  test_level_clear();
  test_reachable();
  test_play();
  printf("test_defrag: %d checks, %d failed\n", checks, fails);
  return fails ? 1 : 0;
}
