/* Host tests for the "firewall" game logic (app/games/firewall_logic.c): start state,
 * cannon moves, one shot at a time, hits and points, walls, bugs and lives, the
 * formation march, wave clears, game over, and random play checking the invariants. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "firewall_logic.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static int wall_cells(const fw_game_t *g)
{
  int n = 0;
  for (int r = 0; r < 2; r++)
    for (int x = 0; x < FW_W; x++) n += g->wall[r][x] != 0;
  return n;
}

static void no_bombs(fw_game_t *g)
{
  for (int i = 0; i < FW_BOMBS; i++) g->bomb[i].on = false;
}

static void test_start(void)
{
  fw_game_t g;
  fw_new(&g, 1);
  CHECK(fw_alive(&g) == FW_ROWS * FW_COLS, "alive %d", fw_alive(&g));
  CHECK(g.lives == FW_LIVES && g.wave == 1 && g.score == 0 && !g.over, "start state");
  CHECK(wall_cells(&g) == 16, "wall cells %d", wall_cells(&g));
  CHECK(g.px == FW_W / 2, "cannon at %d", g.px);
  int n = 0;
  for (int y = 0; y < FW_H; y++)
    for (int x = 0; x < FW_W; x++) n += fw_enemy_at(&g, x, y) >= 0;
  CHECK(n == FW_ROWS * FW_COLS, "enemy cells %d", n);
  CHECK(fw_enemy_at(&g, g.ox, g.oy) == 0 && fw_enemy_at(&g, g.ox, g.oy + 2) == 1 &&
        fw_enemy_at(&g, g.ox, g.oy + 4) == 2 && fw_enemy_at(&g, g.ox, g.oy + 6) == 2, "kinds by row");
  CHECK(fw_enemy_at(&g, g.ox + 1, g.oy) < 0 && fw_enemy_at(&g, g.ox, g.oy + 1) < 0, "gaps between enemies");
  int right = g.ox + 2 * (FW_COLS - 1);
  CHECK(g.ox >= 0 && right < FW_W && (FW_W - 1 - right) - g.ox <= 1, "formation inside and centred (%d..%d)", g.ox, right);
  CHECK(fw_period_ms(&g) == 1000u, "period %u", (unsigned)fw_period_ms(&g));
  /* same seed, same game */
  fw_game_t a, b;
  fw_new(&a, 77);
  fw_new(&b, 77);
  for (int i = 0; i < 200; i++) {
    if (i % 3 == 0) { fw_fire(&a); fw_fire(&b); }
    fw_step(&a);
    fw_step(&b);
  }
  CHECK(memcmp(&a, &b, sizeof(a)) == 0, "deterministic for one seed");
  fw_new(&a, 0);
  CHECK(a.rng != 0, "seed 0 replaced");
}

static void test_moves(void)
{
  fw_game_t g;
  fw_new(&g, 2);
  int moved = 0;
  while (fw_move(&g, -1)) moved++;
  CHECK(g.px == 0 && moved == FW_W / 2, "left edge %d after %d", g.px, moved);
  CHECK(!fw_move(&g, -1), "blocked at the left edge");
  while (fw_move(&g, 1)) {}
  CHECK(g.px == FW_W - 1, "right edge %d", g.px);
  g.over = true;
  CHECK(!fw_move(&g, -1) && !fw_fire(&g), "no input after game over");
}

static void test_shot(void)
{
  fw_game_t g;
  fw_new(&g, 3);
  g.px = 0;                                  /* column 0: no wall, no enemy at the start */
  CHECK(fw_fire(&g), "fire");
  CHECK(!fw_fire(&g), "one shot at a time");
  CHECK(g.shot.x == 0 && g.shot.y == FW_H - 2, "shot start %d,%d", g.shot.x, g.shot.y);
  /* the shot leaves the grid after ceil((FW_H-1)/speed) steps if it hits nothing */
  fw_game_t h = g;
  h.alive = 0x1u << (FW_ROWS * FW_COLS - 1);     /* keep the formation away from column 0 */
  h.ox = 5;
  h.dir = 1;
  int steps = 0;
  while (h.shot.on && steps < 20) { h.bonus.on = false; no_bombs(&h); fw_step(&h); steps++; }
  CHECK(!h.shot.on && steps == (FW_H - 2 + FW_SHOT_SPEED) / FW_SHOT_SPEED, "shot gone after %d steps", steps);
  CHECK(fw_fire(&h), "fire again after the shot is gone");

  /* a hit: an enemy straight above the cannon */
  fw_new(&g, 4);
  g.px = g.ox;                               /* under column 0 of the formation (bottom row: a bug) */
  g.wall[0][g.px] = g.wall[1][g.px] = 0;
  g.dir = 0;                                 /* hold the formation for this test */
  fw_fire(&g);
  int before = fw_alive(&g);
  for (int i = 0; i < 8 && g.shot.on; i++) { no_bombs(&g); g.bonus.on = false; fw_step(&g); }
  CHECK(fw_alive(&g) == before - 1, "one enemy destroyed (%d -> %d)", before, fw_alive(&g));
  CHECK(g.score == fw_points(2), "points for a bug: %u", (unsigned)g.score);
  CHECK(fw_enemy_at(&g, g.ox, g.oy + 6) < 0 && fw_enemy_at(&g, g.ox, g.oy + 4) == 2, "the lowest one went");
  CHECK(g.kill_x == g.ox && g.kill_y == g.oy + 6, "burst where it was (%d,%d)", g.kill_x, g.kill_y);
  CHECK(fw_points(0) == 30 && fw_points(1) == 20 && fw_points(2) == 10, "points table");
}

static void test_walls(void)
{
  fw_game_t g;
  fw_new(&g, 5);
  g.px = 1;                                  /* under a wall */
  g.alive = 0;                               /* no enemies: only the wall matters (but no wave clear) */
  g.alive = 1u;                              /* keep one enemy far away */
  g.ox = 14;
  g.oy = 2;
  g.dir = 0;
  for (int shot = 0; shot < FW_WALL_HP * 2; shot++) {
    CHECK(fw_fire(&g), "fire %d", shot);
    for (int i = 0; i < 3 && g.shot.on; i++) { no_bombs(&g); g.bonus.on = false; fw_step(&g); }
  }
  CHECK(g.wall[0][1] == 0 && g.wall[1][1] == 0, "two bricks of %d hits shot through", FW_WALL_HP);
  CHECK(g.wall[0][2] == FW_WALL_HP && g.wall[1][2] == FW_WALL_HP, "the neighbour column is intact");
  /* a bug hits a wall from above */
  g.bomb[0].x = 2;
  g.bomb[0].y = FW_WALL_Y - 1;
  g.bomb[0].on = true;
  g.bomb[1].on = g.bomb[2].on = false;
  g.bonus.on = false;
  g.steps = 0;
  uint32_t rng = g.rng;
  fw_step(&g);
  (void)rng;
  CHECK(g.wall[0][2] == FW_WALL_HP - 1 && !g.bomb[0].on, "bug damaged the brick (%u)", g.wall[0][2]);
}

static void test_bombs_and_lives(void)
{
  fw_game_t g;
  fw_new(&g, 6);
  g.px = 0;
  g.alive = 1u;
  g.ox = 14;
  g.dir = 0;
  for (int life = FW_LIVES; life > 0; life--) {
    no_bombs(&g);
    g.bomb[0].x = 0;
    g.bomb[0].y = FW_H - 3;
    g.bomb[0].on = true;
    g.bonus.on = false;
    fw_step(&g);
    CHECK(g.lives == life - 1, "life lost: %u", g.lives);
    CHECK(!g.bomb[0].on && !g.bomb[1].on && !g.bomb[2].on, "bugs cleared after a hit");
  }
  CHECK(g.over, "game over at 0 lives");
  uint32_t s = g.score;
  fw_step(&g);
  CHECK(g.score == s && g.over, "no steps after game over");

  /* a shot and a bug meeting cancel each other */
  fw_new(&g, 7);
  g.px = 0;
  g.alive = 1u;
  g.ox = 14;
  g.dir = 0;
  fw_fire(&g);                               /* at row FW_H - 2 */
  no_bombs(&g);
  g.bomb[0].x = 0;
  g.bomb[0].y = FW_H - 6;
  g.bomb[0].on = true;
  g.bonus.on = false;
  g.steps = 0;
  fw_step(&g);                               /* shot moves up 4 rows onto the bug's path */
  CHECK(!g.shot.on && !g.bomb[0].on && g.lives == FW_LIVES, "shot and bug cancelled");
}

static void test_march(void)
{
  fw_game_t g;
  fw_new(&g, 8);
  int oy = g.oy, guard = 0;
  int8_t dir = g.dir;
  while (g.oy == oy && guard++ < 40) {       /* march right until the formation steps down */
    no_bombs(&g);
    g.bonus.on = false;
    g.shot.on = false;
    int ox = g.ox;
    bool marches = (g.steps + 1u) % 2u == 0u;  /* full formation: every other step */
    fw_step(&g);
    if (g.oy == oy) CHECK(g.ox == ox + (marches ? dir : 0), "one cell sideways every other step (%d -> %d)", ox, g.ox);
  }
  CHECK(g.oy == oy + 1 && g.dir == -dir, "down one row and turn at the edge");
  CHECK(guard < 40, "formation reached the edge");
  CHECK(g.ox + 2 * (FW_COLS - 1) == FW_W - 1, "right edge reached exactly (%d)", g.ox);
  /* a narrower formation goes further: only column 5 left */
  fw_new(&g, 9);
  g.alive = 0;
  for (int r = 0; r < FW_ROWS; r++) g.alive |= 1u << (r * FW_COLS + 0);
  g.dir = -1;
  for (int i = 0; i < 40 && g.dir == -1; i++) { no_bombs(&g); g.bonus.on = false; fw_step(&g); }
  CHECK(g.ox == 0, "a narrow formation reaches column 0 (%d)", g.ox);
  /* reaching the walls crushes them, reaching the cannon row ends the game */
  fw_new(&g, 10);
  g.alive = 1u << (3 * FW_COLS + 0);         /* one bug, bottom row, column 0 */
  g.ox = 1;
  g.oy = (int8_t)(FW_WALL_Y - 6 - 1);        /* its row is oy + 6 = FW_WALL_Y - 1 */
  g.dir = -1;                                /* steps down at the next march */
  g.dir = 0;
  g.oy = (int8_t)(FW_WALL_Y - 6);
  g.ox = 1;
  g.steps = 1;                               /* the next step marches */
  fw_step(&g);                               /* dir 0: stays, crushes the brick under it */
  CHECK(g.wall[0][1] == 0, "enemy crushed the wall brick");
  g.oy = (int8_t)(FW_H - 1 - 6 - 1);
  g.dir = 1;
  g.ox = (int8_t)(FW_W - 1);                 /* at the right edge: next march goes down */
  no_bombs(&g);
  g.steps = 1;
  fw_step(&g);
  CHECK(g.over, "enemies at the cannon row end the game");
}

static void test_waves(void)
{
  fw_game_t g;
  fw_new(&g, 11);
  g.alive = 0;
  g.lives = 2;
  uint32_t s = g.score;
  fw_step(&g);
  CHECK(g.wave == 2 && fw_alive(&g) == FW_ROWS * FW_COLS && g.lives == 3 && g.score == s + 100u, "wave 2");
  CHECK(g.oy == 3 && wall_cells(&g) == 16, "wave 2 starts one row lower with new walls");
  CHECK(fw_period_ms(&g) == 960u, "faster wave: %u", (unsigned)fw_period_ms(&g));
  g.alive = 1u;
  CHECK(fw_period_ms(&g) == 960u - 15u * 23u, "faster with fewer: %u", (unsigned)fw_period_ms(&g));
  for (int w = 0; w < 20; w++) { g.alive = 0; fw_step(&g); }
  CHECK(g.lives == 5 && g.oy == 6 && fw_period_ms(&g) == 600u, "caps: lives %u, oy %d, period %u", g.lives, g.oy,
        (unsigned)fw_period_ms(&g));
}

/* Random play: invariants hold every step, games end, scores only grow. */
static void test_random_play(void)
{
  unsigned games_over = 0, max_wave = 0, kills = 0, bonuses = 0;
  for (uint32_t seed = 1; seed <= 400; seed++) {
    fw_game_t g;
    fw_new(&g, seed * 2654435761u);
    srand(seed);
    uint32_t last = 0;
    for (int i = 0; i < 3000 && !g.over; i++) {
      int a = rand() % 4;
      if (a == 0) fw_move(&g, -1);
      else if (a == 1) fw_move(&g, 1);
      else fw_fire(&g);
      int bon = g.bonus.on;
      uint32_t before = g.score;
      fw_step(&g);
      if (g.last_kill) kills++;
      if (bon && !g.bonus.on && g.score - before >= 50u) bonuses++;
      CHECK(g.score >= last, "score went down");
      last = g.score;
      CHECK(g.px >= 0 && g.px < FW_W, "cannon %d", g.px);
      CHECK(!g.shot.on || (g.shot.x >= 0 && g.shot.x < FW_W && g.shot.y >= 0 && g.shot.y < FW_H), "shot %d,%d",
            g.shot.x, g.shot.y);
      for (int b = 0; b < FW_BOMBS; b++)
        CHECK(!g.bomb[b].on || (g.bomb[b].x >= 0 && g.bomb[b].x < FW_W && g.bomb[b].y >= 0 && g.bomb[b].y < FW_H),
              "bug %d,%d", g.bomb[b].x, g.bomb[b].y);
      CHECK(!g.bonus.on || (g.bonus.x >= 0 && g.bonus.x < FW_W && g.bonus.y == 0), "bonus %d", g.bonus.x);
      for (int r = 0; r < 2; r++)
        for (int x = 0; x < FW_W; x++) CHECK(g.wall[r][x] <= FW_WALL_HP, "wall hp");
      CHECK(g.lives <= 5, "lives %u", g.lives);
      CHECK(fw_period_ms(&g) >= 600u && fw_period_ms(&g) <= 1000u, "period");
      if (fw_alive(&g)) {                    /* every enemy inside the grid */
        for (int r = 0; r < FW_ROWS; r++)
          for (int c = 0; c < FW_COLS; c++)
            if ((g.alive >> (r * FW_COLS + c)) & 1u) {
              int x = g.ox + 2 * c, y = g.oy + 2 * r;
              CHECK(x >= 0 && x < FW_W && y >= 0 && (y < FW_H || g.over), "enemy at %d,%d", x, y);
            }
      }
    }
    games_over += g.over;
    if (g.wave > max_wave) max_wave = g.wave;
  }
  CHECK(games_over > 300, "random games end (%u of 400)", games_over);
  CHECK(kills > 1000 && bonuses > 0, "kills %u, bonus hits %u", kills, bonuses);
  printf("firewall random play: 400 games, %u over, max wave %u, %u kills, %u bonus hits\n", games_over, max_wave,
         kills, bonuses);
}

/* An aiming player: keep out of columns with a bug close above, go under the nearest column with
 * enemies and fire. Shows the game can be won: wave 1 is cleared in nearly every game. */
static bool safe(const fw_game_t *g, int x)
{
  if (x < 0 || x >= FW_W) return false;
  for (int b = 0; b < FW_BOMBS; b++)
    if (g->bomb[b].on && g->bomb[b].x == x && g->bomb[b].y >= FW_H - 8) return false;
  return true;
}

static void bot(fw_game_t *g)
{
  if (!safe(g, g->px)) {
    if (safe(g, g->px - 1)) fw_move(g, -1);
    else if (safe(g, g->px + 1)) fw_move(g, 1);
    else fw_move(g, g->px > 0 ? -1 : 1);
    return;
  }
  int best = -1, bd = 99;
  for (int x = 0; x < FW_W; x++)
    for (int y = FW_H - 1; y >= 0; y--)
      if (fw_enemy_at(g, x, y) >= 0) {
        if (abs(x - g->px) < bd) { bd = abs(x - g->px); best = x; }
        break;
      }
  int dx = best > g->px ? 1 : -1;
  if (best >= 0 && best != g->px && safe(g, g->px + dx)) fw_move(g, dx);
  else fw_fire(g);
}

static void test_bot(void)
{
  unsigned cleared = 0, best_wave = 0, waves = 0;
  for (uint32_t seed = 1; seed <= 200; seed++) {
    fw_game_t g;
    fw_new(&g, seed * 2246822519u);
    for (int i = 0; i < 20000 && !g.over; i++) {
      bot(&g);
      fw_step(&g);
    }
    CHECK(g.over, "game %u ended", seed);
    if (g.wave > 1u) cleared++;
    waves += g.wave;
    if (g.wave > best_wave) best_wave = g.wave;
  }
  CHECK(cleared >= 190, "aiming player clears wave 1 in %u of 200 games", cleared);
  printf("firewall aiming player: wave 1 cleared in %u of 200 games, average wave %.1f, best %u\n", cleared,
         waves / 200.0, best_wave);
}

int main(void)
{
  test_start();
  test_moves();
  test_shot();
  test_walls();
  test_bombs_and_lives();
  test_march();
  test_waves();
  test_random_play();
  test_bot();
  printf("test_firewall: %s (%d checks, %d failures)\n", fails ? "FAILED" : "OK", checks, fails);
  return fails ? 1 : 0;
}
