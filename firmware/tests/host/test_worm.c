/* Host tests for the "worm" game logic (app/games/worm_logic.c): start state, relative turns and
 * the turn queue, eating and growth, the grid edge, the worm's own body (the tail moves away),
 * levels and firewall cells, the packet never on the worm, determinism, and a scripted player
 * checking the invariants. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "worm_logic.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static void head(const wm_game_t *g, int *x, int *y)
{
  wm_segment(g, 0, x, y);
}

/* Park the packet in a corner, off the worm's way. */
static void park_packet(wm_game_t *g)
{
  g->px = 0;
  g->py = 0;
}

/* The packet right in front of the head. */
static void feed(wm_game_t *g)
{
  static const int dx[4] = { 0, 1, 0, -1 }, dy[4] = { -1, 0, 1, 0 };
  int x, y;
  head(g, &x, &y);
  g->px = (int8_t)(x + dx[g->dir]);
  g->py = (int8_t)(y + dy[g->dir]);
}

static void test_start(void)
{
  wm_game_t g;
  wm_new(&g, 1);
  int x, y;
  head(&g, &x, &y);
  CHECK(g.len == WM_START_LEN && g.score == 0 && g.level == 1 && !g.over && g.dir == WM_UP, "start state");
  CHECK(x == WM_START_X && y == WM_START_Y, "head at %d %d", x, y);
  wm_segment(&g, WM_START_LEN - 1, &x, &y);
  CHECK(x == WM_START_X && y == WM_START_Y + WM_START_LEN - 1, "tail below the head (%d %d)", x, y);
  CHECK(wm_at(&g, WM_START_X, WM_START_Y) == WM_HEAD && wm_at(&g, WM_START_X, WM_START_Y + 1) == WM_BODY,
        "head and body cells");
  CHECK(wm_at(&g, -1, 0) == WM_WALL && wm_at(&g, WM_W, 0) == WM_WALL && wm_at(&g, 0, WM_H) == WM_WALL,
        "outside the grid is a wall");
  CHECK(g.px >= 0 && wm_at(&g, g.px, g.py) == WM_PACKET && g.cell[g.py][g.px] == WM_EMPTY, "a packet on a free cell");
  CHECK(wm_period_ms(&g) == 800u, "period %u", (unsigned)wm_period_ms(&g));
  CHECK(strcmp(wm_heading_name(WM_LEFT), "left") == 0 && strcmp(wm_heading_name(9), "?") == 0, "heading names");
  wm_new(&g, 0);
  CHECK(g.rng != 0, "seed 0 replaced");
  int on_worm = 0, cells[WM_CELLS] = { 0 };
  for (uint32_t s = 1; s <= 3000; s++) {
    wm_new(&g, s * 2654435761u);
    on_worm += g.px == WM_START_X && g.py >= WM_START_Y && g.py < WM_START_Y + WM_START_LEN;
    cells[g.py * WM_W + g.px]++;
  }
  int used = 0;
  for (int i = 0; i < WM_CELLS; i++) used += cells[i] > 0;
  CHECK(on_worm == 0, "a first packet on the worm (%d)", on_worm);
  CHECK(used > WM_CELLS * 9 / 10, "first packets spread over the grid (%d cells)", used);
}

static void test_turns(void)
{
  wm_game_t g;
  wm_new(&g, 7);
  park_packet(&g);
  CHECK(wm_turn(&g, -1) && g.dir == WM_LEFT, "left turn at once (dir %d)", g.dir);
  CHECK(wm_turn(&g, 1) && g.dir == WM_LEFT && g.queued == 1, "a second turn waits");
  CHECK(!wm_turn(&g, 1), "a third turn is refused");
  CHECK(!wm_turn(&g, 0) && !wm_turn(&g, 2), "only -1 / +1");
  wm_step(&g);
  int x, y;
  head(&g, &x, &y);
  CHECK(x == WM_START_X - 1 && y == WM_START_Y && g.dir == WM_UP && g.queued == 0,
        "moved left, then the waiting turn (%d %d dir %d)", x, y, g.dir);
  wm_step(&g);
  head(&g, &x, &y);
  CHECK(x == WM_START_X - 1 && y == WM_START_Y - 1, "then up (%d %d)", x, y);
  /* four right turns, one per step, bring the worm round a square */
  for (int i = 0; i < 4; i++) {
    CHECK(wm_turn(&g, 1), "right turn %d", i);
    wm_step(&g);
  }
  head(&g, &x, &y);
  CHECK(!g.over && x == WM_START_X - 1 && y == WM_START_Y - 1 && g.dir == WM_UP, "round a square (%d %d)", x, y);
  /* left then right before one step: a zigzag over two steps */
  wm_turn(&g, -1);
  wm_turn(&g, 1);
  wm_step(&g);
  wm_step(&g);
  head(&g, &x, &y);
  CHECK(x == WM_START_X - 2 && y == WM_START_Y - 2, "zigzag (%d %d)", x, y);
  /* two left turns before one step: a U-turn over two steps, not into the body */
  wm_turn(&g, -1);
  wm_turn(&g, -1);
  wm_step(&g);
  wm_step(&g);
  head(&g, &x, &y);
  CHECK(!g.over && x == WM_START_X - 3 && y == WM_START_Y - 1 && g.dir == WM_DOWN, "U-turn (%d %d dir %d)", x, y, g.dir);
}

static void test_growth(void)
{
  wm_game_t g;
  wm_new(&g, 11);
  feed(&g);
  uint32_t s = g.steps;
  wm_step(&g);
  int x, y;
  head(&g, &x, &y);
  CHECK(g.len == WM_START_LEN + 1 && g.eaten == 1 && g.score == 10u && g.ate == 1 && g.steps == s + 1,
        "eat: len %u score %lu", g.len, (unsigned long)g.score);
  CHECK(x == WM_START_X && y == WM_START_Y - 1, "head on the packet's cell");
  wm_segment(&g, g.len - 1, &x, &y);
  CHECK(x == WM_START_X && y == WM_START_Y + WM_START_LEN - 1, "the tail stayed (%d %d)", x, y);
  CHECK(g.px >= 0 && g.cell[g.py][g.px] == WM_EMPTY, "a new packet on a free cell");
  park_packet(&g);
  wm_step(&g);
  CHECK(g.len == WM_START_LEN + 1 && g.ate == 0, "no growth without a packet");
  wm_segment(&g, g.len - 1, &x, &y);
  CHECK(x == WM_START_X && y == WM_START_Y + WM_START_LEN - 2, "the tail follows (%d %d)", x, y);
  CHECK(g.cell[WM_START_Y + WM_START_LEN - 1][WM_START_X] == WM_EMPTY, "the old tail cell is free");
}

static void test_edges(void)
{
  wm_game_t g;
  wm_new(&g, 3);
  park_packet(&g);
  for (int i = 0; i < WM_START_Y; i++) wm_step(&g);
  int x, y;
  head(&g, &x, &y);
  CHECK(!g.over && y == 0, "top row reached (%d)", y);
  wm_step(&g);
  CHECK(g.over && g.crash_x == -1 && g.crash_y == -1, "the top edge ends the game");
  CHECK(!wm_turn(&g, 1), "no turns after game over");
  uint32_t s = g.steps;
  wm_step(&g);
  CHECK(g.steps == s, "no steps after game over");

  wm_new(&g, 3);
  park_packet(&g);
  wm_turn(&g, 1);
  for (int i = 0; i < WM_W - 1 - WM_START_X; i++) wm_step(&g);
  head(&g, &x, &y);
  CHECK(!g.over && x == WM_W - 1, "right column reached (%d)", x);
  wm_step(&g);
  CHECK(g.over, "the right edge ends the game");

  wm_new(&g, 3);
  park_packet(&g);
  wm_turn(&g, -1);
  for (int i = 0; i < WM_START_X; i++) wm_step(&g);
  CHECK(!g.over, "left column reached");
  wm_step(&g);
  CHECK(g.over, "the left edge ends the game");

  wm_new(&g, 3);
  park_packet(&g);
  wm_turn(&g, 1);
  wm_step(&g);
  wm_turn(&g, 1);
  for (int i = 0; i < WM_H - 1 - WM_START_Y; i++) wm_step(&g);
  CHECK(!g.over, "bottom row reached");
  wm_step(&g);
  CHECK(g.over, "the bottom edge ends the game");
}

static void test_self(void)
{
  wm_game_t g;
  wm_new(&g, 5);
  park_packet(&g);
  g.grow = 2;
  wm_step(&g);
  wm_step(&g);
  CHECK(g.len == 5, "grown to 5 (%u)", g.len);
  for (int i = 0; i < 2; i++) {
    wm_turn(&g, 1);
    wm_step(&g);
  }
  wm_turn(&g, 1);
  wm_step(&g);
  CHECK(g.over && g.crash_x == WM_START_X && g.crash_y == WM_START_Y - 1, "into its own body (%d %d)",
        g.crash_x, g.crash_y);

  /* length 4 in a 2 x 2 loop: the head may follow its tail */
  wm_new(&g, 5);
  park_packet(&g);
  g.grow = 1;
  wm_step(&g);
  for (int i = 0; i < 2; i++) {
    wm_turn(&g, 1);
    wm_step(&g);
  }
  wm_game_t grow = g;
  wm_turn(&g, 1);
  wm_step(&g);
  CHECK(!g.over && g.len == 4, "into the cell the tail leaves");
  for (int i = 0; i < 8; i++) {
    wm_turn(&g, 1);
    wm_step(&g);
  }
  CHECK(!g.over, "round and round its own tail");
  grow.grow = 1;                                       /* growing: the tail stays */
  wm_turn(&grow, 1);
  wm_step(&grow);
  CHECK(grow.over, "into a tail that stays");
}

static void test_levels(void)
{
  wm_game_t g;
  wm_new(&g, 21);
  for (int i = 0; i < WM_LEVEL_PACKETS; i++) {
    feed(&g);
    wm_step(&g);
    if (i % 2) {                                       /* zigzag to stay on the grid */
      wm_turn(&g, i % 4 == 1 ? 1 : -1);
    }
  }
  CHECK(!g.over && g.eaten == WM_LEVEL_PACKETS && g.level == 2, "level 2 after %d packets (level %u)",
        WM_LEVEL_PACKETS, g.level);
  CHECK(g.score == 10u * WM_LEVEL_PACKETS, "points at level 1 (%lu)", (unsigned long)g.score);
  CHECK(g.walls == 1, "a firewall cell from level 2 (%u)", g.walls);
  CHECK(wm_period_ms(&g) == 775u && wm_points(&g) == 20u, "level 2 is faster and pays more");
  int n = 0, hx, hy;
  head(&g, &hx, &hy);
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++)
      if (wm_at(&g, x, y) == WM_WALL) {
        n++;
        CHECK(x >= 2 && x < WM_W - 2 && y >= 2 && y < WM_H - 2, "firewall cell inside (%d %d)", x, y);
        CHECK(abs(x - hx) + abs(y - hy) >= 4, "firewall cell away from the head");
      }
  CHECK(n == 1, "one firewall cell on the grid (%d)", n);
  /* run into it */
  wm_game_t h = g;
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++)
      if (h.cell[y][x] == WM_WALL) {
        h.cell[y][x] = WM_EMPTY;                       /* move it right in front of the head */
        feed(&h);
        h.cell[h.py][h.px] = WM_WALL;
        int wx = h.px, wy = h.py;
        park_packet(&h);
        wm_step(&h);
        CHECK(h.over && h.crash_x == wx && h.crash_y == wy, "a firewall cell ends the game");
      }
  g.level = 20;
  CHECK(wm_period_ms(&g) == 600u, "never below 600 ms");
}

/* ---- a scripted player ---- */

static const int DXS[4] = { 0, 1, 0, -1 }, DYS[4] = { -1, 0, 1, 0 };

static bool passable(const wm_game_t *g, int x, int y)
{
  return x >= 0 && x < WM_W && y >= 0 && y < WM_H && g->cell[y][x] == WM_EMPTY;   /* packets included */
}

/* Cells reachable from the head; *tail: the tail is next to one of them (it will move away). */
static int flood(const wm_game_t *g, bool *tail)
{
  static uint8_t seen[WM_H][WM_W];
  static int q[WM_CELLS];
  memset(seen, 0, sizeof(seen));
  int hx, hy, tx, ty, n = 0, area = 0;
  head(g, &hx, &hy);
  wm_segment(g, g->len - 1, &tx, &ty);
  *tail = false;
  q[n++] = hy * WM_W + hx;
  seen[hy][hx] = 1;
  for (int i = 0; i < n; i++) {
    int x = q[i] % WM_W, y = q[i] / WM_W;
    for (int d = 0; d < 4; d++) {
      int nx = x + DXS[d], ny = y + DYS[d];
      if (nx == tx && ny == ty && i > 0) *tail = true;
      if (nx == tx && ny == ty && i == 0 && g->len > 2) *tail = true;
      if (!passable(g, nx, ny) || seen[ny][nx]) continue;
      seen[ny][nx] = 1;
      q[n++] = ny * WM_W + nx;
      area++;
    }
  }
  return area;
}

/* First heading of a shortest way from the head to the packet, -1 none. */
static int path_dir(const wm_game_t *g)
{
  static int8_t first[WM_H][WM_W];
  static int q[WM_CELLS];
  memset(first, -1, sizeof(first));
  int hx, hy, n = 0;
  head(g, &hx, &hy);
  for (int d = 0; d < 4; d++) {
    int nx = hx + DXS[d], ny = hy + DYS[d];
    if (passable(g, nx, ny) && first[ny][nx] < 0) {
      first[ny][nx] = (int8_t)d;
      q[n++] = ny * WM_W + nx;
    }
  }
  for (int i = 0; i < n; i++) {
    int x = q[i] % WM_W, y = q[i] / WM_W;
    if (x == g->px && y == g->py) return first[y][x];
    for (int d = 0; d < 4; d++) {
      int nx = x + DXS[d], ny = y + DYS[d];
      if (!passable(g, nx, ny) || first[ny][nx] >= 0) continue;
      first[ny][nx] = first[y][x];
      q[n++] = ny * WM_W + nx;
    }
  }
  return -1;
}

/* Follow a shortest way to the packet while the tail stays reachable afterwards, else the move
 * that keeps the tail in reach and the most room. At most one turn per step. */
static void play(wm_game_t *g)
{
  int want = path_dir(g), best_t = 0, best_v = -1;
  for (int t = -1; t <= 1; t++) {
    wm_game_t c = *g;
    if (t) wm_turn(&c, t);
    int d = c.dir;
    wm_step(&c);
    if (c.over) continue;
    bool tail;
    int area = flood(&c, &tail);
    int v = (tail || area >= (int)c.len ? 4000 : 0) + (d == want ? 2000 : 0) + area;
    if (v > best_v) {
      best_v = v;
      best_t = t;
    }
  }
  if (best_t) wm_turn(g, best_t);
}

static void check_invariants(const wm_game_t *g)
{
  int body = 0, walls = 0;
  for (int y = 0; y < WM_H; y++)
    for (int x = 0; x < WM_W; x++) {
      body += g->cell[y][x] == WM_BODY;
      if (g->cell[y][x] == WM_WALL) {
        walls++;
        for (int dy = -1; dy <= 1; dy++)
          for (int dx = -1; dx <= 1; dx++)
            if ((dx || dy) && g->cell[y + dy][x + dx] == WM_WALL) {
              checks++;
              fails++;
              printf("FAIL: two firewall cells side by side at %d %d\n", x, y);
            }
      }
    }
  CHECK(body == g->len, "body cells %d, length %u", body, g->len);
  CHECK(walls == g->walls && walls <= WM_WALLS_MAX, "firewall cells %d / %u", walls, g->walls);
  CHECK(g->len == WM_START_LEN + g->eaten, "length %u, eaten %u", g->len, g->eaten);
  for (int i = 1; i < g->len; i++) {
    int x0, y0, x1, y1;
    wm_segment(g, i - 1, &x0, &y0);
    wm_segment(g, i, &x1, &y1);
    if (abs(x0 - x1) + abs(y0 - y1) != 1 || g->cell[y1][x1] != WM_BODY) {
      CHECK(false, "segments %d and %d are not neighbours", i - 1, i);
      break;
    }
  }
  CHECK(g->over || (g->px >= 0 && g->cell[g->py][g->px] == WM_EMPTY), "the packet on a free cell");
}

static void test_play(void)
{
  int games = 100, long20 = 0, long40 = 0, max_len = 0;
  long sum_len = 0, min_steps = 1L << 30;
  for (int s = 1; s <= games; s++) {
    wm_game_t g;
    wm_new(&g, (uint32_t)s * 2654435761u);
    for (int i = 0; i < 6000 && !g.over; i++) {
      play(&g);
      uint32_t before = g.score;
      wm_step(&g);
      CHECK(g.score >= before, "score never drops");
      check_invariants(&g);
      if (fails > 20) return;
    }
    sum_len += g.len;
    long20 += g.len >= 20;
    long40 += g.len >= 40;
    if (g.len > max_len) max_len = g.len;
    if ((long)g.steps < min_steps) min_steps = (long)g.steps;
  }
  printf("worm: %d games, mean length %ld, max %d, length 20+ in %d, 40+ in %d, shortest game %ld steps\n",
         games, sum_len / games, max_len, long20, long40, min_steps);
  CHECK(long20 >= games * 9 / 10, "a careful player reaches length 20 (%d of %d)", long20, games);
  CHECK(sum_len / games >= 40, "mean length %ld", sum_len / games);
  CHECK(min_steps >= 150, "shortest game %ld steps", min_steps);

  /* the same seed and the same moves give the same game */
  wm_game_t a, b;
  wm_new(&a, 99);
  wm_new(&b, 99);
  for (int i = 0; i < 500 && !a.over; i++) {
    play(&a);
    play(&b);
    wm_step(&a);
    wm_step(&b);
  }
  CHECK(memcmp(&a, &b, sizeof(a)) == 0, "deterministic for one seed");
  wm_new(&b, 100);
  CHECK(a.rng != b.rng, "another seed, another game");
}

int main(void)
{
  test_start();
  test_turns();
  test_growth();
  test_edges();
  test_self();
  test_levels();
  test_play();
  printf("test_worm: %d checks, %d failed\n", checks, fails);
  return fails ? 1 : 0;
}
