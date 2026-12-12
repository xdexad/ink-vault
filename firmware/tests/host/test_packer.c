/* Host tests for the "packer" game logic (app/games/packer_logic.c): start state, labels, the
 * push and pack rules in all four directions (no block packs twice in one push, the edge side
 * packs first), a new block only after a push that changed the grid, game over detection,
 * the share of 2K blocks, the size sum and the score, determinism, and a scripted player. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "packer_logic.h"

static int fails, checks;
#define CHECK(c, ...) do { checks++; if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

static int blocks(const pk_game_t *g)
{
  return PK_CELLS - pk_free(g);
}

static uint32_t total_k(const pk_game_t *g)
{
  uint32_t s = 0;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++) s += pk_value_k(g->cell[y][x]);
  return s;
}

static void clear(pk_game_t *g)
{
  memset(g->cell, 0, sizeof(g->cell));
  g->over = false;
  g->goal = false;
  g->top = 0;
}

static void test_start(void)
{
  pk_game_t g;
  pk_new(&g, 1);
  CHECK(blocks(&g) == PK_START && g.score == 0 && g.moves == 0 && !g.over && !g.goal, "start state");
  CHECK(g.new_x == -1 && g.new_y == -1 && g.packed == 0, "nothing new at the start");
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++) CHECK(g.cell[y][x] <= 2u, "start block %u", g.cell[y][x]);
  CHECK(g.top >= 1 && g.top <= 2, "top %u", g.top);
  CHECK(pk_can_move(&g), "a start grid can move");
  pk_new(&g, 0);
  CHECK(g.rng != 0 && blocks(&g) == PK_START, "seed 0 replaced");
  int used[PK_CELLS] = { 0 }, n = 0;
  for (uint32_t s = 1; s <= 2000; s++) {
    pk_new(&g, s * 2654435761u);
    for (int i = 0; i < PK_CELLS; i++) used[i] += g.cell[i / PK_N][i % PK_N] != 0u;
  }
  for (int i = 0; i < PK_CELLS; i++) n += used[i] > 100;
  CHECK(n == PK_CELLS, "start blocks spread over the grid (%d cells)", n);
}

static void test_labels(void)
{
  static const struct { uint8_t e; const char *s; uint32_t k; } t[] = {
    { 0, "", 0 }, { 1, "1K", 1 }, { 2, "2K", 2 }, { 7, "64K", 64 }, { 10, "512K", 512 }, { 11, "1M", 1024 },
    { 12, "2M", 2u * 1024u }, { 20, "512M", 512u * 1024u }, { 21, "1G", 1024u * 1024u },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) {
    char s[PK_LABEL_MAX];
    pk_label(t[i].e, s);
    CHECK(strcmp(s, t[i].s) == 0 && pk_value_k(t[i].e) == t[i].k, "class %u: %s %lu", t[i].e, s,
          (unsigned long)pk_value_k(t[i].e));
  }
  char s[PK_LABEL_MAX];
  pk_label(PK_GOAL, s);
  CHECK(strcmp(s, "2M") == 0, "goal %s", s);
  CHECK(strcmp(pk_dir_name(PK_LEFT), "left") == 0 && strcmp(pk_dir_name(7), "?") == 0, "direction names");
}

/* One line through the grid: cell i of line l, i = 0 at the edge the push goes to. */
static uint8_t *at(pk_game_t *g, int dir, int l, int i)
{
  switch (dir) {
    case PK_UP:   return &g->cell[i][l];
    case PK_DOWN: return &g->cell[PK_N - 1 - i][l];
    case PK_LEFT: return &g->cell[l][i];
    default:      return &g->cell[l][PK_N - 1 - i];
  }
}

/* Push a line (given from the edge the push goes to) in every direction and every line; the
 * other lines stay empty. Checks the result, the score and the packed cells; the one new block
 * must be on a cell that is empty in the expected grid. */
static void line_case(const uint8_t in[PK_N], const uint8_t want[PK_N], uint32_t points, uint8_t packed)
{
  for (int dir = PK_UP; dir <= PK_LEFT; dir++)
    for (int l = 0; l < PK_N; l++) {
      pk_game_t g;
      pk_new(&g, 99u + (uint32_t)(dir * 7 + l));
      clear(&g);
      for (int i = 0; i < PK_N; i++) *at(&g, dir, l, i) = in[i];
      bool moved = pk_move(&g, dir);
      bool same = memcmp(in, want, PK_N) == 0;
      CHECK(moved == !same, "dir %s line %d: moved %d", pk_dir_name(dir), l, moved);
      if (!moved) continue;
      CHECK(g.score == points && g.moves == 1, "dir %s line %d: score %lu", pk_dir_name(dir), l,
            (unsigned long)g.score);
      CHECK(g.new_x >= 0 && g.new_y >= 0, "a new block after a real push");
      uint8_t nb = g.cell[g.new_y][g.new_x];
      CHECK(nb == 1u || nb == 2u, "new block class %u", nb);
      g.cell[g.new_y][g.new_x] = 0;
      bool ok = true, pk_ok = true;
      for (int i = 0; i < PK_N; i++) {
        ok &= *at(&g, dir, l, i) == want[i];
        int x = 0, y = 0;
        uint8_t *p = at(&g, dir, l, i);
        y = (int)((p - &g.cell[0][0]) / PK_N);
        x = (int)((p - &g.cell[0][0]) % PK_N);
        pk_ok &= ((g.packed >> (y * PK_N + x)) & 1u) == ((packed >> i) & 1u);
      }
      CHECK(ok, "dir %s line %d: %u %u %u %u -> %u %u %u %u", pk_dir_name(dir), l, in[0], in[1], in[2], in[3],
            *at(&g, dir, l, 0), *at(&g, dir, l, 1), *at(&g, dir, l, 2), *at(&g, dir, l, 3));
      CHECK(pk_ok, "dir %s line %d: packed cells %04x", pk_dir_name(dir), l, g.packed);
      for (int o = 0; o < PK_N; o++)
        for (int i = 0; i < PK_N && o != l; i++) CHECK(*at(&g, dir, o, i) == 0u, "another line changed");
    }
}

static void test_rules(void)
{
  static const struct { uint8_t in[PK_N], want[PK_N]; uint32_t points; uint8_t packed; } t[] = {
    { { 1, 0, 0, 0 }, { 1, 0, 0, 0 }, 0, 0 },        /* at the edge: nothing moves */
    { { 1, 2, 3, 4 }, { 1, 2, 3, 4 }, 0, 0 },        /* full, no pairs */
    { { 0, 0, 0, 1 }, { 1, 0, 0, 0 }, 0, 0 },        /* slides all the way */
    { { 0, 3, 0, 5 }, { 3, 5, 0, 0 }, 0, 0 },        /* gaps close, order kept */
    { { 1, 1, 0, 0 }, { 2, 0, 0, 0 }, 2, 1 },        /* pack */
    { { 0, 1, 0, 1 }, { 2, 0, 0, 0 }, 2, 1 },        /* pack across gaps */
    { { 1, 1, 1, 1 }, { 2, 2, 0, 0 }, 4, 3 },        /* two pairs, the new 2K do not pack again */
    { { 1, 1, 1, 0 }, { 2, 1, 0, 0 }, 2, 1 },        /* the pair at the edge packs first */
    { { 0, 1, 1, 1 }, { 2, 1, 0, 0 }, 2, 1 },
    { { 2, 1, 1, 0 }, { 2, 2, 0, 0 }, 2, 2 },        /* 1K + 1K = 2K, not packed with the 2K */
    { { 1, 1, 2, 0 }, { 2, 2, 0, 0 }, 2, 1 },
    { { 2, 2, 1, 1 }, { 3, 2, 0, 0 }, 6, 3 },
    { { 3, 3, 3, 0 }, { 4, 3, 0, 0 }, 8, 1 },
    { { 11, 11, 0, 0 }, { 12, 0, 0, 0 }, 2u * 1024u, 1 },  /* 1M + 1M = 2M */
    { { 4, 0, 4, 4 }, { 5, 4, 0, 0 }, 16, 1 },
  };
  for (size_t i = 0; i < sizeof(t) / sizeof(t[0]); i++) line_case(t[i].in, t[i].want, t[i].points, t[i].packed);

  /* the goal flag and the biggest block */
  pk_game_t g;
  pk_new(&g, 5);
  clear(&g);
  g.cell[0][0] = 11;
  g.cell[0][3] = 11;
  CHECK(pk_move(&g, PK_LEFT) && g.goal && g.top == PK_GOAL && g.cell[0][0] == PK_GOAL, "2M made: goal");
  CHECK(!pk_move(&g, 9) && !pk_move(&g, -1), "only the four directions");
}

/* A push that changes nothing: no new block, no random number drawn, nothing counted. */
static void test_no_change(void)
{
  pk_game_t g;
  pk_new(&g, 11);
  clear(&g);
  g.cell[0][0] = 1;
  g.cell[1][0] = 2;
  g.cell[2][0] = 1;
  g.new_x = 2;
  g.new_y = 3;
  pk_game_t before = g;
  CHECK(!pk_move(&g, PK_LEFT) && !pk_move(&g, PK_UP), "no move left / up");
  CHECK(memcmp(&g, &before, sizeof(g)) == 0, "nothing changed (rng, moves, new block)");
  CHECK(!pk_can_push(&g, PK_LEFT) && !pk_can_push(&g, PK_UP), "can_push left / up");
  CHECK(pk_can_push(&g, PK_RIGHT) && pk_can_push(&g, PK_DOWN), "can_push right / down");
  CHECK(pk_move(&g, PK_DOWN) && g.moves == 1 && blocks(&g) == 4, "down moves and brings a block");
}

static void test_over(void)
{
  pk_game_t g;
  pk_new(&g, 3);
  /* a full checkerboard of 4K / 8K: stuck */
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++) g.cell[y][x] = (uint8_t)(3 + ((x + y) & 1));
  CHECK(!pk_can_move(&g), "full grid without pairs is stuck");
  g.cell[3][2] = g.cell[3][3] = 7;                   /* one pair, nothing equal above it */
  CHECK(pk_can_move(&g) && pk_can_push(&g, PK_LEFT) && pk_can_push(&g, PK_RIGHT) && !pk_can_push(&g, PK_UP),
        "a full grid with one pair can move sideways only");
  /* one gap in the top row; the left push fills the last cell with 1K / 2K among 4K / 8K: over */
  for (uint32_t s = 1; s <= 50; s++) {
    pk_new(&g, s);
    for (int y = 0; y < PK_N; y++)
      for (int x = 0; x < PK_N; x++) g.cell[y][x] = (uint8_t)(3 + ((x + y) & 1));
    g.cell[0][0] = 0;          /* top row 0 4K 8K 4K: after the push 4K 8K 4K over 8K 4K 8K 4K */
    g.cell[0][1] = 3;
    g.cell[0][2] = 4;
    g.cell[0][3] = 3;
    bool moved = pk_move(&g, PK_LEFT);
    CHECK(moved && g.new_x == 3 && g.new_y == 0 && pk_free(&g) == 0, "the gap is filled (seed %u)", (unsigned)s);
    CHECK(g.over && !pk_can_move(&g), "game over (seed %u)", (unsigned)s);
    uint32_t m = g.moves;
    CHECK(!pk_move(&g, PK_RIGHT) && !pk_move(&g, PK_DOWN) && g.moves == m, "no pushes after game over");
  }
}

/* New blocks: on a free cell, about one in ten a 2K; the size sum grows by the new block only. */
static void test_spawn(void)
{
  int twos = 0, total = 0;
  for (uint32_t s = 1; s <= 1000; s++) {
    pk_game_t g;
    pk_new(&g, s * 40503u);
    for (int i = 0; i < 400 && !g.over; i++) {
      pk_game_t before = g;
      int dir = (int)(g.rng % 4u);
      if (!pk_move(&g, dir)) continue;
      CHECK(g.new_x >= 0 && g.new_y >= 0, "a new block");
      uint8_t nb = g.cell[g.new_y][g.new_x];
      twos += nb == 2u;
      total++;
      CHECK(total_k(&g) == total_k(&before) + pk_value_k(nb), "size sum: %lu -> %lu + %u", (unsigned long)total_k(&before),
            (unsigned long)total_k(&g), nb);
      CHECK(g.score >= before.score && g.moves == before.moves + 1, "score and moves count up");
      uint8_t mx = 0;
      for (int y = 0; y < PK_N; y++)
        for (int x = 0; x < PK_N; x++) if (g.cell[y][x] > mx) mx = g.cell[y][x];
      CHECK(g.top >= mx && g.over == !pk_can_move(&g), "top and over consistent");
    }
  }
  CHECK(total > 10000 && twos * 100 > total * 7 && twos * 100 < total * 13, "2K share %d of %d", twos, total);
}

static void test_determinism(void)
{
  pk_game_t a, b;
  pk_new(&a, 0xC0FFEEu);
  pk_new(&b, 0xC0FFEEu);
  for (int i = 0; i < 300; i++) {
    int dir = (i * 7 + i / 3) % 4;
    CHECK(pk_move(&a, dir) == pk_move(&b, dir), "same result");
  }
  CHECK(memcmp(&a, &b, sizeof(a)) == 0, "same seed, same pushes: same game");
  int differ = 0;
  for (uint32_t s = 1; s <= 50; s++) {
    pk_new(&a, s);
    pk_new(&b, s + 1000u);
    for (int i = 0; i < 20; i++) {
      (void)pk_move(&a, i % 4);
      (void)pk_move(&b, i % 4);
    }
    differ += memcmp(a.cell, b.cell, sizeof(a.cell)) != 0;
  }
  CHECK(differ >= 45, "different seeds give different games (%d of 50)", differ);
}

/* ------------------------------------------------------------------ */
/* A scripted player looking two pushes ahead: for each direction it rates the grids after the
 * push, every possible new block (a 1K on every free cell) and the best next push. A grid
 * rates high with many free cells, the biggest block in the bottom-left corner and rows and
 * columns that fall towards that corner. */

static int rate(const pk_game_t *g)
{
  int r = pk_free(g) * 64;
  uint8_t mx = 0;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x < PK_N; x++) if (g->cell[y][x] > mx) mx = g->cell[y][x];
  if (g->cell[PK_N - 1][0] == mx) r += 256 * mx;
  for (int y = 0; y < PK_N; y++)
    for (int x = 0; x + 1 < PK_N; x++) {
      int a = g->cell[y][x], b = g->cell[y][x + 1];
      if (a >= b) r += 4 * (a - b + 1); else r -= 12 * (b - a);
    }
  for (int x = 0; x < PK_N; x++)
    for (int y = 0; y + 1 < PK_N; y++) {
      int a = g->cell[y + 1][x], b = g->cell[y][x];
      if (a >= b) r += 4 * (a - b + 1); else r -= 12 * (b - a);
    }
  return r;
}

/* Push without the new block; false if nothing moves. */
static bool push_only(const pk_game_t *g, int dir, pk_game_t *out)
{
  *out = *g;
  out->over = false;
  if (!pk_move(out, dir)) return false;
  out->cell[out->new_y][out->new_x] = 0;
  return true;
}

static double best_next(const pk_game_t *g)
{
  double best = -1e9;
  pk_game_t t;
  for (int dir = PK_RIGHT; dir <= PK_LEFT; dir++)   /* the player avoids up */
    if (push_only(g, dir, &t)) {
      double r = rate(&t);
      if (r > best) best = r;
    }
  return best > -1e9 ? best : -100000.0;            /* stuck */
}

static int choose(const pk_game_t *g)
{
  int best = -1;
  double best_r = 0;
  for (int dir = PK_UP; dir <= PK_LEFT; dir++) {
    pk_game_t t;
    if (!push_only(g, dir, &t)) continue;
    double sum = 0;
    int n = 0;
    for (int y = 0; y < PK_N; y++)
      for (int x = 0; x < PK_N; x++) {
        if (t.cell[y][x]) continue;
        pk_game_t u = t;
        u.cell[y][x] = 1;                                   /* 2K blocks are rare: left out */
        sum += best_next(&u);
        n++;
      }
    double r = (n ? sum / n : 0) - (dir == PK_UP ? 500 : 0);   /* up only when it must */
    if (best < 0 || r > best_r) { best = dir; best_r = r; }
  }
  return best;
}

#define BOT_GAMES  100
#define BOT_TARGET 8             /* 128K */

static void test_bot(void)
{
  int reached = 0, top_hist[24] = { 0 };
  unsigned long moves = 0;
  for (uint32_t s = 1; s <= BOT_GAMES; s++) {
    pk_game_t g;
    pk_new(&g, s * 2246822519u);
    while (!g.over && g.moves < 100000u) {
      int dir = choose(&g);
      CHECK(pk_move(&g, dir), "the chosen push moves");
    }
    CHECK(g.over && !pk_can_move(&g) && pk_free(&g) == 0, "a game ends stuck and full");
    reached += g.top >= BOT_TARGET;
    top_hist[g.top < 24 ? g.top : 23]++;
    moves += g.moves;
  }
  char s[PK_LABEL_MAX];
  pk_label(BOT_TARGET, s);
  printf("test_packer: scripted player, %d games, %lu pushes, biggest block:", BOT_GAMES, moves);
  for (int e = 1; e < 24; e++)
    if (top_hist[e]) {
      char l[PK_LABEL_MAX];
      pk_label((uint8_t)e, l);
      printf(" %s x%d", l, top_hist[e]);
    }
  printf("\n");
  CHECK(reached == BOT_GAMES, "a %s block in %d of %d games", s, reached, BOT_GAMES);
}

int main(void)
{
  test_start();
  test_labels();
  test_rules();
  test_no_change();
  test_over();
  test_spawn();
  test_determinism();
  test_bot();
  printf("test_packer: %d checks, %d failed\n", checks, fails);
  return fails ? 1 : 0;
}
