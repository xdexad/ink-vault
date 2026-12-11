/* "defrag" game logic (no HAL, no drawing): a read head (paddle) at the bottom of a 16 x 24
 * grid bounces a ball up into rows of fragmented blocks and clears them. Blocks are two cells
 * wide; top-row blocks take two hits, "bad sectors" (from level 2) never break and do not
 * count. The ball moves diagonally or straight up and down, DF_SPEED cells per step: the head's
 * edges send it sideways, its middle straight up, and a move of the head just before the bounce
 * sends it that way. One step per e-paper refresh.
 * Host-tested in firmware/tests/host/test_defrag.c; drawn by defrag.c. */
#ifndef DEFRAG_LOGIC_H
#define DEFRAG_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#define DF_W         16           /* grid columns */
#define DF_H         24           /* grid rows; the head sits on the last row */
#define DF_ROWS      5            /* block rows */
#define DF_COLS      8            /* blocks per row, 2 cells wide */
#define DF_TOP       3            /* grid row of the first block row */
#define DF_PAD       4            /* head width in cells */
#define DF_PAD_STEP  2            /* cells per move */
#define DF_SPEED     2            /* ball cells per step */
#define DF_LIVES     3
#define DF_BAD       0xFFu        /* a block that never breaks */
#define DF_LEVELS    3            /* layouts; they repeat with more bad sectors */

typedef struct {
  uint8_t block[DF_ROWS][DF_COLS]; /* hits left, 0 = empty, DF_BAD = bad sector */
  int8_t px;                       /* head: leftmost cell */
  int8_t bx, by, dx, dy;           /* ball cell and direction (dx -1 / 0 / +1, dy -1 / +1) */
  int8_t last_move;                /* -1 / 0 / +1: the head's last move, gives the ball spin */
  bool stuck;                      /* the ball rests on the head until launched */
  uint8_t lives, level;
  uint8_t idle;                    /* head bounces since the last block hit (loop breaker) */
  uint8_t lost;                    /* steps left of the "lost" mark after losing a ball */
  int8_t hit_x, hit_y;             /* grid cell of the last block hit this step, -1 none */
  uint32_t rng;                    /* xorshift32 state, never 0 */
  uint32_t score;
  uint32_t steps;
  bool over;
} df_game_t;

/* New game, level 1; seed from the TRNG (0 is replaced by a constant). */
void df_new(df_game_t *g, uint32_t seed);
/* Move the head by DF_PAD_STEP cells in direction dir (-1 / +1); false at the edge or game over. */
bool df_move(df_game_t *g, int dir);
/* Launch the ball resting on the head; false if it is already moving. */
bool df_launch(df_game_t *g);
/* One game step: DF_SPEED ball moves with walls, blocks and the head; lives, levels, game over. */
void df_step(df_game_t *g);
/* One cell of ball movement (df_step makes DF_SPEED of them): walls, the head, blocks; false
 * when the ball got past the head. For tests. */
bool df_ball_cell(df_game_t *g);
/* Block at grid cell (x, y): hits left, DF_BAD, or 0 (none). */
unsigned df_block_at(const df_game_t *g, int x, int y);
/* Blocks left that can still be broken. */
int df_left(const df_game_t *g);
/* Step period for the current level, ms (e-paper: never below 600). */
uint32_t df_period_ms(const df_game_t *g);

#endif /* DEFRAG_LOGIC_H */
