/* Falling-blocks game logic (no HAL, no drawing): a 10 x 20 well, seven
 * tetrominoes, rotation with simple wall kicks, line clears, score.
 * Host-tested in firmware/tests/host/test_tetris.c; drawn by tetris.c. */
#ifndef TETRIS_LOGIC_H
#define TETRIS_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#define TT_W        10
#define TT_H        20
#define TT_PIECES   7

typedef struct {
  uint8_t cell[TT_H][TT_W];   /* 0 empty, 1..7 locked piece kind */
  uint8_t piece, rot;         /* falling piece: kind 0..6, rotation 0..3 */
  int8_t px, py;              /* top-left of its 4x4 box in the well (py may be < 0) */
  uint8_t next;
  uint32_t rng;               /* xorshift32 state, never 0 */
  uint32_t score;
  uint16_t lines;
  uint8_t level;              /* lines / 10 */
  uint8_t last_clear;         /* rows cleared by the last lock (0..4) */
  bool over;
} tt_game_t;

/* New game; seed from the TRNG (0 is replaced by a constant). */
void tt_new(tt_game_t *g, uint32_t seed);
/* Shift the falling piece by dx (-1 / +1); false if blocked or game over. */
bool tt_move(tt_game_t *g, int dx);
/* Rotate clockwise, trying kicks 0, -1, +1, -2, +2 columns; false if no position fits. */
bool tt_rotate(tt_game_t *g);
/* One gravity step: down by one, or lock + clear lines + next piece.
 * Returns true if the piece locked. */
bool tt_step(tt_game_t *g);
/* Hard drop: down until it locks (2 points per row dropped). */
void tt_drop(tt_game_t *g);
/* Cell content at (x, y) including the falling piece (0 = empty). */
uint8_t tt_cell(const tt_game_t *g, int x, int y);
/* Cell (x, y) of piece kind k in rotation 0 within its 4x4 box (next-piece preview). */
bool tt_shape_cell(uint8_t k, uint8_t rot, int x, int y);
/* Gravity period for the current level, ms. */
uint32_t tt_gravity_ms(const tt_game_t *g);

#endif /* TETRIS_LOGIC_H */
