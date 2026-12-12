/* "packer" game logic (no HAL, no drawing): data blocks of 1K, 2K, 4K ... lie in a 4 x 4 grid.
 * A push moves every block as far as it goes in one direction; two equal blocks that meet are
 * packed into one block of twice the size (a block packed in this push does not pack again in
 * the same push). Every push that changes the grid brings one new block (1K, sometimes 2K) to a
 * free cell. The goal is a 2M block; the game goes on after it until no push changes the grid.
 * A cell holds the size class e: block 1K << (e - 1), 0 = empty.
 * Host-tested in firmware/tests/host/test_packer.c; drawn by packer.c. */
#ifndef PACKER_LOGIC_H
#define PACKER_LOGIC_H

#include <stdbool.h>
#include <stdint.h>

#define PK_N        4             /* grid size */
#define PK_CELLS    (PK_N * PK_N)
#define PK_GOAL     12            /* size class of the goal block: 2M */
#define PK_START    2             /* blocks at the start */
#define PK_TWO_IN   10            /* one new block in PK_TWO_IN is a 2K, the others 1K */

enum { PK_UP = 0, PK_RIGHT, PK_DOWN, PK_LEFT };                        /* push directions */

typedef struct {
  uint8_t cell[PK_N][PK_N];       /* [y][x]: 0 empty, e = block of 1K << (e - 1) */
  uint16_t packed;                /* cells (bit y * PK_N + x) packed by the last push */
  int8_t new_x, new_y;            /* the block brought by the last push, -1 none */
  uint8_t top;                    /* biggest size class so far */
  uint32_t rng;                   /* xorshift32 state, never 0 */
  uint32_t score;                 /* sum of the packed blocks, in K */
  uint32_t moves;                 /* pushes that changed the grid */
  bool goal;                      /* a PK_GOAL block was made */
  bool over;                      /* no push changes the grid any more */
} pk_game_t;

/* New game with PK_START blocks; seed from the TRNG (0 is replaced by a constant). */
void pk_new(pk_game_t *g, uint32_t seed);
/* Push all blocks towards dir (PK_UP ... PK_LEFT). Returns false (and changes nothing, no new
 * block) when no block can move or pack that way, on any other value and after game over. */
bool pk_move(pk_game_t *g, int dir);
/* Would a push towards dir change the grid? */
bool pk_can_push(const pk_game_t *g, int dir);
/* Does any push change the grid? */
bool pk_can_move(const pk_game_t *g);
/* Free cells. */
int pk_free(const pk_game_t *g);
/* Size of a block of class e in K (0 for e = 0). */
uint32_t pk_value_k(uint8_t e);
/* Label of a block of class e: "1K" ... "512K", "1M" ... "512M", "1G" ...; "" for e = 0.
 * out must hold PK_LABEL_MAX bytes. */
#define PK_LABEL_MAX 8
void pk_label(uint8_t e, char out[PK_LABEL_MAX]);
/* Direction name: "up", "right", "down", "left". */
const char *pk_dir_name(int dir);

#endif /* PACKER_LOGIC_H */
