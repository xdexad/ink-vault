/* How the device fingerprint (devfp.h) is shown: a short code and a small
 * mirrored picture (identicon). Pure functions, no hardware: tested on the host. */
#ifndef FP_ART_H
#define FP_ART_H

#include <stdbool.h>
#include <stdint.h>

#define FP_ART_LEN    5u    /* fingerprint bytes (= DEVFP_LEN) */
#define FP_CODE_SIZE  10u   /* "7K3Q-9XAB" and the NUL */
#define FP_GRID       5     /* the picture is FP_GRID x FP_GRID cells */

/* Eight characters of Crockford base32 (0-9, A-Z without I, L, O, U), the 40 bits
 * most significant first, as two groups of four: "7K3Q-9XAB". */
void fp_code(const uint8_t fp[FP_ART_LEN], char out[FP_CODE_SIZE]);

/* 5 x 5 cells, mirrored left to right (column c equals column 4 - c): bit
 * row * FP_GRID + col set = a filled cell. The 15 free cells are the 40 bits
 * folded together, so flipping any one of the 40 bits changes the picture; a picture
 * with fewer than 4 or more than 11 of its free cells filled is inverted in a
 * fixed checker pattern, so it is never (nearly) empty or full. */
uint32_t fp_pattern(const uint8_t fp[FP_ART_LEN]);

static inline bool fp_cell(uint32_t pattern, int row, int col)
{
  return (pattern >> (row * FP_GRID + col)) & 1u;
}

#endif /* FP_ART_H */
