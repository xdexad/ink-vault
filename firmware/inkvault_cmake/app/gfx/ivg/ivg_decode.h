/* InkVault graphics decoder (reference implementation).
 *
 * Decodes IVI1 images and IVA1 animations and draws them through
 * a pixel callback, so it works with any frame buffer / rotation (e.g. map it to gfx_pixel()).
 * No dynamic allocation; the caller provides a scratch buffer of IVG_SCRATCH_MAX bytes
 * (see ivg_assets.h). Supports raw, PackBits and heatshrink (window 2^W, lookahead 2^L) data.
 *
 * Status: tested on the host against the Python tools (export/test). Not yet in the firmware:
 * integration is done by the `general` agent.
 */
#ifndef IVG_DECODE_H
#define IVG_DECODE_H

#include <stddef.h>
#include <stdint.h>

typedef enum {
  IVG_WHITE = 0,
  IVG_BLACK = 1,
  IVG_RED = 2,
} ivg_colour_t;

/* What to do with red pixels. PARTIAL refresh cannot show new red: draw fur as a dither. */
typedef enum {
  IVG_RED_KEEP = 0,     /* FULL refresh screens */
  IVG_RED_DITHER25,     /* black dot on even x and even y (sprite coordinates), else white */
  IVG_RED_DITHER50,     /* checkerboard */
  IVG_RED_AS_WHITE,
  IVG_RED_AS_BLACK,
} ivg_red_mode_t;

typedef void (*ivg_pixel_fn)(void *ctx, int x, int y, ivg_colour_t c);

typedef struct {
  ivg_pixel_fn pixel;     /* called for every opaque pixel */
  void *ctx;
  ivg_red_mode_t red;
  uint8_t *scratch;       /* decode buffer */
  size_t scratch_size;
} ivg_target_t;

typedef struct {
  uint16_t width, height;
  uint8_t frames, steps;
  uint8_t refresh;        /* 0 = partial, 1 = full */
  uint8_t anchor_x, anchor_y;
  uint8_t loop;           /* 0 = forever */
} ivg_anim_info_t;

typedef enum {
  IVG_OK = 0,
  IVG_ERR_FORMAT = -1,    /* bad magic / truncated data */
  IVG_ERR_SCRATCH = -2,   /* scratch buffer too small */
  IVG_ERR_RANGE = -3,     /* frame / step index out of range */
} ivg_status_t;

/* Heatshrink LZSS decoder: returns bytes produced (== out_len on success) or a negative error. */
int ivg_heatshrink_decode(const uint8_t *in, size_t in_len, uint8_t *out, size_t out_len,
                          unsigned window_bits, unsigned lookahead_bits);

/* IVI1 still image. */
ivg_status_t ivg_image_size(const uint8_t *data, size_t len, uint16_t *w, uint16_t *h);
ivg_status_t ivg_image_draw(const ivg_target_t *t, const uint8_t *data, size_t len, int x, int y);

/* IVA1 animation (or a set of variants such as head expressions: frame N = variant N). */
ivg_status_t ivg_anim_info(const uint8_t *data, size_t len, ivg_anim_info_t *info);
/* Step table: which frame to show at step s and for how long (ms, minimum; the panel refresh may
 * take longer). */
ivg_status_t ivg_anim_step(const uint8_t *data, size_t len, unsigned step, uint8_t *frame,
                           uint16_t *duration_ms);
/* Draws frame f: the key frame (outside the patch rectangle) + the patch of frame f. */
ivg_status_t ivg_anim_draw(const ivg_target_t *t, const uint8_t *data, size_t len, unsigned frame,
                           int x, int y);

#endif /* IVG_DECODE_H */
