/* Minimal 1-bpp drawing on the e-paper frame buffer with rotation. */
#ifndef GFX_H
#define GFX_H

#include <stdbool.h>
#include <stdint.h>

#include "fonts.h"

typedef enum {
  GFX_WHITE = 0,
  GFX_BLACK = 1,
  GFX_RED = 2,     /* only visible after a FULL refresh */
} gfx_color_t;

/* bw/red: native planes (EPD_FB_SIZE bytes each), see epd_ssd1680.h.
 * rotation 0/2 = landscape 296x128, 1/3 = portrait 128x296 */
void gfx_init(uint8_t *bw, uint8_t *red);
void gfx_set_rotation(uint8_t rotation);
uint8_t gfx_get_rotation(void);
void gfx_set_mirror(bool mirror);
bool gfx_get_mirror(void);
int gfx_width(void);
int gfx_height(void);

void gfx_clear(gfx_color_t c);
void gfx_pixel(int x, int y, gfx_color_t c);
void gfx_hline(int x, int y, int w, gfx_color_t c);
void gfx_vline(int x, int y, int h, gfx_color_t c);
void gfx_rect(int x, int y, int w, int h, gfx_color_t c);
void gfx_fill_rect(int x, int y, int w, int h, gfx_color_t c);
/* Draws text; returns x after the last glyph. '\n' is not handled. */
int gfx_text(int x, int y, const char *s, const font_t *f, gfx_color_t c);
int gfx_text_width(const char *s, const font_t *f);

#endif /* GFX_H */
