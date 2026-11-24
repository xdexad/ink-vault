/* See gfx.h. Native buffer: EPD_NATIVE_H rows x EPD_NATIVE_W columns. */
#include "gfx.h"

#include <string.h>

#include "epd_ssd1680.h"

static uint8_t *buf;      /* bw plane: 1 = white */
static uint8_t *buf_red;  /* red plane: 1 = red */
static uint8_t rot;
static bool mirror;

void gfx_init(uint8_t *bw, uint8_t *red)
{
  buf = bw;
  buf_red = red;
  rot = 0;
  mirror = false;
}

void gfx_set_rotation(uint8_t r) { rot = r & 3u; }
uint8_t gfx_get_rotation(void) { return rot; }
void gfx_set_mirror(bool m) { mirror = m; }
bool gfx_get_mirror(void) { return mirror; }

int gfx_width(void) { return (rot & 1u) ? (int)EPD_NATIVE_W : (int)EPD_NATIVE_H; }
int gfx_height(void) { return (rot & 1u) ? (int)EPD_NATIVE_H : (int)EPD_NATIVE_W; }

void gfx_clear(gfx_color_t c)
{
  memset(buf, c == GFX_BLACK ? 0x00 : 0xFF, EPD_FB_SIZE);
  memset(buf_red, c == GFX_RED ? 0xFF : 0x00, EPD_FB_SIZE);
}

void gfx_pixel(int x, int y, gfx_color_t c)
{
  int w = gfx_width();
  int h = gfx_height();
  int nx, ny;

  if (x < 0 || y < 0 || x >= w || y >= h) {
    return;
  }
  if (mirror) {
    x = w - 1 - x;
  }
  switch (rot) {
    case 0:  nx = (int)EPD_NATIVE_W - 1 - y; ny = x;                          break;
    case 1:  nx = x;                          ny = y;                          break;
    case 2:  nx = y;                          ny = (int)EPD_NATIVE_H - 1 - x;  break;
    default: nx = (int)EPD_NATIVE_W - 1 - x; ny = (int)EPD_NATIVE_H - 1 - y;  break;
  }
  uint32_t idx = (uint32_t)ny * EPD_ROW_BYTES + ((uint32_t)nx >> 3);
  uint8_t bit = (uint8_t)(0x80u >> (nx & 7));
  if (c == GFX_BLACK) {
    buf[idx] &= (uint8_t)~bit;
  } else {
    buf[idx] |= bit;           /* white or red: white underneath in bw plane */
  }
  if (c == GFX_RED) {
    buf_red[idx] |= bit;
  } else {
    buf_red[idx] &= (uint8_t)~bit;
  }
}

void gfx_hline(int x, int y, int w, gfx_color_t c)
{
  for (int i = 0; i < w; i++) gfx_pixel(x + i, y, c);
}

void gfx_vline(int x, int y, int h, gfx_color_t c)
{
  for (int i = 0; i < h; i++) gfx_pixel(x, y + i, c);
}

void gfx_rect(int x, int y, int w, int h, gfx_color_t c)
{
  gfx_hline(x, y, w, c);
  gfx_hline(x, y + h - 1, w, c);
  gfx_vline(x, y, h, c);
  gfx_vline(x + w - 1, y, h, c);
}

void gfx_fill_rect(int x, int y, int w, int h, gfx_color_t c)
{
  for (int j = 0; j < h; j++) gfx_hline(x, y + j, w, c);
}

static void glyph(int x, int y, char ch, const font_t *f, gfx_color_t c)
{
  if (ch < f->first || ch > f->last) {
    ch = '?';
  }
  const uint8_t *g = f->bitmap + (uint32_t)(ch - f->first) * f->height * f->bytes_per_row;
  for (int row = 0; row < f->height; row++) {
    for (int col = 0; col < f->width; col++) {
      if (g[row * f->bytes_per_row + (col >> 3)] & (0x80u >> (col & 7))) {
        gfx_pixel(x + col, y + row, c);
      }
    }
  }
}

int gfx_text(int x, int y, const char *s, const font_t *f, gfx_color_t c)
{
  while (*s) {
    glyph(x, y, *s++, f, c);
    x += f->width;
  }
  return x;
}

int gfx_text_width(const char *s, const font_t *f)
{
  return (int)strlen(s) * f->width;
}
