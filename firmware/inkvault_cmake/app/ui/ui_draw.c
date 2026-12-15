/* See ui_draw.h. */
#include "ui_draw.h"

#include <string.h>

#include "fonts.h"
#include "ivg_decode.h"
#include "ivg_fonts.h"

/* ivg_font_t has the layout of the firmware font_t (graphics pack export). */
static const font_t *const fonts[UF_COUNT] = {
  (const font_t *)&ivg_font_t12, (const font_t *)&ivg_font_t14b, (const font_t *)&ivg_font_t16b,
  (const font_t *)&ivg_font_t20b, (const font_t *)&ivg_font_t24b, (const font_t *)&ivg_font_t32b,
};
static const font_t *const sym_fonts[UF_COUNT] = {
  (const font_t *)&ivg_font_t12_sym, (const font_t *)&ivg_font_t14b_sym, (const font_t *)&ivg_font_t16b_sym,
  (const font_t *)&ivg_font_t20b_sym, (const font_t *)&ivg_font_t24b_sym, (const font_t *)&ivg_font_t32b_sym,
};

static uint8_t scratch[IVG_SCRATCH_MAX];

int ui_font_h(ui_font_t f)
{
  return fonts[f]->height;
}

int ui_text(int x, int y, const char *s, ui_font_t f, gfx_color_t c)
{
  char one[2] = { 0, 0 };
  for (; *s; s++) {
    one[0] = *s;
    const font_t *ft = ((unsigned char)*s < 0x20u) ? sym_fonts[f] : fonts[f];
    gfx_text(x, y, one, ft, c);
    x += fonts[f]->width;
  }
  return x;
}

int ui_text_w(const char *s, ui_font_t f)
{
  return (int)strlen(s) * fonts[f]->width;
}

void ui_text_center(int y, const char *s, ui_font_t f, gfx_color_t c)
{
  ui_text((UI_W - ui_text_w(s, f)) / 2, y, s, f, c);
}

void ui_text_right(int x_right, int y, const char *s, ui_font_t f, gfx_color_t c)
{
  ui_text(x_right - ui_text_w(s, f), y, s, f, c);
}

/* Glyph pixel of a font (outside the cell = 0). */
static bool glyph_bit(const font_t *f, char ch, int col, int row)
{
  if (col < 0 || row < 0 || col >= f->width || row >= f->height) return false;
  if (ch < f->first || ch > f->last) return false;
  const uint8_t *g = f->bitmap + (uint32_t)(ch - f->first) * f->height * f->bytes_per_row;
  return (g[row * f->bytes_per_row + (col >> 3)] & (0x80u >> (col & 7))) != 0u;
}

/* Text at twice the size with the EPX / Scale2x rule: each pixel becomes a
 * 2x2 block whose corners take the colour of two equal neighbours, so the
 * diagonals stay smooth instead of turning into stairs. */
int ui_text_big(int x, int y, const char *s, ui_font_t fi, gfx_color_t c)
{
  const font_t *f = fonts[fi];
  for (; *s; s++, x += 2 * f->width) {
    if (*s == ' ') continue;
    for (int r = 0; r < f->height; r++) {
      for (int k = 0; k < f->width; k++) {
        bool p = glyph_bit(f, *s, k, r);
        bool a = glyph_bit(f, *s, k, r - 1), b = glyph_bit(f, *s, k + 1, r);
        bool l = glyph_bit(f, *s, k - 1, r), d = glyph_bit(f, *s, k, r + 1);
        bool e[4] = { p, p, p, p };
        if (l == a && l != d && a != b) e[0] = a;
        if (a == b && a != l && b != d) e[1] = b;
        if (d == l && d != b && l != a) e[2] = l;
        if (b == d && b != a && d != l) e[3] = d;
        for (int q = 0; q < 4; q++) {
          if (e[q]) gfx_pixel(x + 2 * k + (q & 1), y + 2 * r + (q >> 1), c);
        }
      }
    }
  }
  return x;
}

static uint8_t agent_on;

void ui_draw_set_agent(uint8_t level)
{
  agent_on = level;
}

void ui_status_bar(const char *left, const char *right, bool fox)
{
  gfx_fill_rect(0, 0, UI_W, UI_BAR_H, GFX_BLACK);
  int x = 3, r = UI_W - 3;
  if (fox) {
    ui_asset(IVG_FOX_MINI, 0, 2, 1, false, true);
    x = 20;
  }
  if (agent_on) {                       /* agent connected: two linked squares at the right edge */
    if (agent_on >= 2u) gfx_fill_rect(UI_W - 9, 4, 4, 4, GFX_WHITE);   /* encrypted: both squares filled */
    else gfx_rect(UI_W - 9, 4, 4, 4, GFX_WHITE);
    gfx_fill_rect(UI_W - 6, 7, 4, 4, GFX_WHITE);
    r = UI_W - 12;
  }
  int end = left ? ui_text(x, 1, left, UF_12, GFX_WHITE) : x;
  /* the short state on the right only where it does not collide with the title (agent mark, long titles) */
  if (right && r - ui_text_w(right, UF_12) >= end + 4) ui_text_right(r, 1, right, UF_12, GFX_WHITE);
}

void ui_quad_icon(int x, int y, int quad, gfx_color_t c)
{
  for (int q = 0; q < 4; q++) {
    int cx = x + (q & 1) * 5, cy = y + (q >> 1) * 5;
    if (q == quad) {
      gfx_fill_rect(cx, cy, 4, 4, c);
    } else {
      gfx_rect(cx, cy, 4, 4, c);
    }
  }
}

void ui_hline_dotted(int x, int y, int w)
{
  for (int i = 0; i < w; i += 2) gfx_pixel(x + i, y, GFX_BLACK);
}

void ui_rect_dashed(int x, int y, int w, int h)
{
  for (int i = 0; i < w; i++) {
    if ((i % 5) < 3) {
      gfx_pixel(x + i, y, GFX_BLACK);
      gfx_pixel(x + i, y + h - 1, GFX_BLACK);
    }
  }
  for (int j = 0; j < h; j++) {
    if ((j % 5) < 3) {
      gfx_pixel(x, y + j, GFX_BLACK);
      gfx_pixel(x + w - 1, y + j, GFX_BLACK);
    }
  }
}

void ui_softkeys(const ui_key_t keys[5])
{
  /* button number -> position (x, y): B1 UL, B2 LL, B3 LR, B4 UR */
  static const int16_t pos[5][2] = { { 0, 0 }, { 1, 248 }, { 1, 277 }, { 66, 277 }, { 66, 248 } };
  const int w = 61, h = 18;
  for (int b = 1; b <= 4; b++) {
    int x = pos[b][0], y = pos[b][1];
    const ui_key_t *k = &keys[b];
    if (k->label == NULL) {
      ui_rect_dashed(x, y, w, h);
      continue;
    }
    bool inv = (k->style == UK_PRIMARY);
    if (inv) {
      gfx_fill_rect(x + 1, y, w - 2, h, GFX_BLACK);
      gfx_fill_rect(x, y + 1, w, h - 2, GFX_BLACK);
    } else {
      gfx_hline(x + 1, y, w - 2, GFX_BLACK);
      gfx_hline(x + 1, y + h - 1, w - 2, GFX_BLACK);
      gfx_vline(x, y + 1, h - 2, GFX_BLACK);
      gfx_vline(x + w - 1, y + 1, h - 2, GFX_BLACK);
    }
    gfx_color_t c = inv ? GFX_WHITE : GFX_BLACK;
    int tw = ui_text_w(k->label, UF_12);
    int tx = x + (w - tw) / 2;
    if (k->quad >= 0) {
      ui_quad_icon(x + 4, y + 4, k->quad, c);
      tx = x + 15 + (w - 15 - tw) / 2;
    }
    ui_text(tx, y + 3, k->label, UF_12, c);
  }
}

void ui_progress(int x, int y, int w, int h, int total, int filled)
{
  gfx_rect(x, y, w, h, GFX_BLACK);
  if (total <= 0) return;
  if (filled > total) filled = total;
  int inner = w - 4;
  for (int i = 0; i < filled; i++) {
    int x0 = x + 2 + (inner * i) / total;
    int x1 = x + 2 + (inner * (i + 1)) / total - 1;
    gfx_fill_rect(x0, y + 2, x1 - x0, h - 4, GFX_BLACK);
  }
}

void ui_row(int y, const char *key, const char *value, bool sel)
{
  gfx_color_t c = sel ? GFX_WHITE : GFX_BLACK;
  if (sel) gfx_fill_rect(0, y, UI_W, UI_ROW_PITCH - 1, GFX_BLACK);
  ui_text(UI_MARGIN, y + 1, key, UF_12, c);
  if (value) ui_text_right(UI_W - UI_MARGIN, y + 1, value, UF_12, c);
}

int ui_field(int y, const char *label)
{
  int x = ui_text(UI_MARGIN, y, label, UF_12, GFX_BLACK) + 2;
  ui_hline_dotted(x, y + 10, UI_W - UI_MARGIN - x);
  return y + 13;
}

/* ------------------------------------------------------------------ */
/* Assets                                                              */

static void put_pixel(void *ctx, int x, int y, ivg_colour_t c)
{
  bool invert = (ctx != NULL);
  gfx_color_t g = (c == IVG_RED) ? GFX_RED : (c == IVG_BLACK) ? GFX_BLACK : GFX_WHITE;
  if (invert && g != GFX_RED) g = (g == GFX_BLACK) ? GFX_WHITE : GFX_BLACK;
  gfx_pixel(x, y, g);
}

void ui_asset(ivg_asset_id_t id, unsigned frame, int x, int y, bool full, bool invert)
{
  if (id >= IVG_ASSET_COUNT) return;
  const ivg_asset_t *a = &ivg_assets[id];
  ivg_target_t t = { put_pixel, invert ? (void *)1 : NULL, full ? IVG_RED_KEEP : IVG_RED_DITHER25,
                     scratch, sizeof(scratch) };
  if (a->kind == IVG_KIND_IMAGE) {
    (void)ivg_image_draw(&t, a->data, a->size, x, y);
  } else {
    (void)ivg_anim_draw(&t, a->data, a->size, frame, x, y);
  }
}

/* Mirrored drawing: the asset's own pixels are placed into its box at (x, y), flipped left-right and/or
 * upside down. */
static struct {
  int x, y, w, h;
  uint8_t flip;
} tf;

static void put_pixel_tf(void *ctx, int x, int y, ivg_colour_t c)
{
  int px = (tf.flip & UI_FLIP_X) ? tf.w - 1 - x : x, py = (tf.flip & UI_FLIP_Y) ? tf.h - 1 - y : y;
  put_pixel(ctx, tf.x + px, tf.y + py, c);
}

/* Overlay pixels: white is transparent, red is opaque white, black is black. */
static void put_pixel_ov(void *ctx, int x, int y, ivg_colour_t c)
{
  (void)ctx;
  if (c == IVG_WHITE) return;
  int px = (tf.flip & UI_FLIP_X) ? tf.w - 1 - x : x, py = (tf.flip & UI_FLIP_Y) ? tf.h - 1 - y : y;
  gfx_pixel(tf.x + px, tf.y + py, c == IVG_RED ? GFX_WHITE : GFX_BLACK);
}

static void draw_tf(ivg_asset_id_t id, unsigned frame, int x, int y, uint8_t flip, bool overlay)
{
  if (id >= IVG_ASSET_COUNT) return;
  ui_asset_size(id, &tf.w, &tf.h);
  tf.x = x;
  tf.y = y;
  tf.flip = flip;
  const ivg_asset_t *a = &ivg_assets[id];
  ivg_target_t t = { overlay ? put_pixel_ov : put_pixel_tf, NULL, overlay ? IVG_RED_KEEP : IVG_RED_DITHER25,
                     scratch, sizeof(scratch) };
  if (a->kind == IVG_KIND_IMAGE) (void)ivg_image_draw(&t, a->data, a->size, 0, 0);
  else (void)ivg_anim_draw(&t, a->data, a->size, frame, 0, 0);
}

void ui_asset_flip(ivg_asset_id_t id, unsigned frame, int x, int y, uint8_t flip)
{
  draw_tf(id, frame, x, y, flip, false);
}

void ui_asset_overlay(ivg_asset_id_t id, unsigned frame, int x, int y, uint8_t flip)
{
  draw_tf(id, frame, x, y, flip, true);
}

void ui_logo(ivg_asset_id_t id, int x, int y, bool full)
{
  if (id >= IVG_ASSET_COUNT) return;
  const ivg_asset_t *a = &ivg_assets[id];
  ivg_target_t t = { put_pixel, NULL, full ? IVG_RED_KEEP : IVG_RED_AS_BLACK, scratch, sizeof(scratch) };
  (void)ivg_image_draw(&t, a->data, a->size, x, y);
}

void ui_asset_size(ivg_asset_id_t id, int *w, int *h)
{
  uint16_t ww = 0, hh = 0;
  *w = *h = 0;
  if (id >= IVG_ASSET_COUNT) return;
  const ivg_asset_t *a = &ivg_assets[id];
  if (a->kind == IVG_KIND_IMAGE) {
    (void)ivg_image_size(a->data, a->size, &ww, &hh);
  } else {
    ivg_anim_info_t info;
    if (ivg_anim_info(a->data, a->size, &info) == IVG_OK) {
      ww = info.width;
      hh = info.height;
    }
  }
  *w = ww;
  *h = hh;
}
