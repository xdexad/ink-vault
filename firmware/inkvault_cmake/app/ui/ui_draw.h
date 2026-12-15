/* UI drawing helpers: the components of the e-paper design (status bar,
 * 2x2 soft keys next to the buttons, quadrant markers, dotted rules, fields,
 * progress bars) on top of gfx + the Terminus fonts and
 * IVI/IVA assets (app/gfx/ivg). Portrait canvas 128 x 296. */
#ifndef UI_DRAW_H
#define UI_DRAW_H

#include <stdbool.h>
#include <stdint.h>

#include "gfx.h"
#include "ivg_assets.h"

#define UI_W          128
#define UI_HEIGHT     296
#define UI_BAR_H      14     /* status bar */
#define UI_TOP        18     /* content area */
#define UI_BOTTOM     244
#define UI_MARGIN     4

typedef enum { UF_12, UF_14B, UF_16B, UF_20B, UF_24B, UF_32B, UF_COUNT } ui_font_t;

/* Text; characters 0x01..0x05 are symbols (UI_SYM_*). Returns the end x. */
#define UI_SYM_BULLET  "\x01"
#define UI_SYM_UP      "\x02"
#define UI_SYM_DOWN    "\x03"
#define UI_SYM_MIDDOT  "\x04"
int ui_text(int x, int y, const char *s, ui_font_t f, gfx_color_t c);
int ui_text_w(const char *s, ui_font_t f);
int ui_font_h(ui_font_t f);
void ui_text_center(int y, const char *s, ui_font_t f, gfx_color_t c);
void ui_text_right(int x_right, int y, const char *s, ui_font_t f, gfx_color_t c);
/* Twice the size, diagonals smoothed (EPX); width 2 * ui_text_w(). Digits and letters only. */
int ui_text_big(int x, int y, const char *s, ui_font_t f, gfx_color_t c);

/* Inverted bar at the top: left context, right state; optional mini fox. */
void ui_status_bar(const char *left, const char *right, bool fox);
/* Status-bar mark: 1 an agent has the companion port open, 2 the link is encrypted. */
void ui_draw_set_agent(uint8_t level);

/* Soft keys: index = button number 1..4 (B1 upper left, B2 lower left,
 * B4 upper right, B3 lower right). label NULL = unused (dashed outline).
 * quad >= 0 draws a quadrant marker (0 UL, 1 UR, 2 LL, 3 LR) before the label. */
typedef enum { UK_NORMAL = 0, UK_PRIMARY } ui_key_style_t;
typedef struct {
  const char *label;
  ui_key_style_t style;
  int8_t quad;
} ui_key_t;
void ui_softkeys(const ui_key_t keys[5]);

void ui_quad_icon(int x, int y, int quad, gfx_color_t c);
void ui_hline_dotted(int x, int y, int w);
void ui_rect_dashed(int x, int y, int w, int h);
/* Frame with segments filled out of total. */
void ui_progress(int x, int y, int w, int h, int total, int filled);
/* "label ........" leader line at y; returns the y of the value line. */
int ui_field(int y, const char *label);

/* Settings-style row at y (pitch UI_ROW_PITCH): key left, value right,
 * inverted when selected. */
#define UI_ROW_PITCH 15
void ui_row(int y, const char *key, const char *value, bool sel);

/* Draw an IVI image or IVA frame; full = FULL refresh (red kept), else the
 * red pixels are dithered; invert swaps black and white. */
void ui_asset(ivg_asset_id_t id, unsigned frame, int x, int y, bool full, bool invert);
/* InkVault ink drop (IVG_LOGO_DROP*): red kept on a FULL refresh, drawn black on PARTIAL (never dithered). */
void ui_logo(ivg_asset_id_t id, int x, int y, bool full);
void ui_asset_size(ivg_asset_id_t id, int *w, int *h);
/* An asset mirrored in its box at (x, y), without red (partial refresh); parts off the screen are clipped. */
#define UI_FLIP_X 1u
#define UI_FLIP_Y 2u
void ui_asset_flip(ivg_asset_id_t id, unsigned frame, int x, int y, uint8_t flip);
/* An overlay drawn over what is there (a hat over Vix's head, a small prop): the asset's white pixels are
 * transparent, its red pixels are drawn white (opaque), black stays black. Mirrored like ui_asset_flip. */
void ui_asset_overlay(ivg_asset_id_t id, unsigned frame, int x, int y, uint8_t flip);

#endif /* UI_DRAW_H */
