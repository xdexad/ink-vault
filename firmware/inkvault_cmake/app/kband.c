/* The kernel's band on the e-paper, see kband.h. Kernel object: the band and its state live in the
 * privileged part of RAM. */
#include "kband.h"

#include <string.h>

#include "main.h"
#include "mx_spi1.h"
#include "epd_ssd1680.h"
#include "fonts.h"
#include "kconfirm.h"

/* Wiring as in epd_ssd1680.c: CS PB5, D/C PC6 (low = command). */
#define CS_PIN   5u
#define DC_PIN   6u

#define CMD_MASTER_ACTIVATE   0x20u
#define CMD_DISPLAY_UPDATE_2  0x22u
#define CMD_WRITE_RAM_BW      0x24u
#define CMD_WRITE_RAM_RED     0x26u
#define CMD_RAM_Y_RANGE       0x45u
#define CMD_RAM_X_COUNTER     0x4Eu
#define CMD_RAM_Y_COUNTER     0x4Fu
#define UPD_RUN_DISPLAY       0x04u   /* Display Update Control 2: the sequence drives the panel */
#define UPD_MODE_2            0x08u   /* ... in display mode 2: the red RAM holds the old image */

#define SPI_TIMEOUT_MS  100u

/* Band rows are RAM rows 0 .. KBAND_ROWS-1 (top of the screen at the default rotation, display.c),
 * EPD_ROW_BYTES bytes each; bw: 1 = white. */
static uint8_t band[KBAND_ROWS][EPD_ROW_BYTES];      /* the band of the current arming */
static uint8_t shown[KBAND_ROWS][EPD_ROW_BYTES];     /* the band on the panel */
static bool on_panel;
static uint8_t last_cmd;
static uint8_t update_ctl;

static void pin(GPIO_TypeDef *g, uint32_t n, bool high)
{
  g->BSRR = high ? (1u << n) : (1u << (n + 16u));
}

static bool dc_command(void)
{
  return (GPIOC->ODR & (1u << DC_PIN)) == 0u;
}

static bool tx(const uint8_t *d, uint32_t n)
{
  return HAL_SPI_Transmit(mx_spi1_gethandle(), d, n, SPI_TIMEOUT_MS) == HAL_OK;
}

static bool command(uint8_t c, const uint8_t *d, uint32_t n)
{
  pin(GPIOB, CS_PIN, false);
  pin(GPIOC, DC_PIN, false);
  bool ok = tx(&c, 1u);
  pin(GPIOC, DC_PIN, true);
  if (ok && n > 0u) ok = tx(d, n);
  pin(GPIOB, CS_PIN, true);
  return ok;
}

/* Native layout as gfx.c at rotation 3: screen x -> native column 127 - x, screen y -> RAM row y. */
static void band_pixel(int x, int y, bool white)
{
  if (x < 0 || y < 0 || x >= (int)EPD_NATIVE_W || y >= (int)KBAND_ROWS) return;
  uint32_t nx = EPD_NATIVE_W - 1u - (uint32_t)x;
  uint8_t bit = (uint8_t)(0x80u >> (nx & 7u));
  if (white) band[y][nx >> 3] |= bit; else band[y][nx >> 3] &= (uint8_t)~bit;
}

static void band_line(int y, const char *s)
{
  const font_t *f = &font_8x16;
  int len = (int)strlen(s);
  int x = ((int)EPD_NATIVE_W - len * f->width) / 2;
  for (; *s != '\0'; s++, x += f->width) {
    char ch = (*s < f->first || *s > f->last) ? '?' : *s;
    const uint8_t *g = f->bitmap + (uint32_t)(ch - f->first) * f->height * f->bytes_per_row;
    for (int row = 0; row < f->height; row++) {
      for (int col = 0; col < f->width; col++) {
        if (g[row * f->bytes_per_row + (col >> 3)] & (0x80u >> (col & 7))) band_pixel(x + col, y + row, true);
      }
    }
  }
}

/* White text on black: nothing the screens draw looks like it. */
static void band_render(const char *l1, const char *l2)
{
  memset(band, 0x00, sizeof(band));
  band_line(1, l1);
  band_line(1 + 16, l2);
}

/* Write rows 0 .. KBAND_ROWS-1 of one RAM plane (data entry mode 0x01: X up, Y down). */
static bool write_plane(uint8_t cmd, const uint8_t (*rows)[EPD_ROW_BYTES], uint8_t fill)
{
  const uint8_t yr[4] = { KBAND_ROWS - 1u, 0u, 0u, 0u };
  const uint8_t yc[2] = { KBAND_ROWS - 1u, 0u };
  const uint8_t xc = 0u;
  bool ok = command(CMD_RAM_Y_RANGE, yr, 4u) && command(CMD_RAM_X_COUNTER, &xc, 1u) &&
            command(CMD_RAM_Y_COUNTER, yc, 2u);
  if (!ok) return false;
  pin(GPIOB, CS_PIN, false);
  pin(GPIOC, DC_PIN, false);
  ok = tx(&cmd, 1u);
  pin(GPIOC, DC_PIN, true);
  uint8_t line[EPD_ROW_BYTES];
  for (int y = (int)KBAND_ROWS - 1; ok && y >= 0; y--) {
    if (rows != NULL) memcpy(line, rows[y], sizeof(line)); else memset(line, fill, sizeof(line));
    ok = tx(line, sizeof(line));
  }
  pin(GPIOB, CS_PIN, true);
  return ok;
}

/* The driver's full window again (epd_ssd1680.c send_config / set_ram_pointer). */
static bool restore_window(void)
{
  const uint8_t yr[4] = { (EPD_NATIVE_H - 1u) & 0xFFu, ((EPD_NATIVE_H - 1u) >> 8) & 1u, 0u, 0u };
  const uint8_t yc[2] = { (EPD_NATIVE_H - 1u) & 0xFFu, ((EPD_NATIVE_H - 1u) >> 8) & 1u };
  const uint8_t xc = 0u;
  return command(CMD_RAM_Y_RANGE, yr, 4u) && command(CMD_RAM_X_COUNTER, &xc, 1u) &&
         command(CMD_RAM_Y_COUNTER, yc, 2u);
}

/* Just before a Master Activation: put the band into the panel RAM (or take it away again). */
static void before_activation(void)
{
  if ((update_ctl & UPD_RUN_DISPLAY) == 0u) return;   /* power on, OTP load: nothing is shown */
  bool mode2 = (update_ctl & UPD_MODE_2) != 0u;
  char l1[KCONFIRM_LINE + 1u], l2[KCONFIRM_LINE + 1u];
  uint32_t seq = 0;
  bool armed = kconfirm_band(l1, l2, &seq);
  if (!armed && !on_panel) return;
  pin(GPIOB, CS_PIN, true);                            /* the application's command byte is not sent yet */
  bool ok = true;
  if (armed) {
    band_render(l1, l2);
    /* Mode 2 compares the red RAM (old) with the bw RAM (new): the old band if one is shown, else the
     * application's own old image stays. Mode 1: no red inside the band. */
    if (mode2 && on_panel) ok = write_plane(CMD_WRITE_RAM_RED, (const uint8_t (*)[EPD_ROW_BYTES])shown, 0u);
    if (!mode2) ok = write_plane(CMD_WRITE_RAM_RED, NULL, 0x00u);
    if (ok) ok = write_plane(CMD_WRITE_RAM_BW, (const uint8_t (*)[EPD_ROW_BYTES])band, 0u);
    if (ok) {
      memcpy(shown, band, sizeof(shown));
      on_panel = true;
    }
  } else {
    /* Disarmed: a mode 2 refresh only drives changed pixels, so tell it the band is the old image. A
     * mode 1 refresh redraws everything from the application's planes. */
    if (mode2) ok = write_plane(CMD_WRITE_RAM_RED, (const uint8_t (*)[EPD_ROW_BYTES])shown, 0u);
    on_panel = false;
  }
  if (ok) ok = restore_window();
  pin(GPIOB, CS_PIN, false);                           /* as the application left them for its command */
  pin(GPIOC, DC_PIN, false);
  if (ok && armed) kconfirm_band_sent(seq);
}

int kband_tx(const uint8_t *data, uint32_t len)
{
  if (len == 0u) return 0;
  if (dc_command()) {
    if (len != 1u) return 1;                           /* commands go one byte at a time */
    last_cmd = data[0];
    if (last_cmd == CMD_MASTER_ACTIVATE) before_activation();
  } else if (last_cmd == CMD_DISPLAY_UPDATE_2) {
    update_ctl = data[0];
  }
  return tx(data, len) ? 0 : 1;
}

bool kband_dma_ok(void)
{
  return !dc_command();
}

uint32_t kband_copy(uint8_t *out, uint32_t len)
{
  if (len > sizeof(shown)) len = sizeof(shown);
  memcpy(out, shown, len);
  return on_panel ? 1u : 0u;
}
