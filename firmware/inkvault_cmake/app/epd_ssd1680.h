/* Driver for the WeAct Studio 2.9" B/W/R e-paper module (SSD1680, 128x296).
 *
 * Wiring (Arduino header of NUCLEO-C5A3ZG):
 *   SCL  -> PA5  SPI1_SCK  (D13)      CS   -> PB5 (D10)
 *   SDA  -> PA7  SPI1_MOSI (D11)      D/C  -> PC6 (D9)
 *   BUSY -> PA8            (D7)       RES  -> PA9 (D8)
 *
 * Frame buffers use the controller's native layout: 296 rows of 16 bytes
 * (128 pixels), MSB = leftmost pixel.
 *   bw  plane: bit 1 = white, 0 = black
 *   red plane: bit 1 = red,   0 = not red (red wins over the bw plane)
 * Use gfx.h to draw in landscape/portrait coordinates.
 *
 * Two refresh modes:
 *   FULL    three-colour refresh with the panel's OTP waveform (~15 s, the
 *           screen flashes). Cleans ghosting; the only way to show red.
 *   PARTIAL black/white-only refresh with a custom waveform (<1 s, no
 *           flashing). Red pixels from the last FULL refresh stay as they are.
 * Do a FULL refresh from time to time (timer / between sessions) to remove
 * ghosting accumulated by PARTIAL refreshes.
 *
 * Everything after boot is non-blocking: epd_refresh_start() queues the job
 * and a small state machine (advanced by epd_is_busy(), call it from the main
 * loop) runs the controller re-init when needed (after PARTIAL -> FULL, sleep
 * or an error), sends the frame and waits for BUSY with a timeout.
 * The frame buffers passed in must stay unchanged while epd_is_busy().
 * Errors (BUSY timeout, SPI) are reported once by epd_take_error(); the next
 * refresh then re-initialises the controller automatically.
 *
 * Kernel object: the application calls these functions through the kernel gate (kapi.h) and reaches
 * neither SPI1 nor the control pins (mpu.h). The frame planes it passes are checked to lie in
 * application memory; the kernel adds its band (kband.h) after them. */
#ifndef EPD_SSD1680_H
#define EPD_SSD1680_H

#include <stdbool.h>
#include <stdint.h>

#define EPD_NATIVE_W      128u                    /* pixels per RAM row */
#define EPD_NATIVE_H      296u                    /* RAM rows (gate lines) */
#define EPD_ROW_BYTES     (EPD_NATIVE_W / 8u)
#define EPD_FB_SIZE       (EPD_ROW_BYTES * EPD_NATIVE_H)  /* 4736 bytes per plane */

typedef enum {
  EPD_REFRESH_FULL = 0,   /* three-colour, OTP waveform, slow, flashing */
  EPD_REFRESH_PARTIAL,    /* black/white only, custom waveform, fast */
} epd_refresh_t;

typedef enum {
  EPD_LUT_KEEP = 0,       /* default: unchanged pixels not driven, red survives */
  EPD_LUT_WEACT,          /* WeAct b/w panel LUT: keep pulses, erases red */
  EPD_LUT_COUNT,
} epd_lut_t;

typedef enum {
  EPD_OK = 0,
  EPD_ERR_TIMEOUT,        /* BUSY stayed high */
  EPD_ERR_SPI,
  EPD_ERR_BUSY,           /* a refresh is still running */
} epd_status_t;

/* Hardware reset + controller init. Blocking (~100 ms): boot / recovery only. */
epd_status_t epd_init(void);
/* Non-blocking: the next refresh starts with a full controller re-init. */
void epd_request_reinit(void);
/* Queue a refresh. Returns immediately (EPD_ERR_BUSY if one is running).
 * red may be NULL (no red). Ignored for PARTIAL. */
epd_status_t epd_refresh_start(const uint8_t *bw, const uint8_t *red, epd_refresh_t mode);
/* Advances the state machine; true while an init or refresh is running. */
bool epd_is_busy(void);
/* Last asynchronous error (EPD_OK if none); clears it. */
epd_status_t epd_take_error(void);
/* True if frames are streamed by LPDMA (false: blocking SPI fallback). */
bool epd_dma_enabled(void);
/* Raw BUSY pin level (true = high). */
bool epd_busy_pin(void);
/* Select the PARTIAL waveform (loaded before the next PARTIAL refresh). */
void epd_set_partial_lut(epd_lut_t lut);
epd_lut_t epd_get_partial_lut(void);
/* Deep sleep; the next refresh wakes the controller with a re-init. */
epd_status_t epd_sleep(void);
/* Tell the driver which b/w image the panel shows (the "old" data of the
 * next PARTIAL), e.g. after a restart while the panel kept its image. */
void epd_set_shown(const uint8_t *bw);
/* Duration of the last finished refresh in ms (0 if none yet). */
uint32_t epd_last_refresh_ms(void);

#endif /* EPD_SSD1680_H */
