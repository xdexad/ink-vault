/* The kernel's band on the e-paper (privileged).
 *
 * The application draws the screens; the panel driver is part of the kernel (epd_ssd1680.h) and the
 * application can reach neither the display SPI nor its control pins (mpu.h). Every command byte the
 * driver sends passes kband_tx(). Just before the panel's Master Activation command the kernel looks at
 * kconfirm: while a confirmation is armed it writes its own band into the top
 * KBAND_ROWS rows of the panel RAM (white text on black, the two lines of kconfirm_describe()), so
 * every refresh shows what the kernel will really allow. When nothing is armed any more, the next
 * refresh takes the band away again. kconfirm counts a B4 hold only after the refresh that carried
 * the band has finished.
 *
 * The application chooses only the two frame planes, the refresh kind and one of the driver's fixed
 * waveforms; the band is written after its planes, so even hostile application code cannot hide or
 * change it. It can still draw a band-like picture while nothing is armed: that allows nothing. */
#ifndef KBAND_H
#define KBAND_H

#include <stdbool.h>
#include <stdint.h>

#define KBAND_ROWS  34u     /* two 16-pixel lines plus a 1-pixel margin each side */

/* The driver's blocking transfers on the display SPI. 0 = sent. Refused: a command longer than one byte. */
int kband_tx(const uint8_t *data, uint32_t len);
/* Development builds (kapi.h): the band on the panel, KBAND_ROWS x 16 bytes in panel RAM order (rows top
 * down, 1 = white), for the screenshot tool. Returns 1 if it is on the panel. Nothing secret: it is shown. */
uint32_t kband_copy(uint8_t *out, uint32_t len);

#endif
