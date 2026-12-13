/* The kernel's band on the e-paper (privileged).
 *
 * The application draws the screens and drives the panel, but every byte it sends over the display
 * SPI goes through the kernel (kapi.h): commands one at a time through kband_tx(), the two RAM
 * planes by DMA only while D/C selects data. Just before the panel's Master Activation command the
 * kernel looks at kconfirm: while a confirmation is armed it writes its own band into the top
 * KBAND_ROWS rows of the panel RAM (white text on black, the two lines of kconfirm_describe()), so
 * every refresh shows what the kernel will really allow. When nothing is armed any more, the next
 * refresh takes the band away again. kconfirm counts a B4 hold only after the refresh that carried
 * the band has finished.
 *
 * Limits (docs/HARDENING.md, section 10): application code that is not only buggy but hostile can
 * still hide the band, for example with its own waveform table or by flipping D/C during a DMA
 * plane. The band is meant against confusing screens and against application bugs. */
#ifndef KBAND_H
#define KBAND_H

#include <stdbool.h>
#include <stdint.h>

#define KBAND_ROWS  34u     /* two 16-pixel lines plus a 1-pixel margin each side */

/* Kernel call: a blocking transfer on the display SPI. 0 = sent. Refused: a command longer than one byte. */
int kband_tx(const uint8_t *data, uint32_t len);
/* Kernel check for a DMA plane: D/C must select data. */
bool kband_dma_ok(void);
/* Development builds (kapi.h): the band on the panel, KBAND_ROWS x 16 bytes in panel RAM order (rows top
 * down, 1 = white), for the screenshot tool. Returns 1 if it is on the panel. Nothing secret: it is shown. */
uint32_t kband_copy(uint8_t *out, uint32_t len);

#endif
