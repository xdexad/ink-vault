/* Kernel I/O for the application: the button levels and the status LEDs (privileged).
 *
 * The application has no access to the GPIO ports at all (mpu.h): the e-paper's control pins (CS, D/C,
 * RES, BUSY) are on the same ports as the buttons, and the display belongs to the kernel
 * (epd_ssd1680.h), so that its band (kband.h) cannot be hidden. These two calls are what the
 * application still needs. */
#ifndef KIO_H
#define KIO_H

#include <stdbool.h>
#include <stdint.h>

/* Raw button levels: bit n set = button n+1 pressed (B1 PH5, B2 PA4, B3 PB3, B4 PA0; active low). */
uint32_t kio_buttons(void);
/* Status LED id (leds.h: 0 red PG1, 1 blue PG2) on or off. */
void kio_led(uint32_t id, bool on);

#endif
