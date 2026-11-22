/* USB CDC ACM: a virtual serial port for the companion tool (Linux
 * /dev/ttyACMx, Windows COMx, macOS /dev/cu.usbmodem*). Baud rate etc. are
 * accepted and ignored. Data is buffered in ring buffers; the port counts as
 * connected while the host holds DTR (port open). */
#ifndef USB_CDC_H
#define USB_CDC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "usb_core.h"

extern const usb_class_t usb_cdc_class;

bool usb_cdc_connected(void);
/* Non-blocking; return the number of bytes copied. Writes are dropped while
 * not connected or when the TX buffer is full. */
size_t usb_cdc_read(uint8_t *buf, size_t max);
size_t usb_cdc_write(const uint8_t *buf, size_t len);
uint32_t usb_cdc_baud(void);
uint32_t usb_cdc_dropped(void);
/* Call from the main loop. */
void usb_cdc_poll(void);

#endif /* USB_CDC_H */
