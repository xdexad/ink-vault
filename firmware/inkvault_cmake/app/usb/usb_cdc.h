/* USB CDC ACM virtual serial ports (Linux /dev/ttyACMx, Windows COMx,
 * macOS /dev/cu.usbmodem*). Two instances:
 *   USB_CDC_LINK     "InkVault Companion": binary protocol for the host tool
 *   USB_CDC_CONSOLE  "InkVault Console": debug console (development builds)
 * Baud rate etc. are accepted and ignored. A port counts as connected while
 * the host holds DTR (port open). */
#ifndef USB_CDC_H
#define USB_CDC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "usb_core.h"

typedef enum {
  USB_CDC_LINK = 0,
  USB_CDC_CONSOLE,
  USB_CDC_COUNT,
} usb_cdc_port_t;

extern const usb_class_t usb_cdc_link_class;
extern const usb_class_t usb_cdc_console_class;

bool usb_cdc_connected(usb_cdc_port_t port);
/* Non-blocking; return the number of bytes copied. Writes are dropped while
 * not connected or when the TX buffer is full. */
size_t usb_cdc_read(usb_cdc_port_t port, uint8_t *buf, size_t max);
size_t usb_cdc_write(usb_cdc_port_t port, const uint8_t *buf, size_t len);
size_t usb_cdc_tx_free(usb_cdc_port_t port);
uint32_t usb_cdc_dropped(usb_cdc_port_t port);
/* Console channel helpers (match console_set_aux()). */
size_t usb_cdc_console_read(uint8_t *buf, size_t max);
size_t usb_cdc_console_write(const uint8_t *buf, size_t len);
/* Call from the main loop. */
void usb_cdc_poll(void);

#endif /* USB_CDC_H */
