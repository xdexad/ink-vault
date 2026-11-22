/* InkVault USB device: composite HID keyboard + CDC ACM (see usb_desc.h).
 * Single include for the application. */
#ifndef USB_H
#define USB_H

#include "usb_cdc.h"
#include "usb_core.h"
#include "usb_kbd.h"

/* Call from the main loop. */
static inline void usb_poll(void)
{
  usb_kbd_poll();
  usb_cdc_poll();
}

#endif /* USB_H */
