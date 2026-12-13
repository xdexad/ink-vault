/* InkVault USB device: composite HID keyboard + CDC ACM + MSC (see usb_desc.h).
 * Single include for the application. */
#ifndef USB_H
#define USB_H

#include "usb_cdc.h"
#include "usb_core.h"
#include "usb_kbd.h"
#include "usb_msc.h"
#if INKVAULT_CCID
#include "ccid_usb.h"
#endif
#if INKVAULT_FIDO
#include "fido_hid.h"
#endif

/* Call from the main loop. */
static inline void usb_poll(void)
{
  usb_service();
  usb_kbd_poll();
  usb_cdc_poll();
  usb_msc_poll();
#if INKVAULT_CCID
  ccid_usb_poll();
#endif
#if INKVAULT_FIDO
  fido_hid_poll();
#endif
}

#endif /* USB_H */
