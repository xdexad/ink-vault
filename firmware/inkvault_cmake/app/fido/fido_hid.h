/* FIDO2 security key over USB HID (CTAPHID, application side): build option INKVAULT_FIDO.
 *
 * A HID interface with the FIDO usage page (0xF1D0), 64-byte reports on an interrupt IN / OUT endpoint
 * pair. Browsers and libfido2 find it by that usage page (Linux: systemd's fido_id gives the logged-in user
 * access). CTAPHID: INIT, PING, CBOR, CANCEL, WINK, KEEPALIVE, ERROR; no CTAP1 (U2F) messages. The CBOR
 * requests go to the kernel's authenticator (fido_auth.h); this module only frames them, shows the
 * confirmation screen and arms the kernel's B4 hold.
 *
 * Endpoint: EP 7 (0x07 / 0x87); with the smart card (CCID, EP 7) in a build without the debug console it
 * takes EP 5, which the console uses otherwise. Console + smart card + FIDO do not fit the 8 endpoints. */
#ifndef FIDO_HID_H
#define FIDO_HID_H

#include <stdbool.h>
#include <stdint.h>

#include "usb_core.h"

#ifndef INKVAULT_CCID
#define INKVAULT_CCID 0
#endif
#ifndef INKVAULT_USB_CONSOLE
#define INKVAULT_USB_CONSOLE 1
#endif

#if INKVAULT_CCID && INKVAULT_USB_CONSOLE
#error "FIDO with the smart card needs a build without the debug console (8 USB endpoints)"
#elif INKVAULT_CCID
#define USB_EP_FIDO_OUT   0x05u
#define USB_EP_FIDO_IN    0x85u
#else
#define USB_EP_FIDO_OUT   0x07u
#define USB_EP_FIDO_IN    0x87u
#endif
#define USB_FIDO_EP_SIZE  64u
#define USB_FIDO_INTERVAL 5u          /* ms */

#define FIDO_REPORT_DESC_LEN 34u
#define FIDO_DESC_LEN (9 + 9 + 7 + 7)
#define FIDO_IF_DESC(ifnum, istr)                                                                 \
  9, USB_DESC_INTERFACE, (ifnum), 0, 2, 0x03, 0x00, 0x00, (istr),                                 \
  9, 0x21, 0x11, 0x01, 0x00, 1, 0x22, FIDO_REPORT_DESC_LEN, 0,                                     \
  7, USB_DESC_ENDPOINT, USB_EP_FIDO_IN, USB_EP_TYPE_INTR, USB_FIDO_EP_SIZE, 0, USB_FIDO_INTERVAL,   \
  7, USB_DESC_ENDPOINT, USB_EP_FIDO_OUT, USB_EP_TYPE_INTR, USB_FIDO_EP_SIZE, 0, USB_FIDO_INTERVAL

extern const usb_class_t usb_fido_class;

/* Main loop. */
void fido_hid_poll(void);
/* Console: fido [status]. */
void fido_cmd(int argc, char **argv);

#endif
