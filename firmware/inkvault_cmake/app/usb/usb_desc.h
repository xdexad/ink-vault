/* USB descriptors and the list of function classes of the InkVault device.
 *
 * Composite device (IAD), one configuration:
 *   IF 0     HID boot keyboard        EP 0x81 IN  interrupt 8 B
 *   IF 1+2   CDC ACM (companion link) EP 0x82 IN  interrupt 8 B (notifications)
 *                                     EP 0x03 OUT / 0x83 IN bulk 64 B
 * Planned: IF 3 MSC (EP 0x04/0x84 bulk), IF 4 FIDO2 HID (EP 0x05/0x85).
 * Changing the interface layout: bump USB_BCD_DEVICE so that Windows does
 * not reuse cached driver bindings. */
#ifndef USB_DESC_H
#define USB_DESC_H

#include <stdint.h>

#include "usb_core.h"

/* VID/PID: pid.codes test PID — development only. A dedicated PID must be
 * requested from pid.codes (open-source projects) before publication. */
#define USB_VID            0x1209u
#define USB_PID            0x0001u
#define USB_BCD_DEVICE     0x0040u   /* firmware 0.4 */

/* Interfaces */
#define USB_IF_KBD         0u
#define USB_IF_CDC_COMM    1u
#define USB_IF_CDC_DATA    2u
#define USB_IF_COUNT       3u

/* Endpoints */
#define USB_EP_KBD_IN      0x81u
#define USB_EP_CDC_NOTIFY  0x82u
#define USB_EP_CDC_OUT     0x03u
#define USB_EP_CDC_IN      0x83u

#define USB_KBD_EP_SIZE    8u
#define USB_KBD_INTERVAL   5u      /* ms */
#define USB_CDC_NOTIFY_SIZE 8u
#define USB_CDC_EP_SIZE    64u

/* Strings */
#define USB_STR_LANGID     0u
#define USB_STR_MANUFACT   1u
#define USB_STR_PRODUCT    2u
#define USB_STR_SERIAL     3u
#define USB_STR_KBD        4u
#define USB_STR_CDC        5u

const uint8_t *usb_desc_device(uint16_t *len);
const uint8_t *usb_desc_config(uint16_t *len);
/* Builds the UTF-16 string descriptor; NULL if index unknown. */
const uint8_t *usb_desc_string(uint8_t index, uint16_t *len);

/* HID keyboard */
const uint8_t *usb_desc_kbd_report(uint16_t *len);
const uint8_t *usb_desc_kbd_hid(uint16_t *len);   /* 9-byte HID descriptor */

/* Function classes in interface order. */
extern const usb_class_t *const usb_classes[];
extern const uint8_t usb_class_count;

#endif /* USB_DESC_H */
