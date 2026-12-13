/* USB descriptors and the list of function classes of the InkVault device.
 *
 * Composite device (IAD), one configuration:
 *   IF 0     HID boot keyboard        EP 0x81 IN  interrupt 8 B
 *   IF 1+2   CDC ACM (companion link) EP 0x82 IN  interrupt 8 B (notifications)
 *                                     EP 0x03 OUT / 0x83 IN bulk 64 B
 *   IF 3     MSC bulk-only (drive)    EP 0x04 OUT / 0x84 IN bulk 64 B
 *   IF 4+5   CDC ACM (debug console)  EP 0x85 IN  interrupt 8 B
 *                                     EP 0x06 OUT / 0x86 IN bulk 64 B
 *   FIDO2    HID security key (option FIDO, fido_hid.h): EP 0x07 / 0x87 interrupt 64 B (0x05 / 0x85 with CCID)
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
#ifndef INKVAULT_USB_CONSOLE
#define INKVAULT_USB_CONSOLE 1      /* 0: demo build, no debug console interface */
#endif
#ifndef INKVAULT_CCID
#define INKVAULT_CCID 0             /* 1: smart-card reader interface (app/ccid/) */
#endif
#ifndef INKVAULT_FIDO
#define INKVAULT_FIDO 0             /* 1: FIDO2 security key interface (app/fido/) */
#endif
#if INKVAULT_FIDO && INKVAULT_CCID
#define USB_BCD_DEVICE     0x0057u   /* no console, CCID + FIDO (interfaces 0..5) */
#elif INKVAULT_FIDO && INKVAULT_USB_CONSOLE
#define USB_BCD_DEVICE     0x0055u   /* console + FIDO (interfaces 0..6) */
#elif INKVAULT_FIDO
#define USB_BCD_DEVICE     0x0056u   /* no console, FIDO (interfaces 0..4) */
#elif INKVAULT_USB_CONSOLE && INKVAULT_CCID
#define USB_BCD_DEVICE     0x0053u   /* console + CCID (interfaces 0..6) */
#elif INKVAULT_CCID
#define USB_BCD_DEVICE     0x0054u   /* no console, CCID (interfaces 0..4) */
#elif INKVAULT_USB_CONSOLE
#define USB_BCD_DEVICE     0x0051u   /* bump when the interface layout changes */
#else
#define USB_BCD_DEVICE     0x0052u   /* layout without the console CDC (interfaces 0..3) */
#endif

/* Interfaces */
#define USB_IF_KBD         0u
#define USB_IF_CDC_COMM    1u
#define USB_IF_CDC_DATA    2u
#define USB_IF_MSC         3u
#define USB_IF_CON_COMM    4u
#define USB_IF_CON_DATA    5u
#if INKVAULT_USB_CONSOLE
#define USB_IF_BASE_COUNT  6u
#else
#define USB_IF_BASE_COUNT  4u
#endif
#define USB_IF_CCID        USB_IF_BASE_COUNT   /* after the last CDC interface */
#define USB_IF_FIDO        (USB_IF_BASE_COUNT + (INKVAULT_CCID ? 1u : 0u))   /* after the smart card */
#define USB_IF_COUNT       (USB_IF_BASE_COUNT + (INKVAULT_CCID ? 1u : 0u) + (INKVAULT_FIDO ? 1u : 0u))

/* Endpoints */
#define USB_EP_KBD_IN      0x81u
#define USB_EP_CDC_NOTIFY  0x82u
#define USB_EP_CDC_OUT     0x03u
#define USB_EP_CDC_IN      0x83u
#define USB_EP_MSC_OUT     0x04u
#define USB_EP_MSC_IN      0x84u
#define USB_EP_CON_NOTIFY  0x85u
#define USB_EP_CON_OUT     0x06u
#define USB_EP_CON_IN      0x86u

#define USB_KBD_EP_SIZE    8u
#define USB_KBD_INTERVAL   5u      /* ms */
#define USB_CDC_NOTIFY_SIZE 8u
#define USB_CDC_EP_SIZE    64u
#define USB_MSC_EP_SIZE    64u

/* Strings */
#define USB_STR_LANGID     0u
#define USB_STR_MANUFACT   1u
#define USB_STR_PRODUCT    2u
#define USB_STR_SERIAL     3u
#define USB_STR_KBD        4u
#define USB_STR_CDC        5u
#define USB_STR_MSC        6u
#define USB_STR_CON        7u
#define USB_STR_CCID       8u
#define USB_STR_FIDO       9u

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
