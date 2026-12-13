/* USB descriptors, see usb_desc.h. */
#include "usb_desc.h"

#include <string.h>

#include "main.h"
#include "usb_cdc.h"
#include "usb_kbd.h"
#include "usb_msc.h"
#if INKVAULT_CCID
#include "ccid_usb.h"
#else
#define CCID_DESC_LEN 0
#endif
#if INKVAULT_FIDO
#include "fido_hid.h"
#else
#define FIDO_DESC_LEN 0
#endif

#define LO(x) ((uint8_t)((x) & 0xFFu))
#define HI(x) ((uint8_t)(((x) >> 8) & 0xFFu))

static const uint8_t device_desc[18] = {
  18, USB_DESC_DEVICE,
  0x00, 0x02,             /* bcdUSB 2.00 */
  0xEF, 0x02, 0x01,       /* composite with IAD (misc / common / IAD) */
  USB_EP0_MPS,
  LO(USB_VID), HI(USB_VID),
  LO(USB_PID), HI(USB_PID),
  LO(USB_BCD_DEVICE), HI(USB_BCD_DEVICE),
  USB_STR_MANUFACT, USB_STR_PRODUCT, USB_STR_SERIAL,
  1,                      /* one configuration */
};

/* Standard boot keyboard report: modifiers, reserved, 6 keys; LED output. */
static const uint8_t kbd_report_desc[] = {
  0x05, 0x01,       /* Usage Page (Generic Desktop) */
  0x09, 0x06,       /* Usage (Keyboard) */
  0xA1, 0x01,       /* Collection (Application) */
  0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
  0x19, 0xE0,       /*   Usage Minimum (Left Control) */
  0x29, 0xE7,       /*   Usage Maximum (Right GUI) */
  0x15, 0x00,       /*   Logical Minimum (0) */
  0x25, 0x01,       /*   Logical Maximum (1) */
  0x75, 0x01,       /*   Report Size (1) */
  0x95, 0x08,       /*   Report Count (8) */
  0x81, 0x02,       /*   Input (Data, Var, Abs): modifiers */
  0x95, 0x01,       /*   Report Count (1) */
  0x75, 0x08,       /*   Report Size (8) */
  0x81, 0x01,       /*   Input (Const): reserved */
  0x95, 0x05,       /*   Report Count (5) */
  0x75, 0x01,       /*   Report Size (1) */
  0x05, 0x08,       /*   Usage Page (LEDs) */
  0x19, 0x01,       /*   Usage Minimum (Num Lock) */
  0x29, 0x05,       /*   Usage Maximum (Kana) */
  0x91, 0x02,       /*   Output (Data, Var, Abs): LEDs */
  0x95, 0x01,       /*   Report Count (1) */
  0x75, 0x03,       /*   Report Size (3) */
  0x91, 0x01,       /*   Output (Const): padding */
  0x95, 0x06,       /*   Report Count (6) */
  0x75, 0x08,       /*   Report Size (8) */
  0x15, 0x00,       /*   Logical Minimum (0) */
  0x25, 0x65,       /*   Logical Maximum (101) */
  0x05, 0x07,       /*   Usage Page (Keyboard/Keypad) */
  0x19, 0x00,       /*   Usage Minimum (0) */
  0x29, 0x65,       /*   Usage Maximum (101) */
  0x81, 0x00,       /*   Input (Data, Array): keys */
  0xC0,             /* End Collection */
};

#define KBD_HID_DESC \
  9, 0x21, 0x11, 0x01, 0x00, 1, 0x22, LO(sizeof(kbd_report_desc)), HI(sizeof(kbd_report_desc))

#define CDC_FUNC_LEN (8 + 9 + 5 + 5 + 4 + 5 + 7 + 9 + 7 + 7)
#if INKVAULT_USB_CONSOLE
#define CONFIG_LEN (9 + (9 + 9 + 7) + CDC_FUNC_LEN + (9 + 7 + 7) + CDC_FUNC_LEN + CCID_DESC_LEN + FIDO_DESC_LEN)
#else
#define CONFIG_LEN (9 + (9 + 9 + 7) + CDC_FUNC_LEN + (9 + 7 + 7) + CCID_DESC_LEN + FIDO_DESC_LEN)
#endif

static const uint8_t config_desc[CONFIG_LEN] = {
  /* Configuration */
  9, USB_DESC_CONFIGURATION, LO(CONFIG_LEN), HI(CONFIG_LEN),
  USB_IF_COUNT, 1, 0,
  0x80,                   /* bus powered */
  50,                     /* 100 mA */

  /* IF 0: HID boot keyboard */
  9, USB_DESC_INTERFACE, USB_IF_KBD, 0, 1, 0x03, 0x01, 0x01, USB_STR_KBD,
  KBD_HID_DESC,
  7, USB_DESC_ENDPOINT, USB_EP_KBD_IN, USB_EP_TYPE_INTR, USB_KBD_EP_SIZE, 0, USB_KBD_INTERVAL,

  /* IAD for the CDC function */
  8, USB_DESC_IAD, USB_IF_CDC_COMM, 2, 0x02, 0x02, 0x00, USB_STR_CDC,
  /* IF 1: CDC communication, ACM, protocol 0 (no AT commands: ModemManager
   * does not probe it) */
  9, USB_DESC_INTERFACE, USB_IF_CDC_COMM, 0, 1, 0x02, 0x02, 0x00, USB_STR_CDC,
  5, 0x24, 0x00, 0x10, 0x01,                       /* Header, CDC 1.10 */
  5, 0x24, 0x01, 0x00, USB_IF_CDC_DATA,            /* Call management */
  4, 0x24, 0x02, 0x02,                             /* ACM: line coding + control line state */
  5, 0x24, 0x06, USB_IF_CDC_COMM, USB_IF_CDC_DATA, /* Union */
  7, USB_DESC_ENDPOINT, USB_EP_CDC_NOTIFY, USB_EP_TYPE_INTR, USB_CDC_NOTIFY_SIZE, 0, 16,
  /* IF 2: CDC data */
  9, USB_DESC_INTERFACE, USB_IF_CDC_DATA, 0, 2, 0x0A, 0x00, 0x00, 0,
  7, USB_DESC_ENDPOINT, USB_EP_CDC_OUT, USB_EP_TYPE_BULK, USB_CDC_EP_SIZE, 0, 0,
  7, USB_DESC_ENDPOINT, USB_EP_CDC_IN, USB_EP_TYPE_BULK, USB_CDC_EP_SIZE, 0, 0,

  /* IF 3: mass storage, SCSI transparent, bulk-only */
  9, USB_DESC_INTERFACE, USB_IF_MSC, 0, 2, 0x08, 0x06, 0x50, USB_STR_MSC,
  7, USB_DESC_ENDPOINT, USB_EP_MSC_OUT, USB_EP_TYPE_BULK, USB_MSC_EP_SIZE, 0, 0,
  7, USB_DESC_ENDPOINT, USB_EP_MSC_IN, USB_EP_TYPE_BULK, USB_MSC_EP_SIZE, 0, 0,

#if INKVAULT_USB_CONSOLE
  /* IF 4+5: second CDC ACM, debug console (development builds only) */
  8, USB_DESC_IAD, USB_IF_CON_COMM, 2, 0x02, 0x02, 0x00, USB_STR_CON,
  9, USB_DESC_INTERFACE, USB_IF_CON_COMM, 0, 1, 0x02, 0x02, 0x00, USB_STR_CON,
  5, 0x24, 0x00, 0x10, 0x01,
  5, 0x24, 0x01, 0x00, USB_IF_CON_DATA,
  4, 0x24, 0x02, 0x02,
  5, 0x24, 0x06, USB_IF_CON_COMM, USB_IF_CON_DATA,
  7, USB_DESC_ENDPOINT, USB_EP_CON_NOTIFY, USB_EP_TYPE_INTR, USB_CDC_NOTIFY_SIZE, 0, 16,
  9, USB_DESC_INTERFACE, USB_IF_CON_DATA, 0, 2, 0x0A, 0x00, 0x00, 0,
  7, USB_DESC_ENDPOINT, USB_EP_CON_OUT, USB_EP_TYPE_BULK, USB_CDC_EP_SIZE, 0, 0,
  7, USB_DESC_ENDPOINT, USB_EP_CON_IN, USB_EP_TYPE_BULK, USB_CDC_EP_SIZE, 0, 0,
#endif
#if INKVAULT_CCID
  /* USB smart-card reader (CCID), PIV card inside */
  CCID_IF_DESC(USB_IF_CCID, USB_STR_CCID),
#endif
#if INKVAULT_FIDO
  /* FIDO2 security key (CTAPHID) */
  FIDO_IF_DESC(USB_IF_FIDO, USB_STR_FIDO),
#endif
};

static const uint8_t kbd_hid_desc[9] = { KBD_HID_DESC };

const usb_class_t *const usb_classes[] = {
  &usb_kbd_class, &usb_cdc_link_class, &usb_msc_class,
#if INKVAULT_USB_CONSOLE
  &usb_cdc_console_class,
#endif
#if INKVAULT_CCID
  &usb_ccid_class,
#endif
#if INKVAULT_FIDO
  &usb_fido_class,
#endif
};
const uint8_t usb_class_count = (uint8_t)(sizeof(usb_classes) / sizeof(usb_classes[0]));

const uint8_t *usb_desc_device(uint16_t *len)
{
  *len = sizeof(device_desc);
  return device_desc;
}

const uint8_t *usb_desc_config(uint16_t *len)
{
  *len = sizeof(config_desc);
  return config_desc;
}

const uint8_t *usb_desc_kbd_report(uint16_t *len)
{
  *len = sizeof(kbd_report_desc);
  return kbd_report_desc;
}

const uint8_t *usb_desc_kbd_hid(uint16_t *len)
{
  *len = sizeof(kbd_hid_desc);
  return kbd_hid_desc;
}

/* Serial number: the 96-bit device UID in hex (24 characters). */
static void uid_hex(char *out)
{
  static const char hex[] = "0123456789ABCDEF";
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  for (int w = 0; w < 3; w++) {
    uint32_t v = uid[2 - w];
    for (int k = 0; k < 8; k++) {
      out[w * 8 + k] = hex[(v >> (28 - 4 * k)) & 0xFu];
    }
  }
  out[24] = '\0';
}

const uint8_t *usb_desc_string(uint8_t index, uint16_t *len)
{
  static uint8_t buf[2 + 2 * 32];
  char serial[25];
  const char *s;

  switch (index) {
    case USB_STR_LANGID:
      buf[0] = 4; buf[1] = USB_DESC_STRING; buf[2] = 0x09; buf[3] = 0x04;   /* en-US */
      *len = 4;
      return buf;
    case USB_STR_MANUFACT: s = "InkVault project"; break;
    case USB_STR_PRODUCT:  s = "InkVault"; break;
    case USB_STR_SERIAL:   uid_hex(serial); s = serial; break;
    case USB_STR_KBD:      s = "InkVault Keyboard"; break;
    case USB_STR_CDC:      s = "InkVault Companion"; break;
    case USB_STR_MSC:      s = "InkVault Drive"; break;
    case USB_STR_CON:      s = "InkVault Console"; break;
    case USB_STR_CCID:     s = "InkVault Smart Card"; break;
    case USB_STR_FIDO:     s = "InkVault Security Key"; break;
    default:               return NULL;
  }
  size_t n = strlen(s);
  if (n > 32u) n = 32u;
  buf[0] = (uint8_t)(2u + 2u * n);
  buf[1] = USB_DESC_STRING;
  for (size_t i = 0; i < n; i++) {
    buf[2 + 2 * i] = (uint8_t)s[i];
    buf[3 + 2 * i] = 0;
  }
  *len = buf[0];
  return buf;
}
