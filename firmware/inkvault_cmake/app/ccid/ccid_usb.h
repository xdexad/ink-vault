/* Smart-card mode: the USB CCID interface (one slot, PIV card inside).
 *
 * Interface class 0x0B, bulk OUT 0x07 / IN 0x87 (64 B), no interrupt endpoint
 * (pcscd polls the slot state). EP 7 is free in the debug and the demo build.
 * Compiled only with INKVAULT_CCID=1 (CMake option, default OFF).
 *
 * Hooks in the shared USB files:
 *   usb_desc.h   #define USB_IF_CCID <next free interface>, USB_STR_CCID 8
 *   usb_desc.c   CCID_IF_DESC(USB_IF_CCID, USB_STR_CCID) in config_desc,
 *                CCID_DESC_LEN in CONFIG_LEN, &usb_ccid_class in usb_classes,
 *                string USB_STR_CCID "InkVault Smart Card"
 *   usb.h        ccid_usb_poll() in usb_poll()
 *   app.c        { "ccid", ..., ccid_cmd } console command */
#ifndef CCID_USB_H
#define CCID_USB_H

#include <stdbool.h>
#include <stdint.h>

#include "usb_core.h"

#define USB_EP_CCID_OUT   0x07u
#define USB_EP_CCID_IN    0x87u
#define USB_CCID_EP_SIZE  64u

#define CCID_LO(x) ((uint8_t)((x) & 0xFFu))
#define CCID_B1(x) ((uint8_t)(((x) >> 8) & 0xFFu))
#define CCID_B2(x) ((uint8_t)(((x) >> 16) & 0xFFu))
#define CCID_B3(x) ((uint8_t)(((x) >> 24) & 0xFFu))
#define CCID_U32(x) CCID_LO(x), CCID_B1(x), CCID_B2(x), CCID_B3(x)

/* dwFeatures: automatic parameter configuration from the ATR (0x02),
 * activation (0x04), voltage (0x08), clock (0x10), baud rate (0x20),
 * parameter negotiation (0x40), PPS (0x80); short APDU level exchange (0x20000). */
#define CCID_FEATURES     0x000200FEu
#define CCID_MAX_MSG      271u          /* 10 + 261: one short APDU */

/* Interface + CCID class descriptor (54 B) + 2 bulk endpoints. */
#define CCID_DESC_LEN (9 + 54 + 7 + 7)
#define CCID_IF_DESC(ifnum, istr)                                                                  \
  9, 0x04, (ifnum), 0, 2, 0x0B, 0x00, 0x00, (istr),                                               \
  54, 0x21, 0x10, 0x01,         /* CCID 1.10 */                                                   \
  0,                            /* bMaxSlotIndex */                                               \
  0x07,                         /* 5 V, 3 V, 1.8 V */                                             \
  CCID_U32(0x00000002u),        /* dwProtocols: T=1 */                                            \
  CCID_U32(4000u),              /* dwDefaultClock kHz */                                          \
  CCID_U32(4000u),              /* dwMaximumClock */                                              \
  0,                            /* bNumClockSupported */                                          \
  CCID_U32(9600u),              /* dwDataRate bps */                                              \
  CCID_U32(9600u),              /* dwMaxDataRate */                                               \
  0,                            /* bNumDataRatesSupported */                                      \
  CCID_U32(254u),               /* dwMaxIFSD */                                                   \
  CCID_U32(0u),                 /* dwSynchProtocols */                                            \
  CCID_U32(0u),                 /* dwMechanical */                                                \
  CCID_U32(CCID_FEATURES),                                                                        \
  CCID_U32(CCID_MAX_MSG),                                                                         \
  0xFF, 0xFF,                   /* bClassGetResponse / bClassEnvelope: echo */                    \
  0x00, 0x00,                   /* wLcdLayout: none */                                            \
  0x00,                         /* bPINSupport: none (PIN comes from the host) */                 \
  1,                            /* bMaxCCIDBusySlots */                                           \
  7, 0x05, USB_EP_CCID_OUT, 0x02, USB_CCID_EP_SIZE, 0, 0,                                         \
  7, 0x05, USB_EP_CCID_IN, 0x02, USB_CCID_EP_SIZE, 0, 0

extern const usb_class_t usb_ccid_class;

/* Main loop: process host messages, the owner's confirmation, time
 * extensions, card removal when the vault locks. */
void ccid_usb_poll(void);
/* Console: ccid [status | pub | selftest | gen | apdu <hex> | pinreset] */
void ccid_cmd(int argc, char **argv);

#endif /* CCID_USB_H */
