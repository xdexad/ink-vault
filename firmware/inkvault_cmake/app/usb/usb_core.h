/* InkVault USB device core: a small stack on top of HAL2 PCD (USB DRD FS).
 *
 * The core handles EP0 (standard requests, descriptors, address and
 * configuration), allocates the packet memory (PMA) and dispatches class
 * requests and endpoint events to the function classes (HID keyboard, CDC,
 * MSC, ...). Classes are listed in usb_desc.c together with the descriptors.
 *
 * Context: the USB interrupt is only acknowledged by the kernel (kernel.h);
 * usb_service() runs the HAL PCD handler, and therefore every class callback
 * below, in the main loop, unprivileged. Classes keep the callback part short
 * (copy data, set flags); each class's poll function does the work. */
#ifndef USB_CORE_H
#define USB_CORE_H

#include <stdbool.h>
#include <stdint.h>

#define USB_EP0_MPS        64u
#define USB_MAX_EP         8u     /* endpoint numbers 0..7 */
#define USB_EP_IN          0x80u

/* Endpoint types (bmAttributes) */
#define USB_EP_TYPE_CTRL   0u
#define USB_EP_TYPE_ISO    1u
#define USB_EP_TYPE_BULK   2u
#define USB_EP_TYPE_INTR   3u

typedef struct __attribute__((packed)) {
  uint8_t bmRequestType;
  uint8_t bRequest;
  uint16_t wValue;
  uint16_t wIndex;
  uint16_t wLength;
} usb_setup_t;

/* bmRequestType fields */
#define USB_REQ_DIR_IN         0x80u
#define USB_REQ_TYPE(s)        (((s)->bmRequestType >> 5) & 3u)
#define USB_REQ_TYPE_STANDARD  0u
#define USB_REQ_TYPE_CLASS     1u
#define USB_REQ_TYPE_VENDOR    2u
#define USB_REQ_RCPT(s)        ((s)->bmRequestType & 0x1Fu)
#define USB_REQ_RCPT_DEVICE    0u
#define USB_REQ_RCPT_INTERFACE 1u
#define USB_REQ_RCPT_ENDPOINT  2u

/* Standard requests */
#define USB_REQ_GET_STATUS        0x00u
#define USB_REQ_CLEAR_FEATURE     0x01u
#define USB_REQ_SET_FEATURE       0x03u
#define USB_REQ_SET_ADDRESS       0x05u
#define USB_REQ_GET_DESCRIPTOR    0x06u
#define USB_REQ_GET_CONFIGURATION 0x08u
#define USB_REQ_SET_CONFIGURATION 0x09u
#define USB_REQ_GET_INTERFACE     0x0Au
#define USB_REQ_SET_INTERFACE     0x0Bu

/* Descriptor types */
#define USB_DESC_DEVICE        0x01u
#define USB_DESC_CONFIGURATION 0x02u
#define USB_DESC_STRING        0x03u
#define USB_DESC_INTERFACE     0x04u
#define USB_DESC_ENDPOINT      0x05u
#define USB_DESC_QUALIFIER     0x06u
#define USB_DESC_IAD           0x0Bu

/* Answer of a class to a control request. */
typedef enum {
  USB_CTRL_STALL = 0,   /* not supported */
  USB_CTRL_ACK,         /* no data stage, handled */
  USB_CTRL_DATA_IN,     /* send *buf / *len (clipped to wLength by the core) */
  USB_CTRL_DATA_OUT,    /* receive wLength (<= 64) bytes, then control_out() */
} usb_ctrl_t;

typedef struct {
  const char *name;
  uint8_t if_first;                 /* first interface number of the function */
  uint8_t if_count;
  /* Called with true on SET_CONFIGURATION(1): open endpoints (usb_ep_open)
   * and start receiving. Called with false on reset / deconfigure. */
  void (*configure)(bool on);
  /* Class/vendor request, or a standard request the core does not handle
   * (e.g. HID GET_DESCRIPTOR), addressed to one of the class's interfaces. */
  usb_ctrl_t (*control)(const usb_setup_t *s, const uint8_t **buf, uint16_t *len);
  /* OUT data stage of a USB_CTRL_DATA_OUT request has arrived. */
  void (*control_out)(const usb_setup_t *s, const uint8_t *buf, uint16_t len);
  void (*ep_in_done)(uint8_t ep_addr);                 /* IN transfer finished */
  void (*ep_out_done)(uint8_t ep_addr, uint16_t len);  /* OUT transfer finished */
} usb_class_t;

typedef struct {
  uint32_t resets;
  uint32_t setups;
  uint32_t stalls;
  uint32_t suspends;
  uint8_t address;
  uint8_t config;
  bool suspended;
  bool started;
} usb_stats_t;

/* Start the device: connect the pull-up and wait for the host. */
bool usb_start(void);
/* Disconnect from the bus (the host sees an unplug). */
void usb_stop(void);
bool usb_is_configured(void);
/* No computer uses the device: USB stopped, or never configured and no bus event for `quiet_ms`
 * (a power bank or a charger). A configured device that the computer suspended does not count. */
bool usb_no_host(uint32_t quiet_ms);
/* A computer is setting the device up (bus events, not configured yet). */
bool usb_enumerating(void);
void usb_get_stats(usb_stats_t *st);

/* For classes (inside configure()): open an endpoint; the PMA buffer is
 * allocated by the core. */
bool usb_ep_open(uint8_t ep_addr, uint16_t mps, uint8_t type);
/* Start a transfer. buf must stay valid until the *_done callback. */
bool usb_ep_transmit(uint8_t ep_addr, const uint8_t *buf, uint16_t len);
bool usb_ep_receive(uint8_t ep_addr, uint8_t *buf, uint16_t len);
void usb_ep_stall(uint8_t ep_addr);
/* True while the endpoint is halted (until the host's CLEAR_FEATURE). */
bool usb_ep_is_halted(uint8_t ep_addr);

/* Former interrupt masking around state shared with class callbacks: the
 * callbacks run in the main loop now (usb_service), so these only count. */
void usb_lock(void);
void usb_unlock(void);

/* Set by the kernel's USB interrupt stub; usb_service() (main loop) handles the
 * interrupt and unmasks it again. */
extern volatile bool usb_irq_pending;
void usb_service(void);

#endif /* USB_CORE_H */
