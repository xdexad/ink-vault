/* HID boot keyboard class and typing engine, see usb_kbd.h. */
#include "usb_kbd.h"

#include <string.h>

#include "main.h"
#include "usb_desc.h"
#include "usb_keymap.h"

#define QUEUE_SIZE  256u   /* power of two */

/* HID class requests */
#define HID_GET_REPORT    0x01u
#define HID_GET_IDLE      0x02u
#define HID_GET_PROTOCOL  0x03u
#define HID_SET_REPORT    0x09u
#define HID_SET_IDLE      0x0Au
#define HID_SET_PROTOCOL  0x0Bu
#define HID_DESC_HID      0x21u
#define HID_DESC_REPORT   0x22u

static char queue[QUEUE_SIZE];
static uint32_t q_head, q_tail;          /* main loop only */
static uint8_t report[USB_KBD_EP_SIZE];  /* being sent */
static volatile bool in_busy;
static volatile bool configured;
static bool key_down;                    /* last report pressed a key */
static uint32_t next_ms;
static uint16_t char_delay_ms;
static volatile uint8_t host_leds;
static uint8_t idle_rate;
static uint8_t protocol = 1;             /* report protocol (same format as boot) */
static uint32_t skipped;

/* ------------------------------------------------------------------ */
/* Class callbacks (USB IRQ)                                           */

static void kbd_configure(bool on)
{
  configured = on;
  in_busy = false;
  key_down = false;
  if (on) {
    (void)usb_ep_open(USB_EP_KBD_IN, USB_KBD_EP_SIZE, USB_EP_TYPE_INTR);
  }
}

static usb_ctrl_t kbd_control(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  static uint8_t one;

  if (USB_REQ_TYPE(s) == USB_REQ_TYPE_STANDARD) {
    if (s->bRequest == USB_REQ_GET_DESCRIPTOR) {
      uint8_t type = (uint8_t)(s->wValue >> 8);
      if (type == HID_DESC_REPORT) {
        *buf = usb_desc_kbd_report(len);
        return USB_CTRL_DATA_IN;
      }
      if (type == HID_DESC_HID) {
        *buf = usb_desc_kbd_hid(len);
        return USB_CTRL_DATA_IN;
      }
    }
    return USB_CTRL_STALL;
  }
  if (USB_REQ_TYPE(s) != USB_REQ_TYPE_CLASS) {
    return USB_CTRL_STALL;
  }
  switch (s->bRequest) {
    case HID_GET_REPORT:
      *buf = report;
      *len = sizeof(report);
      return USB_CTRL_DATA_IN;
    case HID_SET_REPORT:
      return USB_CTRL_DATA_OUT;             /* LED output report */
    case HID_GET_IDLE:
      one = idle_rate;
      *buf = &one;
      *len = 1;
      return USB_CTRL_DATA_IN;
    case HID_SET_IDLE:
      idle_rate = (uint8_t)(s->wValue >> 8);
      return USB_CTRL_ACK;
    case HID_GET_PROTOCOL:
      one = protocol;
      *buf = &one;
      *len = 1;
      return USB_CTRL_DATA_IN;
    case HID_SET_PROTOCOL:
      protocol = (uint8_t)(s->wValue & 1u);
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static void kbd_control_out(const usb_setup_t *s, const uint8_t *buf, uint16_t len)
{
  if (s->bRequest == HID_SET_REPORT && len >= 1u) {
    host_leds = buf[0];
  }
}

static void kbd_ep_in_done(uint8_t ep_addr)
{
  (void)ep_addr;
  in_busy = false;
}

const usb_class_t usb_kbd_class = {
  .name = "kbd",
  .if_first = USB_IF_KBD,
  .if_count = 1,
  .configure = kbd_configure,
  .control = kbd_control,
  .control_out = kbd_control_out,
  .ep_in_done = kbd_ep_in_done,
  .ep_out_done = NULL,
};

/* ------------------------------------------------------------------ */
/* Typing engine (main loop)                                           */

static void wipe_queue(void)
{
  memset(queue, 0, sizeof(queue));
  q_head = q_tail = 0;
}

static bool send_report(uint8_t mod, uint8_t key)
{
  memset(report, 0, sizeof(report));
  report[0] = mod;
  report[2] = key;
  in_busy = true;
  if (!usb_ep_transmit(USB_EP_KBD_IN, report, sizeof(report))) {
    in_busy = false;
    return false;
  }
  return true;
}

size_t usb_kbd_type(const char *text, size_t len)
{
  if (!configured) {
    return 0;
  }
  size_t n = 0;
  while (n < len && ((q_head + 1u) & (QUEUE_SIZE - 1u)) != q_tail) {
    queue[q_head] = text[n++];
    q_head = (q_head + 1u) & (QUEUE_SIZE - 1u);
  }
  return n;
}

bool usb_kbd_busy(void)
{
  return q_head != q_tail || key_down || in_busy;
}

void usb_kbd_abort(void)
{
  wipe_queue();
  if (configured && key_down && !in_busy) {
    if (send_report(0, 0)) key_down = false;
  }
}

void usb_kbd_set_char_delay(uint16_t ms) { char_delay_ms = ms; }
uint16_t usb_kbd_get_char_delay(void) { return char_delay_ms; }
uint8_t usb_kbd_host_leds(void) { return host_leds; }
uint32_t usb_kbd_skipped(void) { return skipped; }

void usb_kbd_poll(void)
{
  if (!configured) {
    if (q_head != q_tail) wipe_queue();   /* unplugged: never keep secrets */
    key_down = false;
    return;
  }
  if (in_busy) {
    return;
  }
  if (key_down) {
    if (send_report(0, 0)) {              /* release all keys */
      key_down = false;
      next_ms = HAL_GetTick() + char_delay_ms;
      if (q_head == q_tail) wipe_queue();
    }
    return;
  }
  if (q_head == q_tail || (int32_t)(HAL_GetTick() - next_ms) < 0) {
    return;
  }

  char c = queue[q_tail];
  queue[q_tail] = 0;
  q_tail = (q_tail + 1u) & (QUEUE_SIZE - 1u);

  uint8_t mod, key;
  if (!usb_keymap_ascii(c, &mod, &key)) {
    skipped++;
    return;
  }
  /* Host Caps Lock inverts letters: compensate with Shift. */
  if ((host_leds & USB_KBD_LED_CAPS) && ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z'))) {
    mod ^= HID_MOD_LSHIFT;
  }
  if (send_report(mod, key)) {
    key_down = true;
  }
}
