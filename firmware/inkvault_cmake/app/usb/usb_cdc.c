/* CDC ACM class, see usb_cdc.h. */
#include "usb_cdc.h"

#include <string.h>

#include "usb_desc.h"

#define RX_SIZE  512u    /* power of two */
#define TX_SIZE  2048u   /* power of two */
#define TX_CHUNK (USB_CDC_EP_SIZE - 1u)   /* always a short packet: no ZLP needed */

/* CDC class requests */
#define CDC_SET_LINE_CODING        0x20u
#define CDC_GET_LINE_CODING        0x21u
#define CDC_SET_CONTROL_LINE_STATE 0x22u
#define CDC_SEND_BREAK             0x23u

static uint8_t rx_ring[RX_SIZE];
static volatile uint32_t rx_head;   /* written in the IRQ */
static volatile uint32_t rx_tail;   /* written by the main loop */
static uint8_t tx_ring[TX_SIZE];
static uint32_t tx_head, tx_tail;   /* main loop only */

static uint8_t rx_pkt[USB_CDC_EP_SIZE];
static uint8_t tx_pkt[USB_CDC_EP_SIZE];
static volatile bool rx_armed;
static volatile bool tx_busy;
static volatile bool configured;
static volatile uint16_t line_state;   /* bit 0 DTR, bit 1 RTS */
static uint8_t line_coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0, 0, 8 };   /* 115200 8N1 */
static uint32_t dropped;

static uint32_t rx_free(void)
{
  return (RX_SIZE - 1u) - ((rx_head - rx_tail) & (RX_SIZE - 1u));
}

/* ------------------------------------------------------------------ */
/* Class callbacks (USB IRQ)                                           */

static void cdc_configure(bool on)
{
  configured = on;
  tx_busy = false;
  rx_armed = false;
  line_state = 0;
  if (on) {
    (void)usb_ep_open(USB_EP_CDC_NOTIFY, USB_CDC_NOTIFY_SIZE, USB_EP_TYPE_INTR);
    (void)usb_ep_open(USB_EP_CDC_OUT, USB_CDC_EP_SIZE, USB_EP_TYPE_BULK);
    (void)usb_ep_open(USB_EP_CDC_IN, USB_CDC_EP_SIZE, USB_EP_TYPE_BULK);
    if (rx_free() >= USB_CDC_EP_SIZE) {
      rx_armed = usb_ep_receive(USB_EP_CDC_OUT, rx_pkt, USB_CDC_EP_SIZE);
    }
  }
}

static usb_ctrl_t cdc_control(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  if (USB_REQ_TYPE(s) != USB_REQ_TYPE_CLASS) {
    return USB_CTRL_STALL;
  }
  switch (s->bRequest) {
    case CDC_SET_LINE_CODING:
      return USB_CTRL_DATA_OUT;
    case CDC_GET_LINE_CODING:
      *buf = line_coding;
      *len = sizeof(line_coding);
      return USB_CTRL_DATA_IN;
    case CDC_SET_CONTROL_LINE_STATE:
      line_state = s->wValue;
      return USB_CTRL_ACK;
    case CDC_SEND_BREAK:
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static void cdc_control_out(const usb_setup_t *s, const uint8_t *buf, uint16_t len)
{
  if (s->bRequest == CDC_SET_LINE_CODING && len >= sizeof(line_coding)) {
    memcpy(line_coding, buf, sizeof(line_coding));
  }
}

static void cdc_ep_out_done(uint8_t ep_addr, uint16_t len)
{
  (void)ep_addr;
  for (uint16_t i = 0; i < len; i++) {
    uint32_t next = (rx_head + 1u) & (RX_SIZE - 1u);
    if (next == rx_tail) {
      dropped++;
      break;
    }
    rx_ring[rx_head] = rx_pkt[i];
    rx_head = next;
  }
  /* Re-arm only with room for a full packet; otherwise the host gets NAKs
   * (flow control) until the main loop has read the data. */
  rx_armed = (rx_free() >= USB_CDC_EP_SIZE) &&
             usb_ep_receive(USB_EP_CDC_OUT, rx_pkt, USB_CDC_EP_SIZE);
}

static void cdc_ep_in_done(uint8_t ep_addr)
{
  if (ep_addr == USB_EP_CDC_IN) {
    tx_busy = false;
  }
}

const usb_class_t usb_cdc_class = {
  .name = "cdc",
  .if_first = USB_IF_CDC_COMM,
  .if_count = 2,
  .configure = cdc_configure,
  .control = cdc_control,
  .control_out = cdc_control_out,
  .ep_in_done = cdc_ep_in_done,
  .ep_out_done = cdc_ep_out_done,
};

/* ------------------------------------------------------------------ */
/* Main loop API                                                       */

bool usb_cdc_connected(void)
{
  return configured && usb_is_configured() && (line_state & 1u);
}

size_t usb_cdc_read(uint8_t *buf, size_t max)
{
  size_t n = 0;
  while (n < max && rx_tail != rx_head) {
    buf[n++] = rx_ring[rx_tail];
    rx_tail = (rx_tail + 1u) & (RX_SIZE - 1u);
  }
  return n;
}

size_t usb_cdc_write(const uint8_t *buf, size_t len)
{
  if (!usb_cdc_connected()) {
    return 0;
  }
  size_t n = 0;
  while (n < len) {
    uint32_t next = (tx_head + 1u) & (TX_SIZE - 1u);
    if (next == tx_tail) {
      dropped += (uint32_t)(len - n);
      break;
    }
    tx_ring[tx_head] = buf[n++];
    tx_head = next;
  }
  return n;
}

uint32_t usb_cdc_baud(void)
{
  return (uint32_t)line_coding[0] | ((uint32_t)line_coding[1] << 8) |
         ((uint32_t)line_coding[2] << 16) | ((uint32_t)line_coding[3] << 24);
}

uint32_t usb_cdc_dropped(void)
{
  return dropped;
}

void usb_cdc_poll(void)
{
  if (!configured) {
    tx_head = tx_tail = 0;
    return;
  }
  if (!rx_armed && rx_free() >= USB_CDC_EP_SIZE) {
    rx_armed = true;
    if (!usb_ep_receive(USB_EP_CDC_OUT, rx_pkt, USB_CDC_EP_SIZE)) {
      rx_armed = false;
    }
  }
  if (!tx_busy && tx_head != tx_tail) {
    uint16_t n = 0;
    while (n < TX_CHUNK && tx_tail != tx_head) {
      tx_pkt[n++] = tx_ring[tx_tail];
      tx_tail = (tx_tail + 1u) & (TX_SIZE - 1u);
    }
    tx_busy = true;
    if (!usb_ep_transmit(USB_EP_CDC_IN, tx_pkt, n)) {
      tx_busy = false;
    }
  }
}
