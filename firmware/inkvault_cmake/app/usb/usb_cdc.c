/* CDC ACM class, two instances, see usb_cdc.h. */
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

typedef struct {
  uint8_t ep_notify, ep_out, ep_in;
  uint8_t rx_ring[RX_SIZE];
  volatile uint32_t rx_head;   /* written in the IRQ */
  volatile uint32_t rx_tail;   /* written by the main loop */
  uint8_t tx_ring[TX_SIZE];
  uint32_t tx_head, tx_tail;   /* main loop only */
  uint8_t rx_pkt[USB_CDC_EP_SIZE];
  uint8_t tx_pkt[USB_CDC_EP_SIZE];
  volatile bool rx_armed;
  volatile bool tx_busy;
  volatile bool configured;
  volatile uint16_t line_state;   /* bit 0 DTR, bit 1 RTS */
  uint8_t line_coding[7];
  uint32_t dropped;
} cdc_t;

static cdc_t ports[USB_CDC_COUNT];   /* zero-initialised (.bss) */

static const struct {
  uint8_t ep_notify, ep_out, ep_in;
} port_eps[USB_CDC_COUNT] = {
  [USB_CDC_LINK] = { USB_EP_CDC_NOTIFY, USB_EP_CDC_OUT, USB_EP_CDC_IN },
  [USB_CDC_CONSOLE] = { USB_EP_CON_NOTIFY, USB_EP_CON_OUT, USB_EP_CON_IN },
};

static const uint8_t default_line_coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0, 0, 8 };   /* 115200 8N1 */

static uint32_t rx_free(const cdc_t *c)
{
  return (RX_SIZE - 1u) - ((c->rx_head - c->rx_tail) & (RX_SIZE - 1u));
}

/* ------------------------------------------------------------------ */
/* Class callbacks (USB IRQ)                                           */

static void cdc_configure(cdc_t *c, bool on)
{
  int idx = (int)(c - ports);
  c->ep_notify = port_eps[idx].ep_notify;
  c->ep_out = port_eps[idx].ep_out;
  c->ep_in = port_eps[idx].ep_in;
  if (c->line_coding[6] == 0u) {
    memcpy(c->line_coding, default_line_coding, sizeof(c->line_coding));
  }
  c->configured = on;
  c->tx_busy = false;
  c->rx_armed = false;
  c->line_state = 0;
  if (on) {
    (void)usb_ep_open(c->ep_notify, USB_CDC_NOTIFY_SIZE, USB_EP_TYPE_INTR);
    (void)usb_ep_open(c->ep_out, USB_CDC_EP_SIZE, USB_EP_TYPE_BULK);
    (void)usb_ep_open(c->ep_in, USB_CDC_EP_SIZE, USB_EP_TYPE_BULK);
    if (rx_free(c) >= USB_CDC_EP_SIZE) {
      c->rx_armed = usb_ep_receive(c->ep_out, c->rx_pkt, USB_CDC_EP_SIZE);
    }
  }
}

static usb_ctrl_t cdc_control(cdc_t *c, const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  if (USB_REQ_TYPE(s) != USB_REQ_TYPE_CLASS) {
    return USB_CTRL_STALL;
  }
  switch (s->bRequest) {
    case CDC_SET_LINE_CODING:
      return USB_CTRL_DATA_OUT;
    case CDC_GET_LINE_CODING:
      *buf = c->line_coding;
      *len = sizeof(c->line_coding);
      return USB_CTRL_DATA_IN;
    case CDC_SET_CONTROL_LINE_STATE:
      c->line_state = s->wValue;
      return USB_CTRL_ACK;
    case CDC_SEND_BREAK:
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static void cdc_control_out(cdc_t *c, const usb_setup_t *s, const uint8_t *buf, uint16_t len)
{
  if (s->bRequest == CDC_SET_LINE_CODING && len >= sizeof(c->line_coding)) {
    memcpy(c->line_coding, buf, sizeof(c->line_coding));
  }
}

static void cdc_ep_out_done(cdc_t *c, uint16_t len)
{
  for (uint16_t i = 0; i < len; i++) {
    uint32_t next = (c->rx_head + 1u) & (RX_SIZE - 1u);
    if (next == c->rx_tail) {
      c->dropped++;
      break;
    }
    c->rx_ring[c->rx_head] = c->rx_pkt[i];
    c->rx_head = next;
  }
  /* Re-arm only with room for a full packet; otherwise the host gets NAKs
   * (flow control) until the main loop has read the data. */
  c->rx_armed = (rx_free(c) >= USB_CDC_EP_SIZE) && usb_ep_receive(c->ep_out, c->rx_pkt, USB_CDC_EP_SIZE);
}

static void cdc_ep_in_done(cdc_t *c, uint8_t ep_addr)
{
  if (ep_addr == c->ep_in) {
    c->tx_busy = false;
  }
}

/* One usb_class_t per instance; the callbacks bind the instance. */
#define CDC_CLASS(var, idx, name_str, first_if)                                              \
  static void var##_configure(bool on) { cdc_configure(&ports[idx], on); }                   \
  static usb_ctrl_t var##_control(const usb_setup_t *s, const uint8_t **b, uint16_t *l)      \
  { return cdc_control(&ports[idx], s, b, l); }                                              \
  static void var##_control_out(const usb_setup_t *s, const uint8_t *b, uint16_t l)          \
  { cdc_control_out(&ports[idx], s, b, l); }                                                 \
  static void var##_ep_in(uint8_t ep) { cdc_ep_in_done(&ports[idx], ep); }                   \
  static void var##_ep_out(uint8_t ep, uint16_t l) { (void)ep; cdc_ep_out_done(&ports[idx], l); } \
  const usb_class_t var = {                                                                  \
    .name = name_str, .if_first = first_if, .if_count = 2,                                   \
    .configure = var##_configure, .control = var##_control,                                  \
    .control_out = var##_control_out, .ep_in_done = var##_ep_in, .ep_out_done = var##_ep_out, \
  };

CDC_CLASS(usb_cdc_link_class, USB_CDC_LINK, "cdc-link", USB_IF_CDC_COMM)
CDC_CLASS(usb_cdc_console_class, USB_CDC_CONSOLE, "cdc-console", USB_IF_CON_COMM)

/* ------------------------------------------------------------------ */
/* Main loop API                                                       */

bool usb_cdc_connected(usb_cdc_port_t port)
{
  const cdc_t *c = &ports[port];
  return c->configured && usb_is_configured() && (c->line_state & 1u);
}

size_t usb_cdc_read(usb_cdc_port_t port, uint8_t *buf, size_t max)
{
  cdc_t *c = &ports[port];
  size_t n = 0;
  while (n < max && c->rx_tail != c->rx_head) {
    buf[n++] = c->rx_ring[c->rx_tail];
    c->rx_tail = (c->rx_tail + 1u) & (RX_SIZE - 1u);
  }
  return n;
}

size_t usb_cdc_tx_free(usb_cdc_port_t port)
{
  const cdc_t *c = &ports[port];
  return (TX_SIZE - 1u) - ((c->tx_head - c->tx_tail) & (TX_SIZE - 1u));
}

size_t usb_cdc_write(usb_cdc_port_t port, const uint8_t *buf, size_t len)
{
  cdc_t *c = &ports[port];
  if (!usb_cdc_connected(port)) {
    return 0;
  }
  size_t n = 0;
  while (n < len) {
    uint32_t next = (c->tx_head + 1u) & (TX_SIZE - 1u);
    if (next == c->tx_tail) {
      c->dropped += (uint32_t)(len - n);
      break;
    }
    c->tx_ring[c->tx_head] = buf[n++];
    c->tx_head = next;
  }
  return n;
}

uint32_t usb_cdc_dropped(usb_cdc_port_t port)
{
  return ports[port].dropped;
}

size_t usb_cdc_console_read(uint8_t *buf, size_t max)
{
  return usb_cdc_read(USB_CDC_CONSOLE, buf, max);
}

size_t usb_cdc_console_write(const uint8_t *buf, size_t len)
{
  return usb_cdc_write(USB_CDC_CONSOLE, buf, len);
}

static void poll_port(cdc_t *c)
{
  if (!c->configured) {
    c->tx_head = c->tx_tail = 0;
    return;
  }
  if (!c->rx_armed && rx_free(c) >= USB_CDC_EP_SIZE) {
    c->rx_armed = true;
    if (!usb_ep_receive(c->ep_out, c->rx_pkt, USB_CDC_EP_SIZE)) {
      c->rx_armed = false;
    }
  }
  if (!c->tx_busy && c->tx_head != c->tx_tail) {
    uint16_t n = 0;
    while (n < TX_CHUNK && c->tx_tail != c->tx_head) {
      c->tx_pkt[n++] = c->tx_ring[c->tx_tail];
      c->tx_tail = (c->tx_tail + 1u) & (TX_SIZE - 1u);
    }
    c->tx_busy = true;
    if (!usb_ep_transmit(c->ep_in, c->tx_pkt, n)) {
      c->tx_busy = false;
    }
  }
}

void usb_cdc_poll(void)
{
  for (int i = 0; i < (int)USB_CDC_COUNT; i++) {
    poll_port(&ports[i]);
  }
}
