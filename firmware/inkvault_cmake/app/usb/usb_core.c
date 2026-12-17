/* USB device core on HAL2 PCD, see usb_core.h.
 *
 * EP0 control transfers follow the HAL PCD contract (same as ST's USBD
 * library): the HAL calls back once per EP0 packet, the core continues
 * multi-packet IN data itself, sends a ZLP when the data is shorter than
 * wLength and a multiple of 64, and arms the status stage. */
#include "usb_core.h"

#include <string.h>

#include "kernel.h"
#include "main.h"
#include "mx_usb_drd_fs.h"
#include "usb_desc.h"
#include "usb_port.h"

#define PMA_SIZE          2048u
#define PMA_BTABLE_SIZE   (USB_MAX_EP * 8u)          /* buffer descriptor table at 0 */
#define PMA_EP0_END       (PMA_BTABLE_SIZE + 2u * USB_EP0_MPS)

typedef enum {
  EP0_IDLE = 0,
  EP0_DATA_IN,
  EP0_STATUS_OUT,
  EP0_DATA_OUT,
  EP0_STATUS_IN,
} ep0_state_t;

static hal_pcd_handle_t *pcd;
static usb_stats_t stats;
static uint16_t pma_next;
static volatile uint32_t lock_depth;

static const usb_class_t *owner_in[USB_MAX_EP];
static const usb_class_t *owner_out[USB_MAX_EP];
static bool halted_in[USB_MAX_EP];
static bool halted_out[USB_MAX_EP];
static const usb_class_t *configuring;   /* class inside configure() */

static ep0_state_t ep0;
static usb_setup_t setup;
static const uint8_t *ep0_ptr;
static uint16_t ep0_left;
static bool ep0_zlp;
static uint8_t ep0_buf[USB_EP0_MPS];      /* OUT data stage and short IN answers */
static uint16_t ep0_out_got;
static const usb_class_t *ep0_out_cls;

/* ------------------------------------------------------------------ */
/* Locking and endpoint helpers                                        */

/* The USB interrupt only sets usb_irq_pending (kernel.c masks it); the HAL
 * handler and every class callback run here, in the main loop, unprivileged.
 * Nothing else runs USB code concurrently, so the lock is a nesting count only. */
volatile bool usb_irq_pending;
static uint32_t last_irq_ms;

void usb_service(void)
{
  if (usb_irq_pending) last_irq_ms = HAL_GetTick();
  for (uint32_t round = 0; round < 4u && usb_irq_pending; round++) {
    usb_irq_pending = false;
    USB_DRD_FS_IRQHandler();            /* generated: HAL_PCD_IRQHandler(&hpcd) */
    if (stats.started) kernel_usb_irq(true);
  }
}

void usb_lock(void)
{
  lock_depth++;
}

void usb_unlock(void)
{
  if (lock_depth > 0u) lock_depth--;
}

static hal_pcd_ep_type_t hal_ep_type(uint8_t type)
{
  switch (type) {
    case USB_EP_TYPE_CTRL: return HAL_PCD_EP_TYPE_CTRL;
    case USB_EP_TYPE_ISO:  return HAL_PCD_EP_TYPE_ISOC;
    case USB_EP_TYPE_BULK: return HAL_PCD_EP_TYPE_BULK;
    default:               return HAL_PCD_EP_TYPE_INTR;
  }
}

static uint16_t pma_alloc(uint16_t size)
{
  size = (uint16_t)((size + 7u) & ~7u);
  if (pma_next + size > PMA_SIZE) {
    return 0;
  }
  uint16_t a = pma_next;
  pma_next = (uint16_t)(pma_next + size);
  return a;
}

bool usb_ep_open(uint8_t ep_addr, uint16_t mps, uint8_t type)
{
  uint8_t n = ep_addr & 0x7Fu;
  if (n >= USB_MAX_EP || mps == 0u || mps > 64u) {
    return false;
  }
  uint16_t a = pma_alloc(mps);
  if (a == 0u) {
    return false;
  }
  (void)HAL_PCD_PMAConfig(pcd, ep_addr, HAL_PCD_SNG_BUF, a);
  if (HAL_PCD_OpenEndpoint(pcd, ep_addr, mps, hal_ep_type(type)) != HAL_OK) {
    return false;
  }
  if (ep_addr & USB_EP_IN) {
    owner_in[n] = configuring;
    halted_in[n] = false;
  } else {
    owner_out[n] = configuring;
    halted_out[n] = false;
  }
  return true;
}

bool usb_ep_transmit(uint8_t ep_addr, const uint8_t *buf, uint16_t len)
{
  usb_lock();
  hal_status_t r = HAL_PCD_SetEndpointTransmit(pcd, ep_addr, (uint8_t *)buf, len);
  usb_unlock();
  return r == HAL_OK;
}

bool usb_ep_receive(uint8_t ep_addr, uint8_t *buf, uint16_t len)
{
  usb_lock();
  hal_status_t r = HAL_PCD_SetEndpointReceive(pcd, ep_addr, buf, len);
  usb_unlock();
  return r == HAL_OK;
}

void usb_ep_stall(uint8_t ep_addr)
{
  uint8_t n = ep_addr & 0x7Fu;
  usb_lock();
  (void)HAL_PCD_SetEndpointStall(pcd, ep_addr);
  if (n < USB_MAX_EP) {
    if (ep_addr & USB_EP_IN) halted_in[n] = true; else halted_out[n] = true;
  }
  usb_unlock();
}

bool usb_ep_is_halted(uint8_t ep_addr)
{
  uint8_t n = ep_addr & 0x7Fu;
  if (n >= USB_MAX_EP) {
    return false;
  }
  return (ep_addr & USB_EP_IN) ? halted_in[n] : halted_out[n];
}

/* ------------------------------------------------------------------ */
/* Configuration                                                       */

static void deconfigure(void)
{
  if (stats.config != 0u) {
    for (uint8_t i = 0; i < usb_class_count; i++) {
      if (usb_classes[i]->configure) usb_classes[i]->configure(false);
    }
  }
  for (uint8_t n = 1; n < USB_MAX_EP; n++) {
    if (owner_in[n]) (void)HAL_PCD_CloseEndpoint(pcd, (uint8_t)(n | USB_EP_IN));
    if (owner_out[n]) (void)HAL_PCD_CloseEndpoint(pcd, n);
    owner_in[n] = owner_out[n] = NULL;
    halted_in[n] = halted_out[n] = false;
  }
  stats.config = 0;
  pma_next = PMA_EP0_END;
}

static void set_configuration(uint8_t value)
{
  deconfigure();
  if (value == 0u) {
    return;
  }
  stats.config = value;
  for (uint8_t i = 0; i < usb_class_count; i++) {
    configuring = usb_classes[i];
    if (usb_classes[i]->configure) usb_classes[i]->configure(true);
  }
  configuring = NULL;
}

static const usb_class_t *class_for_interface(uint8_t itf)
{
  for (uint8_t i = 0; i < usb_class_count; i++) {
    const usb_class_t *c = usb_classes[i];
    if (itf >= c->if_first && itf < c->if_first + c->if_count) {
      return c;
    }
  }
  return NULL;
}

/* ------------------------------------------------------------------ */
/* Standard requests                                                   */

static usb_ctrl_t reply2(const uint8_t **buf, uint16_t *len, uint8_t b0, uint8_t b1)
{
  ep0_buf[0] = b0;
  ep0_buf[1] = b1;
  *buf = ep0_buf;
  *len = 2;
  return USB_CTRL_DATA_IN;
}

static usb_ctrl_t std_device(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  switch (s->bRequest) {
    case USB_REQ_GET_STATUS:
      return reply2(buf, len, 0, 0);                 /* bus powered, no remote wakeup */
    case USB_REQ_CLEAR_FEATURE:
    case USB_REQ_SET_FEATURE:
      return USB_CTRL_ACK;                           /* remote wakeup / test mode: ignored */
    case USB_REQ_SET_ADDRESS:
      /* The HAL writes DADDR after the status stage (usb_address != 0). */
      stats.address = (uint8_t)(s->wValue & 0x7Fu);
      (void)HAL_PCD_SetDeviceAddress(pcd, stats.address);
      return USB_CTRL_ACK;
    case USB_REQ_GET_DESCRIPTOR: {
      uint8_t type = (uint8_t)(s->wValue >> 8);
      uint8_t idx = (uint8_t)(s->wValue & 0xFFu);
      if (type == USB_DESC_DEVICE) {
        *buf = usb_desc_device(len);
      } else if (type == USB_DESC_CONFIGURATION && idx == 0u) {
        *buf = usb_desc_config(len);
      } else if (type == USB_DESC_STRING) {
        *buf = usb_desc_string(idx, len);
      } else {
        *buf = NULL;   /* device qualifier, BOS, ...: full-speed only device -> STALL */
      }
      return (*buf != NULL) ? USB_CTRL_DATA_IN : USB_CTRL_STALL;
    }
    case USB_REQ_GET_CONFIGURATION:
      ep0_buf[0] = stats.config;
      *buf = ep0_buf;
      *len = 1;
      return USB_CTRL_DATA_IN;
    case USB_REQ_SET_CONFIGURATION:
      if ((s->wValue & 0xFFu) > 1u) {
        return USB_CTRL_STALL;
      }
      set_configuration((uint8_t)(s->wValue & 0xFFu));
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static usb_ctrl_t std_endpoint(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  uint8_t ep = (uint8_t)(s->wIndex & 0xFFu);
  uint8_t n = ep & 0x7Fu;
  if (n >= USB_MAX_EP) {
    return USB_CTRL_STALL;
  }
  bool *halted = (ep & USB_EP_IN) ? &halted_in[n] : &halted_out[n];

  switch (s->bRequest) {
    case USB_REQ_GET_STATUS:
      return reply2(buf, len, *halted ? 1u : 0u, 0);
    case USB_REQ_CLEAR_FEATURE:
      if (s->wValue == 0u && n != 0u) {               /* ENDPOINT_HALT */
        (void)HAL_PCD_ClearEndpointStall(pcd, ep);
        *halted = false;
      }
      return USB_CTRL_ACK;
    case USB_REQ_SET_FEATURE:
      if (s->wValue == 0u && n != 0u) {
        (void)HAL_PCD_SetEndpointStall(pcd, ep);
        *halted = true;
      }
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static usb_ctrl_t dispatch(const usb_setup_t *s, const uint8_t **buf, uint16_t *len,
                           const usb_class_t **cls)
{
  *cls = NULL;
  switch (USB_REQ_RCPT(s)) {
    case USB_REQ_RCPT_DEVICE:
      return (USB_REQ_TYPE(s) == USB_REQ_TYPE_STANDARD) ? std_device(s, buf, len) : USB_CTRL_STALL;

    case USB_REQ_RCPT_INTERFACE: {
      if (stats.config == 0u) {
        return USB_CTRL_STALL;
      }
      const usb_class_t *c = class_for_interface((uint8_t)(s->wIndex & 0xFFu));
      if (c == NULL) {
        return USB_CTRL_STALL;
      }
      *cls = c;
      if (USB_REQ_TYPE(s) == USB_REQ_TYPE_STANDARD) {
        switch (s->bRequest) {
          case USB_REQ_GET_STATUS:
            return reply2(buf, len, 0, 0);
          case USB_REQ_GET_INTERFACE:
            ep0_buf[0] = 0;
            *buf = ep0_buf;
            *len = 1;
            return USB_CTRL_DATA_IN;
          case USB_REQ_SET_INTERFACE:
            return (s->wValue == 0u) ? USB_CTRL_ACK : USB_CTRL_STALL;
          default:
            break;   /* e.g. HID GET_DESCRIPTOR: ask the class */
        }
      }
      return c->control ? c->control(s, buf, len) : USB_CTRL_STALL;
    }

    case USB_REQ_RCPT_ENDPOINT:
      return (USB_REQ_TYPE(s) == USB_REQ_TYPE_STANDARD) ? std_endpoint(s, buf, len) : USB_CTRL_STALL;

    default:
      return USB_CTRL_STALL;
  }
}

/* ------------------------------------------------------------------ */
/* EP0 state machine                                                   */

static void ep0_stall(void)
{
  stats.stalls++;
  ep0 = EP0_IDLE;
  (void)HAL_PCD_SetEndpointStall(pcd, 0x80u);
  (void)HAL_PCD_SetEndpointStall(pcd, 0x00u);
}

static void ep0_status_in(void)
{
  ep0 = EP0_STATUS_IN;
  (void)HAL_PCD_SetEndpointTransmit(pcd, 0x80u, NULL, 0);
}

static void ep0_send_next(void)
{
  uint16_t n = (ep0_left > USB_EP0_MPS) ? (uint16_t)USB_EP0_MPS : ep0_left;
  ep0 = EP0_DATA_IN;
  (void)HAL_PCD_SetEndpointTransmit(pcd, 0x80u, (uint8_t *)ep0_ptr, n);
  ep0_ptr += n;
  ep0_left = (uint16_t)(ep0_left - n);
}

void HAL_PCD_SetupStageCallback(hal_pcd_handle_t *hpcd)
{
  const uint8_t *buf = NULL;
  uint16_t len = 0;
  const usb_class_t *cls;

  memcpy(&setup, hpcd->setup, sizeof(setup));
  stats.setups++;
  ep0_left = 0;
  ep0_zlp = false;

  usb_ctrl_t r = dispatch(&setup, &buf, &len, &cls);
  bool dir_in = (setup.bmRequestType & USB_REQ_DIR_IN) != 0u;

  switch (r) {
    case USB_CTRL_ACK:
      if (dir_in && setup.wLength > 0u) {
        ep0_stall();
      } else {
        ep0_status_in();
      }
      break;

    case USB_CTRL_DATA_IN:
      if (!dir_in || buf == NULL) {
        ep0_stall();
        break;
      }
      if (len > setup.wLength) {
        len = setup.wLength;
      }
      ep0_ptr = buf;
      ep0_left = len;
      /* Short answer that ends on a packet boundary needs a ZLP. */
      ep0_zlp = (len > 0u) && (len < setup.wLength) && ((len % USB_EP0_MPS) == 0u);
      ep0_send_next();
      break;

    case USB_CTRL_DATA_OUT:
      if (dir_in || setup.wLength > sizeof(ep0_buf)) {
        ep0_stall();
        break;
      }
      if (setup.wLength == 0u) {
        if (cls && cls->control_out) cls->control_out(&setup, ep0_buf, 0);
        ep0_status_in();
        break;
      }
      ep0 = EP0_DATA_OUT;
      ep0_out_cls = cls;
      ep0_out_got = 0;
      (void)HAL_PCD_SetEndpointReceive(pcd, 0x00u, ep0_buf, setup.wLength);
      break;

    default:
      ep0_stall();
      break;
  }
}

void HAL_PCD_DataInStageCallback(hal_pcd_handle_t *hpcd, uint8_t ep_num)
{
  (void)hpcd;
  if (ep_num == 0u) {
    if (ep0 == EP0_DATA_IN) {
      if (ep0_left > 0u) {
        ep0_send_next();
      } else if (ep0_zlp) {
        ep0_zlp = false;
        (void)HAL_PCD_SetEndpointTransmit(pcd, 0x80u, NULL, 0);
      } else {
        ep0 = EP0_STATUS_OUT;
        (void)HAL_PCD_SetEndpointReceive(pcd, 0x00u, NULL, 0);
      }
    } else if (ep0 == EP0_STATUS_IN) {
      ep0 = EP0_IDLE;
    }
    return;
  }
  if (ep_num < USB_MAX_EP && owner_in[ep_num] && owner_in[ep_num]->ep_in_done) {
    owner_in[ep_num]->ep_in_done((uint8_t)(ep_num | USB_EP_IN));
  }
}

void HAL_PCD_DataOutStageCallback(hal_pcd_handle_t *hpcd, uint8_t ep_num)
{
  uint16_t n = (uint16_t)HAL_PCD_EP_GetRxCount(hpcd, ep_num);

  if (ep_num == 0u) {
    if (ep0 != EP0_DATA_OUT) {
      return;
    }
    ep0_out_got = (uint16_t)(ep0_out_got + n);
    if (ep0_out_got < setup.wLength && n == USB_EP0_MPS) {
      (void)HAL_PCD_SetEndpointReceive(pcd, 0x00u, ep0_buf + ep0_out_got,
                                       (uint32_t)(setup.wLength - ep0_out_got));
      return;
    }
    if (ep0_out_cls && ep0_out_cls->control_out) {
      ep0_out_cls->control_out(&setup, ep0_buf, ep0_out_got);
    }
    ep0_status_in();
    return;
  }
  if (ep_num < USB_MAX_EP && owner_out[ep_num] && owner_out[ep_num]->ep_out_done) {
    owner_out[ep_num]->ep_out_done(ep_num, n);
  }
}

/* ------------------------------------------------------------------ */
/* Bus events                                                          */

void HAL_PCD_ResetCallback(hal_pcd_handle_t *hpcd)
{
  (void)hpcd;
  stats.resets++;
  stats.suspended = false;
  stats.address = 0;
  deconfigure();
  ep0 = EP0_IDLE;

  pma_next = PMA_BTABLE_SIZE;
  configuring = NULL;
  (void)usb_ep_open(0x00u, USB_EP0_MPS, USB_EP_TYPE_CTRL);
  (void)usb_ep_open(0x80u, USB_EP0_MPS, USB_EP_TYPE_CTRL);
}

void HAL_PCD_SuspendCallback(hal_pcd_handle_t *hpcd)
{
  (void)hpcd;
  stats.suspends++;
  stats.suspended = true;
}

void HAL_PCD_ResumeCallback(hal_pcd_handle_t *hpcd)
{
  (void)hpcd;
  stats.suspended = false;
}

/* ------------------------------------------------------------------ */

bool usb_start(void)
{
  if (stats.started) {
    return true;
  }
  pcd = usb_port_pcd();
  if (pcd == NULL) {
    return false;
  }
  pma_next = PMA_BTABLE_SIZE;
  stats.started = true;
  kernel_usb_irq(true);
  return HAL_PCD_Start(pcd) == HAL_OK;   /* enables the D+ pull-up */
}

void usb_stop(void)
{
  if (!stats.started) {
    return;
  }
  kernel_usb_irq(false);
  usb_irq_pending = false;
  (void)HAL_PCD_Stop(pcd);
  deconfigure();
  stats.started = false;
  stats.address = 0;
  lock_depth = 0;
}

bool usb_no_host(uint32_t quiet_ms)
{
  return !stats.started || (stats.config == 0u && (HAL_GetTick() - last_irq_ms) >= quiet_ms);
}

bool usb_enumerating(void)
{
  return stats.started && stats.config == 0u && (HAL_GetTick() - last_irq_ms) < 200u;
}

bool usb_is_configured(void)
{
  return stats.config != 0u && !stats.suspended;
}

void usb_get_stats(usb_stats_t *st)
{
  *st = stats;
}
