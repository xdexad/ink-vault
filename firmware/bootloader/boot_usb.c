/* Bootloader USB device: one CDC-ACM serial port ("InkVault update"), polled from the main loop on the
 * HAL2 PCD driver (no interrupt), the same EP0 handling as the application's usb_core.c. A serial port
 * needs no driver and no extra permissions on Linux (group dialout), macOS or Windows. */
#include "boot.h"

#include <string.h>

#include "stm32_hal.h"

#define EP0_MPS      64u
#define EP_NOTIFY    0x81u
#define EP_OUT       0x02u
#define EP_IN        0x82u
#define EP_SIZE      64u
#define NOTIFY_SIZE  16u

#define REQ_DIR_IN   0x80u
#define REQ_TYPE(s)  (((s)->bmRequestType >> 5) & 3u)
#define REQ_RCPT(s)  ((s)->bmRequestType & 0x1Fu)

typedef struct __attribute__((packed)) {
  uint8_t bmRequestType, bRequest;
  uint16_t wValue, wIndex, wLength;
} setup_t;

static hal_pcd_handle_t pcd;
static setup_t setup;
static uint8_t ep0_buf[EP0_MPS];
static const uint8_t *ep0_ptr;
static uint16_t ep0_left;
static bool ep0_zlp, ep0_in_data;
static uint8_t config;
static uint8_t address;
static uint8_t line_coding[7] = { 0x00, 0xC2, 0x01, 0x00, 0, 0, 8 };   /* 115200 8N1 */
static uint8_t rx_pkt[EP_SIZE];
static volatile uint16_t rx_len;          /* bytes waiting in rx_pkt; 0 = armed */
static volatile bool tx_busy;
static uint8_t tx_pkt[EP_SIZE];
static bool started;
static volatile bool line_changed;          /* the host opened or closed the port (DTR) */

/* ------------------------------------------------------------------ */
/* Descriptors                                                         */

static const uint8_t dev_desc[18] = {
  18, 1, 0x00, 0x02, 0x02, 0x00, 0x00, EP0_MPS,   /* USB 2.0, class CDC */
  0x09, 0x12, 0x01, 0x00,                         /* pid.codes 1209:0001 */
  0x01, 0xB0,                                     /* bcdDevice B0.01: the bootloader */
  1, 2, 3, 1,
};

static const uint8_t cfg_desc[67] = {
  9, 2, 67, 0, 2, 1, 0, 0x80, 50,                 /* bus powered, 100 mA */
  9, 4, 0, 0, 1, 0x02, 0x02, 0x01, 4,             /* communication interface, string 4 */
  5, 0x24, 0x00, 0x10, 0x01,                      /* header */
  5, 0x24, 0x01, 0x00, 1,                         /* call management */
  4, 0x24, 0x02, 0x02,                            /* ACM: line coding */
  5, 0x24, 0x06, 0, 1,                            /* union */
  7, 5, EP_NOTIFY, 0x03, NOTIFY_SIZE, 0, 255,
  9, 4, 1, 0, 2, 0x0A, 0x00, 0x00, 4,             /* data interface */
  7, 5, EP_OUT, 0x02, EP_SIZE, 0, 0,
  7, 5, EP_IN, 0x02, EP_SIZE, 0, 0,
};

static uint8_t str_buf[2 + 2 * 32];

static const uint8_t *string_desc(uint8_t idx, uint16_t *len)
{
  static const char *const s[] = { NULL, "InkVault", "InkVault update", NULL, "InkVault update" };
  char serial[25];
  const char *txt;
  if (idx == 0u) {
    str_buf[0] = 4; str_buf[1] = 3; str_buf[2] = 0x09; str_buf[3] = 0x04;
    *len = 4;
    return str_buf;
  }
  if (idx == 3u) {
    const volatile uint32_t *uid = (const volatile uint32_t *)UID_BASE;   /* 32-bit reads only */
    static const char hex[] = "0123456789ABCDEF";
    for (int w = 0; w < 3; w++) {
      uint32_t v = uid[w];
      for (int n = 0; n < 8; n++) serial[w * 8 + n] = hex[(v >> (28 - 4 * n)) & 15u];
    }
    serial[24] = '\0';
    txt = serial;
  } else if (idx < sizeof(s) / sizeof(s[0]) && s[idx]) {
    txt = s[idx];
  } else {
    return NULL;
  }
  size_t n = strlen(txt);
  if (n > 32u) n = 32u;
  str_buf[0] = (uint8_t)(2u + 2u * n);
  str_buf[1] = 3;
  for (size_t i = 0; i < n; i++) {
    str_buf[2 + 2 * i] = (uint8_t)txt[i];
    str_buf[3 + 2 * i] = 0;
  }
  *len = str_buf[0];
  return str_buf;
}

/* ------------------------------------------------------------------ */
/* Endpoints                                                           */

static void ep_open(uint8_t ep, uint16_t pma, uint16_t mps, hal_pcd_ep_type_t type)
{
  (void)HAL_PCD_PMAConfig(&pcd, ep, HAL_PCD_SNG_BUF, pma);
  (void)HAL_PCD_OpenEndpoint(&pcd, ep, mps, type);
}

static void configure(uint8_t value)
{
  if (config != 0u) {
    (void)HAL_PCD_CloseEndpoint(&pcd, EP_NOTIFY);
    (void)HAL_PCD_CloseEndpoint(&pcd, EP_OUT);
    (void)HAL_PCD_CloseEndpoint(&pcd, EP_IN);
  }
  config = value;
  tx_busy = false;
  rx_len = 0;
  if (value) {
    ep_open(EP_NOTIFY, 0xC0u, NOTIFY_SIZE, HAL_PCD_EP_TYPE_INTR);
    ep_open(EP_OUT, 0xD0u, EP_SIZE, HAL_PCD_EP_TYPE_BULK);
    ep_open(EP_IN, 0x110u, EP_SIZE, HAL_PCD_EP_TYPE_BULK);
    (void)HAL_PCD_SetEndpointReceive(&pcd, EP_OUT, rx_pkt, EP_SIZE);
  }
}

/* ------------------------------------------------------------------ */
/* EP0                                                                 */

static void ep0_stall(void)
{
  (void)HAL_PCD_SetEndpointStall(&pcd, 0x80u);
  (void)HAL_PCD_SetEndpointStall(&pcd, 0x00u);
}

static void ep0_status_in(void)
{
  ep0_in_data = false;
  (void)HAL_PCD_SetEndpointTransmit(&pcd, 0x80u, NULL, 0);
}

static void ep0_send_next(void)
{
  uint16_t n = ep0_left > EP0_MPS ? (uint16_t)EP0_MPS : ep0_left;
  ep0_in_data = true;
  (void)HAL_PCD_SetEndpointTransmit(&pcd, 0x80u, (uint8_t *)ep0_ptr, n);
  ep0_ptr += n;
  ep0_left = (uint16_t)(ep0_left - n);
}

static void ep0_reply(const uint8_t *buf, uint16_t len)
{
  if (buf == NULL || !(setup.bmRequestType & REQ_DIR_IN)) {
    ep0_stall();
    return;
  }
  if (len > setup.wLength) len = setup.wLength;
  ep0_ptr = buf;
  ep0_left = len;
  ep0_zlp = len > 0u && len < setup.wLength && (len % EP0_MPS) == 0u;
  ep0_send_next();
}

void HAL_PCD_SetupStageCallback(hal_pcd_handle_t *hpcd)
{
  memcpy(&setup, hpcd->setup, sizeof(setup));
  uint8_t type = REQ_TYPE(&setup), rcpt = REQ_RCPT(&setup);
  uint16_t len = 0;
  if (type == 0u && rcpt == 0u) {                       /* standard, device */
    switch (setup.bRequest) {
      case 0x00:                                        /* GET_STATUS */
        ep0_buf[0] = 0; ep0_buf[1] = 0;
        ep0_reply(ep0_buf, 2);
        return;
      case 0x05:                                        /* SET_ADDRESS: the HAL applies it after the status stage */
        address = (uint8_t)(setup.wValue & 0x7Fu);
        (void)HAL_PCD_SetDeviceAddress(&pcd, address);
        ep0_status_in();
        return;
      case 0x06: {                                      /* GET_DESCRIPTOR */
        uint8_t dt = (uint8_t)(setup.wValue >> 8), idx = (uint8_t)setup.wValue;
        const uint8_t *d = NULL;
        if (dt == 1u) { d = dev_desc; len = sizeof(dev_desc); }
        else if (dt == 2u && idx == 0u) { d = cfg_desc; len = sizeof(cfg_desc); }
        else if (dt == 3u) { d = string_desc(idx, &len); }
        ep0_reply(d, len);
        return;
      }
      case 0x08:                                        /* GET_CONFIGURATION */
        ep0_buf[0] = config;
        ep0_reply(ep0_buf, 1);
        return;
      case 0x09:                                        /* SET_CONFIGURATION */
        if ((setup.wValue & 0xFFu) > 1u) break;
        configure((uint8_t)setup.wValue);
        ep0_status_in();
        return;
      case 0x01: case 0x03:                             /* CLEAR / SET_FEATURE: ignored */
        ep0_status_in();
        return;
      default:
        break;
    }
  } else if (type == 0u && rcpt == 1u) {                /* standard, interface */
    if (setup.bRequest == 0x00u) { ep0_buf[0] = 0; ep0_buf[1] = 0; ep0_reply(ep0_buf, 2); return; }
    if (setup.bRequest == 0x0Au) { ep0_buf[0] = 0; ep0_reply(ep0_buf, 1); return; }   /* GET_INTERFACE */
    if (setup.bRequest == 0x0Bu && setup.wValue == 0u) { ep0_status_in(); return; }
  } else if (type == 0u && rcpt == 2u) {                /* standard, endpoint */
    uint8_t ep = (uint8_t)setup.wIndex;
    if (setup.bRequest == 0x00u) { ep0_buf[0] = 0; ep0_buf[1] = 0; ep0_reply(ep0_buf, 2); return; }
    if (setup.bRequest == 0x01u && (ep & 0x7Fu) != 0u) {   /* CLEAR_FEATURE(HALT) */
      (void)HAL_PCD_ClearEndpointStall(&pcd, ep);
      ep0_status_in();
      return;
    }
    if (setup.bRequest == 0x03u) { ep0_status_in(); return; }
  } else if (type == 1u && rcpt == 1u) {                /* CDC class, interface */
    switch (setup.bRequest) {
      case 0x20:                                        /* SET_LINE_CODING */
        if (setup.wLength != 7u) break;
        (void)HAL_PCD_SetEndpointReceive(&pcd, 0x00u, ep0_buf, 7);
        return;
      case 0x21:                                        /* GET_LINE_CODING */
        ep0_reply(line_coding, 7);
        return;
      case 0x22:                                        /* SET_CONTROL_LINE_STATE: a new session */
        line_changed = true;
        ep0_status_in();
        return;
      case 0x23:                                        /* SEND_BREAK */
        ep0_status_in();
        return;
      default:
        break;
    }
  }
  ep0_stall();
}

void HAL_PCD_DataInStageCallback(hal_pcd_handle_t *hpcd, uint8_t ep_num)
{
  (void)hpcd;
  if (ep_num == 0u) {
    if (!ep0_in_data) return;                           /* status stage done */
    if (ep0_left > 0u) {
      ep0_send_next();
    } else if (ep0_zlp) {
      ep0_zlp = false;
      (void)HAL_PCD_SetEndpointTransmit(&pcd, 0x80u, NULL, 0);
    } else {
      ep0_in_data = false;
      (void)HAL_PCD_SetEndpointReceive(&pcd, 0x00u, NULL, 0);   /* status OUT */
    }
    return;
  }
  if ((ep_num | 0x80u) == EP_IN) tx_busy = false;
}

void HAL_PCD_DataOutStageCallback(hal_pcd_handle_t *hpcd, uint8_t ep_num)
{
  uint16_t n = (uint16_t)HAL_PCD_EP_GetRxCount(hpcd, ep_num);
  if (ep_num == 0u) {
    if (REQ_TYPE(&setup) == 1u && setup.bRequest == 0x20u && setup.wLength == 7u && n == 7u) {
      memcpy(line_coding, ep0_buf, 7);
      ep0_status_in();
    }
    return;
  }
  if (ep_num == EP_OUT) rx_len = n ? n : 0xFFFFu;    /* 0xFFFF: a zero-length packet, re-arm only */
}

void HAL_PCD_ResetCallback(hal_pcd_handle_t *hpcd)
{
  (void)hpcd;
  config = 0;
  address = 0;
  tx_busy = false;
  rx_len = 0;
  ep_open(0x00u, 0x40u, EP0_MPS, HAL_PCD_EP_TYPE_CTRL);
  ep_open(0x80u, 0x80u, EP0_MPS, HAL_PCD_EP_TYPE_CTRL);
}

/* ------------------------------------------------------------------ */

bool busb_start(void)
{
  if (started) return true;
  /* USB kernel clock: CK48 = HSE (48 MHz), as the application's mx_usb_drd_fs.c */
  if ((RCC->CR1 & RCC_CR1_HSEON) == 0u && HAL_RCC_HSE_Enable(HAL_RCC_HSE_ON) != HAL_OK) return false;
  if (HAL_PCD_Init(&pcd, HAL_PCD_DRD_FS) != HAL_OK) return false;
  HAL_RCC_USB_EnableClock();
  if (HAL_RCC_CK48_SetKernelClkSource(HAL_RCC_CK48_CLK_SRC_HSE) != HAL_OK) return false;
  hal_pcd_config_t c = {
    .phy_interface = HAL_PCD_PHY_EMBEDDED_FS, .pcd_speed = HAL_PCD_SPEED_FS, .sof_enable = HAL_PCD_SOF_DISABLED,
    .battery_charging_enable = HAL_PCD_BCD_DISABLED, .lpm_enable = HAL_PCD_LPM_DISABLED,
    .bulk_doublebuffer_enable = HAL_PCD_BULK_DB_DISABLED,
  };
  if (HAL_PCD_SetConfig(&pcd, &c) != HAL_OK) return false;
  started = HAL_PCD_Start(&pcd) == HAL_OK;           /* D+ pull-up on */
  return started;
}

void busb_stop(void)
{
  if (!started) return;
  (void)HAL_PCD_Stop(&pcd);
  started = false;
}

void busb_poll(void)
{
  if (started) HAL_PCD_IRQHandler(&pcd);                /* the interrupt stays masked: polled */
}

bool busb_line_changed(void)
{
  bool c = line_changed;
  line_changed = false;
  return c;
}

bool busb_configured(void)
{
  return config != 0u;
}

size_t busb_read(uint8_t *buf, size_t max)
{
  busb_poll();
  uint16_t n = rx_len;
  if (n == 0u || config == 0u) return 0;
  if (n == 0xFFFFu) n = 0;
  if (n > max) n = (uint16_t)max;                       /* callers pass EP_SIZE */
  memcpy(buf, rx_pkt, n);
  rx_len = 0;
  (void)HAL_PCD_SetEndpointReceive(&pcd, EP_OUT, rx_pkt, EP_SIZE);
  return n;
}

void busb_write(const void *data, size_t len)
{
  const uint8_t *p = data;
  while (len > 0u && config != 0u) {
    uint32_t t0 = boot_ms();
    while (tx_busy && config != 0u) {
      busb_poll();
      if (boot_ms() - t0 > 1000u) { tx_busy = false; return; }   /* nobody reads: drop */
    }
    size_t n = len < EP_SIZE - 1u ? len : EP_SIZE - 1u;   /* short packets: no ZLP needed */
    memcpy(tx_pkt, p, n);
    tx_busy = true;
    (void)HAL_PCD_SetEndpointTransmit(&pcd, EP_IN, tx_pkt, (uint32_t)n);
    p += n;
    len -= n;
  }
  uint32_t t0 = boot_ms();
  while (tx_busy && config != 0u && boot_ms() - t0 < 1000u) busb_poll();
}
