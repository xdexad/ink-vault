/* Companion link protocol, see link.h and firmware/LINK_PROTOCOL.md. */
#include "link.h"
#include "power.h"

#include <string.h>

#include "boot_dfu.h"
#include "crypto.h"
#include "cobs.h"
#include "link_vault.h"
#include "vault.h"
#include "version.h"
#include "main.h"
#include "rtc_clock.h"
#include "usb.h"

#define HDR_LEN      4u                                   /* cmd, seq, len16 */
#define FRAME_MAX    (HDR_LEN + LINK_MAX_PAYLOAD + 2u)    /* request: + CRC */
#define RESP_MAX     (FRAME_MAX + 1u)                     /* response: + status byte */
#define ENC_MAX      (COBS_MAX_ENCODED(FRAME_MAX))


static uint8_t rx_enc[ENC_MAX];
static uint32_t rx_len;
static bool rx_overflow;
static uint8_t frame[FRAME_MAX];
static uint8_t resp[RESP_MAX];
static uint8_t tx_enc[COBS_MAX_ENCODED(RESP_MAX) + 1u];
static link_stats_t stats;
static uint32_t dfu_at_ms;   /* != 0: enter DFU once the response is out */

static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void put32(uint8_t *p, uint32_t v) { put16(p, (uint16_t)v); put16(p + 2, (uint16_t)(v >> 16)); }
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }

/* Send cmd|0x80, seq, [status + data]. */
static void respond(uint8_t cmd, uint8_t seq, uint8_t status, const uint8_t *data, uint16_t len)
{
  if (len > LINK_MAX_PAYLOAD) {
    len = 0;
    status = LINK_ERR_LENGTH;
  }
  uint16_t plen = (uint16_t)(1u + len);
  resp[0] = cmd;
  resp[1] = seq;
  put16(&resp[2], plen);
  resp[4] = status;
  if (len) memcpy(&resp[5], data, len);
  put16(&resp[HDR_LEN + plen], crc16_ccitt(resp, HDR_LEN + plen));
  size_t n = cobs_encode(resp, HDR_LEN + plen + 2u, tx_enc);
  tx_enc[n++] = 0;                                   /* delimiter */
  if (usb_cdc_tx_free(USB_CDC_LINK) >= n) {
    (void)usb_cdc_write(USB_CDC_LINK, tx_enc, n);
  }
}

static void cmd_get_info(uint8_t seq)
{
  uint8_t d[1 + 3 + 2 + 12 + 24];
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  uint16_t flags = 0;
  if (rtc_clock_is_set()) flags |= 1u << 0;
  if (vault_state() != VAULT_NONE) flags |= 1u << 1;
  if (vault_state() == VAULT_UNLOCKED) flags |= 1u << 2;
  if (link_vault_session()) flags |= 1u << 5;
  if (usb_msc_present()) flags |= 1u << 3;
  if (!usb_msc_write_protected()) flags |= 1u << 4;
  size_t n = 0;
  d[n++] = LINK_PROTO_VERSION;
  d[n++] = FW_VERSION_MAJOR;
  d[n++] = FW_VERSION_MINOR;
  d[n++] = FW_VERSION_PATCH;
  put16(&d[n], flags);
  n += 2;
  for (int w = 0; w < 3; w++) {
    put32(&d[n], uid[w]);
    n += 4;
  }
  static const char name[] = "InkVault test firmware";
  memcpy(&d[n], name, sizeof(name) - 1u);
  n += sizeof(name) - 1u;
  respond(LINK_CMD_GET_INFO | 0x80u, seq, LINK_OK, d, (uint16_t)n);
}

static void dispatch(const uint8_t *f, uint16_t plen)
{
  uint8_t cmd = f[0], seq = f[1];
  const uint8_t *p = &f[HDR_LEN];
  uint8_t rcmd = (uint8_t)(cmd | 0x80u);
  uint8_t st = LINK_OK;

  switch (cmd) {
    case LINK_CMD_PING:
      respond(rcmd, seq, LINK_OK, p, plen);
      break;
    case LINK_CMD_GET_INFO:
      cmd_get_info(seq);
      break;
    case LINK_CMD_GET_TIME: {
      uint8_t d[7] = { 0 };
      uint32_t t = 0;
      uint16_t ms = 0;
      d[0] = rtc_clock_get_unix(&t, &ms) ? 1u : 0u;
      put32(&d[1], t);
      put16(&d[5], ms);
      respond(rcmd, seq, LINK_OK, d, sizeof(d));
      break;
    }
    case LINK_CMD_SET_TIME:
      /* large changes of a set clock need a confirmation (TOTP depends on it) */
      if (plen != 4u) {
        respond(rcmd, seq, LINK_ERR_LENGTH, NULL, 0);
      } else if (get32(p) < 946684800uL || get32(p) > 4102444799uL) {
        respond(rcmd, seq, LINK_ERR_VALUE, NULL, 0);
      } else if (!link_vault_time_check(get32(p), &st)) {
        respond(rcmd, seq, st, NULL, 0);
      } else if (!rtc_clock_set_unix(get32(p))) {
        respond(rcmd, seq, LINK_ERR_VALUE, NULL, 0);
      } else {
        respond(rcmd, seq, LINK_OK, NULL, 0);
      }
      break;
    case LINK_CMD_ENTER_DFU:
#if INKVAULT_DFU_ENTRY
      /* TODO(security): release builds need a physical confirmation here. */
      if (!boot_dfu_possible()) {
        respond(rcmd, seq, LINK_ERR_DENIED, NULL, 0);
      } else {
        respond(rcmd, seq, LINK_OK, NULL, 0);
        dfu_at_ms = HAL_GetTick() + 200u;   /* let the response reach the host */
        if (dfu_at_ms == 0u) dfu_at_ms = 1u;
      }
#else
      respond(rcmd, seq, LINK_ERR_DENIED, NULL, 0);
#endif
      break;
    default: {
      static uint8_t out[LINK_MAX_PAYLOAD];
      uint16_t olen = 0;
      st = link_vault_cmd(cmd, p, plen, out, &olen);
      respond(rcmd, seq, st, out, olen);
      crypto_wipe(out, sizeof(out));
      break;
    }
  }
}

static void handle_frame(void)
{
  size_t n = cobs_decode(rx_enc, rx_len, frame);
  if (n == (size_t)-1 || n < HDR_LEN + 2u || n > FRAME_MAX) {
    stats.frames_bad++;
    respond(LINK_RSP_BAD_FRAME, 0, LINK_ERR_FRAME, NULL, 0);
    return;
  }
  uint16_t plen = (uint16_t)(frame[2] | (frame[3] << 8));
  uint16_t crc = (uint16_t)(frame[n - 2u] | (frame[n - 1u] << 8));
  if ((size_t)HDR_LEN + plen + 2u != n || crc16_ccitt(frame, n - 2u) != crc || (frame[0] & 0x80u)) {
    stats.frames_bad++;
    respond(LINK_RSP_BAD_FRAME, frame[1], LINK_ERR_FRAME, NULL, 0);
    return;
  }
  stats.frames_ok++;
  power_note_activity();
  dispatch(frame, plen);
}

void link_poll(void)
{
  link_vault_poll();
  if (dfu_at_ms != 0u && (int32_t)(HAL_GetTick() - dfu_at_ms) >= 0) {
    boot_enter_dfu();
    dfu_at_ms = 0;   /* only reached if not possible */
  }
  uint8_t buf[64];
  size_t got;
  while ((got = usb_cdc_read(USB_CDC_LINK, buf, sizeof(buf))) > 0u) {
    for (size_t i = 0; i < got; i++) {
      uint8_t b = buf[i];
      if (b == 0u) {
        if (rx_overflow) {
          stats.overflows++;
          respond(LINK_RSP_BAD_FRAME, 0, LINK_ERR_LENGTH, NULL, 0);
        } else if (rx_len > 0u) {
          handle_frame();
        }
        rx_len = 0;
        rx_overflow = false;
      } else if (rx_len < sizeof(rx_enc)) {
        rx_enc[rx_len++] = b;
      } else {
        rx_overflow = true;
      }
    }
  }
}

void link_get_stats(link_stats_t *st)
{
  *st = stats;
}
