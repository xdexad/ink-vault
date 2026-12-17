/* Companion link protocol, see link.h. */
#include "link.h"
#include "kconfirm.h"
#include "power.h"

#include <string.h>

#include "boot_dfu.h"
#include "crypto.h"
#include "devfp.h"
#include "devproof.h"
#include "cobs.h"
#include "link_fill.h"
#include "link_secure.h"

/* Encrypted link: 1 = pairing + SECURE active (CMake option INKVAULT_SECURE_LINK, default on).
 * Off: the plain link without pairing. */
#ifndef INKVAULT_SECURE_LINK
#define INKVAULT_SECURE_LINK 0
#endif
#ifndef INKVAULT_FLOW_GRANT
#define INKVAULT_FLOW_GRANT 0
#endif
#ifndef INKVAULT_NEW_PASSWORD
#define INKVAULT_NEW_PASSWORD 0
#endif
#ifndef INKVAULT_AUDIT
#define INKVAULT_AUDIT 0
#endif
#include "link_vault.h"
#include "sandbox.h"
#include "vault.h"
#include "version.h"
#include "main.h"
#include "rtc_clock.h"
#include "usb.h"
#include "ui.h"
#include "secret_ram.h"

#define HDR_LEN      4u                                   /* cmd, seq, len16 */
#define FRAME_MAX    (HDR_LEN + LINK_MAX_PAYLOAD + 2u)    /* request: + CRC */
#define RESP_MAX     (FRAME_MAX + 1u)                     /* response: + status byte */
#define ENC_MAX      (COBS_MAX_ENCODED(FRAME_MAX))


static uint8_t rx_enc[ENC_MAX] SECRET_RAM_APP;          /* plain frames may carry passwords */
static uint32_t rx_len;
static bool rx_overflow;
static uint8_t frame[FRAME_MAX] SECRET_RAM_APP;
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

static uint16_t get_info(uint8_t *d)
{
  const uint32_t *uid = (const uint32_t *)UID_BASE;
  uint16_t flags = 0;
  if (rtc_clock_is_set()) flags |= 1u << 0;
  if (vault_state() != VAULT_NONE) flags |= 1u << 1;
  if (vault_state() == VAULT_UNLOCKED) flags |= 1u << 2;
  if (link_vault_session()) flags |= 1u << 5;
  if (link_fill_active()) flags |= 1u << 6;
#if INKVAULT_SECURE_LINK
  if (link_secure_paired()) flags |= 1u << 7;
  if (link_secure_required()) flags |= 1u << 8;     /* plain FILL / vault refused after a pairing */
#endif
  /* capabilities of this build, for the host: bits 9..12 */
  if (INKVAULT_SECURE_LINK) flags |= 1u << 9;     /* pairing + SECURE */
  if (INKVAULT_FLOW_GRANT) flags |= 1u << 10;     /* flow grant: FILL_STEP / flow bytes */
  if (INKVAULT_NEW_PASSWORD) flags |= 1u << 11;   /* change password: new_password */
  if (INKVAULT_AUDIT) flags |= 1u << 12;          /* audit log: AUDIT_READ */
#if defined(INKVAULT_DEV_COMMANDS) && INKVAULT_DEV_COMMANDS
  /* bit 13 "pin_off" (warning banner in the desktop app): development build — the UART console can unlock the vault and
   * emulate buttons, so the PIN is not only entered on the device. Never set in the demo build. */
  flags |= 1u << 13;
#endif
  flags |= 1u << 14;                                 /* entry expiry (tag 13, FILL_OK exp_days) */
  flags |= 1u << 15;                                 /* host status: HOST_STATUS 0x29 */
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
#if INKVAULT_DEMO_BUILD
  static const char name[] = "InkVault demo";
#else
  static const char name[] = "InkVault test firmware";
#endif
  memcpy(&d[n], name, sizeof(name) - 1u);
  n += sizeof(name) - 1u;
  return (uint16_t)n;
}

#if INKVAULT_SECURE_LINK
/* Once a computer was paired since boot, everything except these plain commands
 * must come inside SECURE; POLL / CANCEL plain only for a pairing in progress. */
static bool plain_allowed(uint8_t cmd)
{
  switch (cmd) {
    case LINK_CMD_PING: case LINK_CMD_GET_INFO: case LINK_CMD_GET_TIME: case LINK_CMD_LOCK:
    case LINK_CMD_PAIR_COMMIT: case LINK_CMD_PAIR_REVEAL: case LINK_CMD_PAIR_RESUME: case LINK_CMD_SETTINGS_GET:
    case LINK_CMD_HOST_STATUS:                           /* numbers and fixed codes only */
    case LINK_CMD_DEVICE_PROOF:                          /* public key + a signature, before the PIN */
      return true;
    case LINK_CMD_POLL:
      return link_secure_pairing() || link_secure_pair_poll_due();   /* the pairing's own outcome */
    case LINK_CMD_CANCEL:
      return link_secure_pairing();
    default:
      return false;
  }
}
#endif

/* Host status: link_vault.c has the real one; this weak fallback keeps builds without it (the fuzz
 * harness stubs link_vault) linking: the command is then unknown. */
__attribute__((weak)) uint8_t link_vault_host_status(const uint8_t *p, uint16_t len)
{
  (void)p; (void)len;
  return LINK_ERR_UNKNOWN;
}

__attribute__((weak)) uint8_t link_vault_host_page(const uint8_t *p, uint16_t len, bool secure)
{
  (void)p; (void)len; (void)secure;
  return LINK_ERR_UNKNOWN;
}

static bool in_secure;             /* the request being executed came inside SECURE */

/* One request -> status + response data (out, at most max bytes). Used for plain
 * requests and for the inner request of a SECURE frame. */
static uint8_t last_cmd;           /* innermost command of the frame being handled (timing) */

static uint8_t execute(uint8_t cmd, const uint8_t *p, uint16_t plen, uint8_t *out, uint16_t *olen, uint16_t max)
{
  uint8_t st = LINK_OK;
  last_cmd = cmd;
  *olen = 0;
  switch (cmd) {
    case LINK_CMD_PING:
      if (plen > max) return LINK_ERR_LENGTH;
      memcpy(out, p, plen);
      *olen = plen;
      return LINK_OK;
    case LINK_CMD_GET_INFO:
      *olen = get_info(out);
      return LINK_OK;
    case LINK_CMD_GET_TIME: {
      uint32_t t = 0;
      uint16_t ms = 0;
      out[0] = rtc_clock_get_unix(&t, &ms) ? 1u : 0u;
      put32(&out[1], t);
      put16(&out[5], ms);
      *olen = 7;
      return LINK_OK;
    }
    case LINK_CMD_SET_TIME:
      /* large changes of a set clock need a confirmation (TOTP depends on it) */
      if (plen != 4u) return LINK_ERR_LENGTH;
      if (get32(p) < 946684800uL || get32(p) > 4102444799uL) return LINK_ERR_VALUE;
      if (!link_vault_time_check(get32(p), &st)) return st;
      return rtc_clock_set_app(get32(p)) ? LINK_OK : LINK_ERR_DENIED;   /* the kernel applies the same rule */
    case LINK_CMD_ENTER_DFU:
#if INKVAULT_DFU_ENTRY
      /* The owner confirms "UPDATE FIRMWARE?" on the device (hold B4), then the
       * device reboots into the ROM USB DFU bootloader (link_poll). */
      if (!boot_dfu_possible()) return LINK_ERR_DENIED;
      link_fill_release_poll();
      return link_vault_dfu_ask();
#else
      return LINK_ERR_DENIED;
#endif
#if INKVAULT_SECURE_LINK
    case LINK_CMD_PAIR_COMMIT: {
      link_fill_release_poll();
      uint8_t st = link_secure_commit(p, plen, out, olen);
      if (!link_secure_pairing()) link_vault_pair_cancel();   /* a new commit ends a waiting pairing */
      return st;
    }
    case LINK_CMD_PAIR_REVEAL: {
      link_fill_release_poll();                          /* its POLL goes to link_vault */
      char sas[LINK_SECURE_SAS_LEN];
      uint8_t st = link_secure_reveal(p, plen, sas);
      if (st == LINK_PENDING) {
        st = link_vault_pair_ask(sas);                   /* "pair" screen with the SAS */
        if (st != LINK_PENDING) link_secure_pair_abort();
      }
      return st;
    }
    case LINK_CMD_PAIR_RESUME:
      return link_secure_resume(p, plen, out, olen);
    case LINK_CMD_SECURE:
      return LINK_ERR_UNKNOWN;                           /* never nested */
#endif
    case LINK_CMD_HOST_STATUS:                           /* host status: never touches a fill's POLL */
      return link_vault_host_status(p, plen);
    case LINK_CMD_HOST_PAGE:                             /* the computer's words: only inside SECURE */
      return link_vault_host_page(p, plen, in_secure);
    case LINK_CMD_DEVICE_PROOF: {                        /* works locked: the computer checks the device first */
      /* challenge (32 bytes): pub || r || s, as since v7. challenge || 0x01 (v10): the public fingerprint shown on
       * the device follows. Only on request, so an older app that expects exactly 129 bytes keeps working. */
      bool want_fp = plen == DEVPROOF_CHALLENGE + 1u && p[DEVPROOF_CHALLENGE] == 0x01u;
      if (plen != DEVPROOF_CHALLENGE && !want_fp) return LINK_ERR_LENGTH;
      if (max < DEVPROOF_ANSWER + (want_fp ? DEVFP_LEN : 0u)) return LINK_ERR_LENGTH;
      if (!devproof_answer(p, out)) return LINK_ERR_DEVICE;
      *olen = DEVPROOF_ANSWER;
      if (want_fp) {
        if (!devfp_get(&out[DEVPROOF_ANSWER])) return LINK_ERR_DEVICE;
        *olen = DEVPROOF_ANSWER + DEVFP_LEN;
      }
      return LINK_OK;
    }
    default:
#if INKVAULT_SECURE_LINK
      link_vault_set_out_max(max);
#else
      (void)max;
#endif
      if ((cmd == LINK_CMD_POLL && link_fill_owns_poll()) ||
          (cmd >= LINK_CMD_FILL_BEGIN && cmd <= LINK_CMD_FILL_END) || cmd == LINK_CMD_FILL_CONTINUE ||
          cmd == LINK_CMD_FILL_STEP) {
        st = link_fill_cmd(cmd, p, plen, out, olen);
      } else {
        if (cmd != LINK_CMD_POLL) link_fill_release_poll();   /* its outcome replaces the fill's */
        st = link_vault_cmd(cmd, p, plen, out, olen);
        if (cmd == LINK_CMD_CANCEL) link_fill_cancel();
      }
#if INKVAULT_SECURE_LINK
      link_vault_set_out_max(0);
#endif
      return st;
  }
}

static void dispatch(const uint8_t *f, uint16_t plen)
{
  static uint8_t out[LINK_MAX_PAYLOAD];
  uint8_t cmd = f[0], seq = f[1];
  const uint8_t *p = &f[HDR_LEN];
  uint8_t rcmd = (uint8_t)(cmd | 0x80u);
  uint16_t olen = 0;

#if INKVAULT_SECURE_LINK
  static uint8_t inner[LINK_MAX_PAYLOAD] SECRET_RAM_APP, sealed[LINK_MAX_PAYLOAD] SECRET_RAM_APP;
  if (cmd == LINK_CMD_SECURE) {
    uint8_t icmd = 0;
    uint16_t ilen = 0, slen = 0;
    uint32_t ctr = 0;
    uint8_t st = link_secure_open(seq, p, plen, &icmd, inner, &ilen, &ctr);
    if (st != LINK_OK) {
      respond(rcmd, seq, st, NULL, 0);
      return;
    }
    /* inner response: status + data, sealed into counter + ciphertext + tag */
    uint16_t max = (uint16_t)(LINK_MAX_PAYLOAD - LINK_SECURE_OVERHEAD);
    if (icmd != LINK_CMD_HOST_STATUS && icmd != LINK_CMD_HOST_PAGE) power_note_activity();   /* status is not activity */
    in_secure = true;
    st = (icmd == LINK_CMD_PAIR_COMMIT || icmd == LINK_CMD_PAIR_REVEAL || icmd == LINK_CMD_PAIR_RESUME) ? LINK_ERR_UNKNOWN
                                                                         : execute(icmd, inner, ilen, out, &olen, max);
    in_secure = false;
    if (olen > max) { olen = 0; st = LINK_ERR_LENGTH; }
    if (link_secure_seal(seq, ctr, st, out, olen, sealed, &slen)) {
      respond(rcmd, seq, LINK_OK, sealed, slen);
    } else {
      respond(rcmd, seq, LINK_ERR_DEVICE, NULL, 0);
    }
    crypto_wipe(inner, sizeof(inner));
    crypto_wipe(out, sizeof(out));
    crypto_wipe(sealed, sizeof(sealed));
    return;
  }
  if (link_secure_required() && !plain_allowed(cmd)) {
    respond(rcmd, seq, LINK_ERR_NOT_PAIRED, NULL, 0);   /* status 17: use the encrypted link */
    return;
  }
#endif
  uint8_t st = execute(cmd, p, plen, out, &olen, LINK_MAX_PAYLOAD);
#if INKVAULT_SECURE_LINK
  if (cmd == LINK_CMD_POLL && link_secure_pair_poll_due()) link_secure_pair_poll_done();   /* once */
#endif
  respond(rcmd, seq, st, out, olen);
  crypto_wipe(out, sizeof(out));
}

/* Frame decoding runs in the unprivileged sandbox (sandbox.h): it is the first code that
 * touches bytes from the computer, and there it can reach nothing but its own buffers. */
typedef struct {
  uint32_t in_len;
  uint8_t in[ENC_MAX];
  uint8_t out[FRAME_MAX];
} decode_io_t;
_Static_assert(sizeof(decode_io_t) <= SANDBOX_DATA_SIZE, "decode buffers fit the sandbox");

#define DECODE_BAD      0x80000000u     /* | decoded length, or DECODE_NOFRAME */
#define DECODE_NOFRAME  0x0000FFFFu

/* Unprivileged: COBS decode, length and CRC check. Result: decoded length, or DECODE_BAD |
 * (length if the header is readable, else DECODE_NOFRAME). */
static uint32_t decode_frame(void *arg)
{
  decode_io_t *io = (decode_io_t *)arg;
  size_t n = cobs_decode_max(io->in, io->in_len > ENC_MAX ? ENC_MAX : io->in_len, io->out, FRAME_MAX);
  if (n == (size_t)-1 || n < HDR_LEN + 2u || n > FRAME_MAX) return DECODE_BAD | DECODE_NOFRAME;
  uint16_t plen = (uint16_t)(io->out[2] | (io->out[3] << 8));
  uint16_t crc = (uint16_t)(io->out[n - 2u] | (io->out[n - 1u] << 8));
  if ((size_t)HDR_LEN + plen + 2u != n || crc16_ccitt(io->out, n - 2u) != crc || (io->out[0] & 0x80u)) {
    return DECODE_BAD | (uint32_t)n;
  }
  return (uint32_t)n;
}

static void handle_frame(void)
{
  decode_io_t *io = (decode_io_t *)sandbox_data();
  io->in_len = rx_len;
  memcpy(io->in, rx_enc, rx_len > ENC_MAX ? ENC_MAX : rx_len);
  uint32_t r = sandbox_call(decode_frame, io);
  uint32_t n = r & ~DECODE_BAD;
  if (n > FRAME_MAX && n != DECODE_NOFRAME) r = DECODE_BAD | DECODE_NOFRAME;   /* never trust the result */
  if ((r & DECODE_BAD) == 0u) memcpy(frame, io->out, n);
  uint8_t seq = (r & DECODE_BAD) && n != DECODE_NOFRAME ? io->out[1] : 0u;
  crypto_wipe(io, sizeof(*io));                    /* plain frames may carry secrets */
  if (r & DECODE_BAD) {
    stats.frames_bad++;
    respond(LINK_RSP_BAD_FRAME, seq, LINK_ERR_FRAME, NULL, 0);
    return;
  }
  uint16_t plen = (uint16_t)(frame[2] | (frame[3] << 8));
  if ((size_t)HDR_LEN + plen + 2u != n) {          /* checked again outside the sandbox */
    stats.frames_bad++;
    respond(LINK_RSP_BAD_FRAME, frame[1], LINK_ERR_FRAME, NULL, 0);
    return;
  }
  stats.frames_ok++;
  /* a host status packet is not activity; a SECURE frame counts by its inner command (dispatch) */
  if (frame[0] != LINK_CMD_HOST_STATUS && frame[0] != LINK_CMD_SECURE) power_note_activity();
  last_cmd = frame[0];
  uint32_t t0 = HAL_GetTick();
  dispatch(frame, plen);
  crypto_wipe(frame, n);
  uint32_t dt = HAL_GetTick() - t0;
  if (dt > stats.slowest_ms) {
    stats.slowest_ms = dt;
    stats.slowest_cmd = last_cmd;
  }
}

static void link_housekeeping(void);
static void link_read_frames(void);

void link_poll(void)
{
  /* Housekeeping (status bar, fill and pairing state, DFU request) once per millisecond: each
   * step is a kernel call, and the loop passes ~10 times per millisecond. Frames are read below
   * on every pass. */
  static uint32_t last_ms;
  uint32_t now_ms = HAL_GetTick();
  if (now_ms != last_ms) {
    last_ms = now_ms;
    link_housekeeping();
  }
  link_read_frames();
}

static void link_housekeeping(void)
{
#if INKVAULT_SECURE_LINK
  ui_set_agent(usb_cdc_connected(USB_CDC_LINK) ? (link_secure_paired() ? 2u : 1u) : 0u);   /* status bar: plain / encrypted link */
#else
  ui_set_agent(usb_cdc_connected(USB_CDC_LINK) ? 1u : 0u);                                  /* status bar: host connected */
#endif
  link_vault_poll();
  link_fill_poll();
#if INKVAULT_SECURE_LINK
  /* The owner's answer to a pairing goes to the kernel; a pairing the kernel ended
   * (lock, port closed, new commit) is withdrawn from the screen here. */
  uint8_t owner = LINK_PAIR_WAIT;
  if (link_secure_pairing()) {
    owner = link_vault_take_pair() ? LINK_PAIR_YES : !link_vault_waiting() ? LINK_PAIR_NO : LINK_PAIR_WAIT;
  }
  link_secure_poll(usb_is_configured() && usb_cdc_connected(USB_CDC_LINK), owner);
  if (!link_secure_pairing()) link_vault_pair_cancel();
#endif
  if (link_vault_take_dfu()) {                           /* allowed on the device: reboot after the POLL answer */
    dfu_at_ms = HAL_GetTick() + 300u;
    if (dfu_at_ms == 0u) dfu_at_ms = 1u;
  }
  if (dfu_at_ms != 0u && (int32_t)(HAL_GetTick() - dfu_at_ms) >= 0) {
    boot_enter_dfu();
    dfu_at_ms = 0;   /* only reached if not possible */
  }
}

static void link_read_frames(void)
{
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
        crypto_wipe(rx_enc, rx_len);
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
