/* FIDO2 security key: CTAPHID over USB HID + the owner's confirmation, see fido_hid.h. */
#include "fido_hid.h"

#include <stdio.h>
#include <string.h>

#include "audit.h"
#include "console.h"
#include "fido_auth.h"
#include "kconfirm.h"
#include "main.h"
#include "ui.h"
#include "usb_desc.h"
#include "vault.h"

_Static_assert((USB_EP_FIDO_OUT & 0x7Fu) == (USB_EP_FIDO_IN & 0x7Fu), "FIDO OUT/IN share one endpoint register");
_Static_assert((USB_EP_FIDO_OUT & 0x7Fu) < USB_MAX_EP, "FIDO endpoint number");
_Static_assert((USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_KBD_IN & 0x7Fu) &&
               (USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_CDC_NOTIFY & 0x7Fu) &&
               (USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_CDC_OUT & 0x7Fu) &&
               (USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_MSC_OUT & 0x7Fu), "FIDO endpoint collides");
#if INKVAULT_USB_CONSOLE
_Static_assert((USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_CON_NOTIFY & 0x7Fu) &&
               (USB_EP_FIDO_OUT & 0x7Fu) != (USB_EP_CON_OUT & 0x7Fu), "FIDO endpoint collides with the console");
#endif

/* CTAPHID */
#define HID_PING       0x81u
#define HID_MSG        0x83u
#define HID_LOCK       0x84u
#define HID_INIT       0x86u
#define HID_WINK       0x88u
#define HID_CBOR       0x90u
#define HID_CANCEL     0x91u
#define HID_KEEPALIVE  0xBBu
#define HID_ERROR      0xBFu

#define ERR_INVALID_CMD     0x01u
#define ERR_INVALID_LEN     0x03u
#define ERR_INVALID_SEQ     0x04u
#define ERR_MSG_TIMEOUT     0x05u
#define ERR_CHANNEL_BUSY    0x06u
#define ERR_INVALID_CHANNEL 0x0Bu

#define KEEPALIVE_UPNEEDED  2u
#define CAP_WINK            0x01u
#define CAP_CBOR            0x04u
#define CAP_NMSG            0x08u            /* no CTAP1 / U2F messages */

#define BROADCAST    0xFFFFFFFFu
#define MSG_TIMEOUT_MS   500u
#define KEEPALIVE_MS     100u
#define CONFIRM_MS       30000u              /* browsers give up after about 30 s as well */

static const uint8_t report_desc[FIDO_REPORT_DESC_LEN] = {
  0x06, 0xD0, 0xF1,       /* Usage Page (FIDO Alliance) */
  0x09, 0x01,             /* Usage (CTAPHID) */
  0xA1, 0x01,             /* Collection (Application) */
  0x09, 0x20,             /*   Usage (Input Report Data) */
  0x15, 0x00,             /*   Logical Minimum (0) */
  0x26, 0xFF, 0x00,       /*   Logical Maximum (255) */
  0x75, 0x08,             /*   Report Size (8) */
  0x95, 0x40,             /*   Report Count (64) */
  0x81, 0x02,             /*   Input (Data, Var, Abs) */
  0x09, 0x21,             /*   Usage (Output Report Data) */
  0x15, 0x00,
  0x26, 0xFF, 0x00,
  0x75, 0x08,
  0x95, 0x40,
  0x91, 0x02,             /*   Output (Data, Var, Abs) */
  0xC0,                   /* End Collection */
};
static const uint8_t hid_desc[9] = { 9, 0x21, 0x11, 0x01, 0x00, 1, 0x22, FIDO_REPORT_DESC_LEN, 0 };

/* USB side (class callbacks run in the main loop, usb_service) */
static uint8_t rx_pkt[USB_FIDO_EP_SIZE];
static uint8_t tx_pkt[USB_FIDO_EP_SIZE];
static volatile bool rx_ready, tx_busy, configured, usb_reset;

/* one message in, one message out */
static uint8_t msg[FIDO_MSG_MAX];
static uint8_t rsp[FIDO_MSG_MAX];
static struct {
  bool on;
  uint32_t cid;
  uint8_t cmd, seq;
  uint16_t len, got;
  uint32_t t;
} in;
static struct {
  bool on, first;
  uint32_t cid;
  uint8_t cmd, seq;
  const uint8_t *data;
  uint16_t len, off;
} out;
static struct {
  bool on, asked;
  uint32_t cid, t0, t_keep;
  fido_pending_t p;
} pend;
static uint32_t next_cid = 1;
/* The last requests (command byte, option bits, answer status): `fido` prints them, nothing secret. */
#define TRACE_N 8u
static struct { uint8_t cmd, status; uint16_t len; uint32_t t; } trace[TRACE_N];
static uint8_t trace_at;

static void trace_add(uint8_t cmd, uint16_t len, uint8_t status)
{
  trace[trace_at % TRACE_N].cmd = cmd;
  trace[trace_at % TRACE_N].len = len;
  trace[trace_at % TRACE_N].status = status;
  trace[trace_at % TRACE_N].t = HAL_GetTick();
  trace_at++;
}
static struct {
  uint32_t msgs, made, logins, refused, timeouts, cancels, errors;
} cnt;

/* ------------------------------------------------------------------ */
/* USB class                                                           */

static void arm_rx(void)
{
  rx_ready = false;
  (void)usb_ep_receive(USB_EP_FIDO_OUT, rx_pkt, sizeof(rx_pkt));
}

static void fido_configure(bool on)
{
  configured = on;
  tx_busy = false;
  if (!on) {
    usb_reset = true;
    return;
  }
  (void)usb_ep_open(USB_EP_FIDO_OUT, USB_FIDO_EP_SIZE, USB_EP_TYPE_INTR);
  (void)usb_ep_open(USB_EP_FIDO_IN, USB_FIDO_EP_SIZE, USB_EP_TYPE_INTR);
  arm_rx();
}

static usb_ctrl_t fido_control(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  if (USB_REQ_TYPE(s) == USB_REQ_TYPE_STANDARD && s->bRequest == USB_REQ_GET_DESCRIPTOR) {
    uint8_t type = (uint8_t)(s->wValue >> 8);
    if (type == 0x22u) { *buf = report_desc; *len = sizeof(report_desc); return USB_CTRL_DATA_IN; }
    if (type == 0x21u) { *buf = hid_desc; *len = sizeof(hid_desc); return USB_CTRL_DATA_IN; }
    return USB_CTRL_STALL;
  }
  if (USB_REQ_TYPE(s) == USB_REQ_TYPE_CLASS && s->bRequest == 0x0Au) return USB_CTRL_ACK;   /* SET_IDLE */
  return USB_CTRL_STALL;
}

static void fido_out_done(uint8_t ep, uint16_t len)
{
  (void)ep;
  if (len == sizeof(rx_pkt)) rx_ready = true;                 /* reports are always 64 bytes */
  else arm_rx();
}

static void fido_in_done(uint8_t ep)
{
  (void)ep;
  tx_busy = false;
}

const usb_class_t usb_fido_class = {
  .name = "fido",
  .if_first = USB_IF_FIDO,
  .if_count = 1,
  .configure = fido_configure,
  .control = fido_control,
  .control_out = NULL,
  .ep_in_done = fido_in_done,
  .ep_out_done = fido_out_done,
};

/* ------------------------------------------------------------------ */
/* CTAPHID framing                                                     */

static uint32_t get_cid(const uint8_t *p)
{
  return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void put_cid(uint8_t *p, uint32_t cid)
{
  p[0] = (uint8_t)(cid >> 24); p[1] = (uint8_t)(cid >> 16); p[2] = (uint8_t)(cid >> 8); p[3] = (uint8_t)cid;
}

/* Queue one response message (data stays valid until sent: rsp, msg or a static). */
static void reply(uint32_t cid, uint8_t cmd, const uint8_t *data, uint16_t len)
{
  out.on = true;
  out.cid = cid;
  out.cmd = cmd;
  out.data = data;
  out.len = len;
  out.off = 0;
  out.seq = 0;
  out.first = true;
}

static void error(uint32_t cid, uint8_t code)
{
  static uint8_t e;
  e = code;
  cnt.errors++;
  reply(cid, HID_ERROR, &e, 1);
}

static void send_next(void)
{
  if (!out.on || tx_busy || !configured) return;
  memset(tx_pkt, 0, sizeof(tx_pkt));
  put_cid(tx_pkt, out.cid);
  uint16_t at;
  if (out.first) {                                    /* initialization packet */
    tx_pkt[4] = out.cmd;
    tx_pkt[5] = (uint8_t)(out.len >> 8);
    tx_pkt[6] = (uint8_t)out.len;
    at = 7;
    out.first = false;
  } else {                                            /* continuation packet, seq 0..127 */
    tx_pkt[4] = (uint8_t)(out.seq++ & 0x7Fu);
    at = 5;
  }
  uint16_t room = (uint16_t)(sizeof(tx_pkt) - at), left = (uint16_t)(out.len - out.off);
  uint16_t k = left < room ? left : room;
  memcpy(tx_pkt + at, out.data + out.off, k);
  out.off = (uint16_t)(out.off + k);
  if (out.off >= out.len) out.on = false;
  tx_busy = true;
  if (!usb_ep_transmit(USB_EP_FIDO_IN, tx_pkt, sizeof(tx_pkt))) tx_busy = false;
}

static void keepalive(void)
{
  static uint8_t st = KEEPALIVE_UPNEEDED;
  if (out.on || tx_busy) return;
  reply(pend.cid, HID_KEEPALIVE, &st, 1);
}

/* ------------------------------------------------------------------ */
/* the owner's confirmation                                            */

static void screen_lines(const fido_pending_t *p, char *head, size_t hn, char l[5][21])
{
  for (int i = 0; i < 5; i++) l[i][0] = '\0';
  switch (p->op) {
    case FIDO_OP_MAKE:
      snprintf(head, hn, "%s", p->resident ? "NEW PASSKEY?" : "REGISTER KEY?");
      snprintf(l[0], 21, "site:");
      snprintf(l[1], 21, "%.20s", p->rp);
      snprintf(l[2], 21, "user:");
      snprintf(l[3], 21, "%.20s", p->user[0] ? p->user : "(none given)");
      snprintf(l[4], 21, "%s", p->resident ? "saved in the vault" : "security key login");
      break;
    case FIDO_OP_GET:
      snprintf(head, hn, "SIGN IN?");
      snprintf(l[0], 21, "site:");
      snprintf(l[1], 21, "%.20s", p->rp);
      snprintf(l[2], 21, "as:");
      if (p->count > 1u) snprintf(l[3], 21, "%u passkeys", (unsigned)p->count);
      else snprintf(l[3], 21, "%.20s", p->user[0] ? p->user : "(the site's key)");
      snprintf(l[4], 21, "%s", p->count > 1u ? "pick on the computer" : "with passkey");
      break;
    case FIDO_OP_EXCLUDED:
      snprintf(head, hn, "KNOWN KEY");
      snprintf(l[0], 21, "%.20s", p->rp);
      snprintf(l[1], 21, "already has this");
      snprintf(l[2], 21, "security key");
      snprintf(l[3], 21, "hold B4: tell it so");
      break;
    default:
      snprintf(head, hn, "SECURITY KEY?");
      snprintf(l[0], 21, "a program wants to");
      snprintf(l[1], 21, "use this device as");
      snprintf(l[2], 21, "its security key");
      snprintf(l[3], 21, "(select it)");
      break;
  }
}

static const char *op_name(uint8_t op)
{
  return op == FIDO_OP_MAKE ? "new key" : op == FIDO_OP_GET ? "sign in" : op == FIDO_OP_EXCLUDED ? "known key"
                                                                                                   : "select";
}

static void log_op(uint8_t result, const char *what)
{
  char note[AUDIT_NOTE_MAX + 1u];
  snprintf(note, sizeof(note), "FIDO %s %s", op_name(pend.p.op), what);
  audit_add(result, 0, 0, pend.p.rp[0] ? pend.p.rp : "security key", pend.p.resident ? "passkey" : "security key",
            NULL, 0, 0, 0, note);
}

static void close_screen(bool allowed, const char *why)
{
  if (!pend.asked) return;
  pend.asked = false;
  if (!allowed) kconfirm_cancel();
  ui_link_done(allowed ? (pend.p.op == FIDO_OP_MAKE ? "key saved" : pend.p.op == FIDO_OP_GET ? "signed in" : "done")
                       : why, NULL, false);
}

static void finish(bool allowed, const char *why)
{
  uint16_t n = 0;
  if (!pend.on) return;
  fido_resume(allowed, rsp, &n);
  bool ok = n > 0u && rsp[0] == CTAP2_OK;
  if (pend.p.op == FIDO_OP_MAKE || pend.p.op == FIDO_OP_GET) {
    log_op(ok ? AUDIT_TYPED : why && strcmp(why, "timed out") == 0 ? AUDIT_TIMEOUT : AUDIT_REFUSED,
           ok ? "allowed" : why ? why : "refused");
  }
  if (ok && pend.p.op == FIDO_OP_MAKE) cnt.made++;
  if (ok && pend.p.op == FIDO_OP_GET) cnt.logins++;
  if (!allowed) cnt.refused++;
  pend.on = false;
  close_screen(allowed && (ok || pend.p.op == FIDO_OP_EXCLUDED), why ? why : allowed ? "failed" : "refused");
  trace_add(0xF0u | pend.p.op, n, n ? rsp[0] : 0xFEu);   /* 0xF<op>: the answer after the owner */
  reply(pend.cid, HID_CBOR, rsp, n);
}

static void start_pending(uint32_t cid)
{
  char head[20], l[5][21];
  const char *lines[5];
  pend.on = true;
  pend.cid = cid;
  pend.t0 = pend.t_keep = HAL_GetTick();
  (void)fido_pending(&pend.p);
  screen_lines(&pend.p, head, sizeof(head), l);
  for (int i = 0; i < 5; i++) lines[i] = l[i];
  pend.asked = ui_link_ask(head, lines);              /* one confirmation screen at a time */
  if (pend.asked) kconfirm_arm(KC_OP_FIDO, pend.p.seq);
  else finish(false, "device busy");
}

static void cancel_pending(const char *why, bool answer)
{
  uint8_t op = pend.p.op;
  if (!pend.on) return;
  fido_cancel();
  cnt.cancels++;
  if (op == FIDO_OP_MAKE || op == FIDO_OP_GET) log_op(AUDIT_REFUSED, why);
  pend.on = false;
  close_screen(false, why);
  if (answer) {
    rsp[0] = CTAP2_ERR_KEEPALIVE_CANCEL;
    reply(pend.cid, HID_CBOR, rsp, 1);
  }
}

/* ------------------------------------------------------------------ */
/* messages                                                            */

static void dispatch(uint32_t cid, uint8_t cmd, uint16_t len)
{
  cnt.msgs++;
  switch (cmd) {
    case HID_PING:
      reply(cid, HID_PING, msg, len);
      break;
    case HID_WINK:
    case HID_LOCK:
      reply(cid, cmd, msg, 0);
      break;
    case HID_CBOR: {
      uint16_t n = 0;
      if (len == 0u) {
        error(cid, ERR_INVALID_LEN);
        break;
      }
      if (fido_request(msg, len, rsp, &n) == FIDO_PENDING) {
        trace_add(msg[0], len, 0xFFu);                /* 0xFF: waits for the owner */
        start_pending(cid);
      } else {
        trace_add(msg[0], len, n ? rsp[0] : 0xFEu);
        reply(cid, HID_CBOR, rsp, n);
      }
      break;
    }
    default:                                          /* MSG (CTAP1 / U2F) and the rest */
      error(cid, ERR_INVALID_CMD);
      break;
  }
}

static void init_cmd(uint32_t cid, const uint8_t *nonce, uint16_t len)
{
  static uint8_t r[17];
  if (len != 8u) {
    error(cid, ERR_INVALID_LEN);
    return;
  }
  if (in.on && in.cid == cid) in.on = false;          /* resync on that channel */
  if (pend.on && pend.cid == cid) cancel_pending("cancelled", false);
  memcpy(r, nonce, 8);
  uint32_t nc = cid;
  if (cid == BROADCAST) {
    nc = next_cid++;
    if (next_cid == BROADCAST || next_cid == 0u) next_cid = 1;
  }
  put_cid(r + 8, nc);
  r[12] = 2;                                          /* CTAPHID protocol version */
  r[13] = 1; r[14] = 5; r[15] = 0;                    /* device version */
  r[16] = CAP_WINK | CAP_CBOR | CAP_NMSG;
  reply(cid, HID_INIT, r, sizeof(r));
}

static void packet(const uint8_t *p)
{
  uint32_t cid = get_cid(p);
  if (p[4] & 0x80u) {                                 /* initialization packet */
    uint8_t cmd = p[4];
    uint16_t bcnt = (uint16_t)(p[5] << 8 | p[6]);
    if (cid == 0u) { error(cid, ERR_INVALID_CHANNEL); return; }
    if (cmd == HID_INIT) { init_cmd(cid, p + 7, bcnt); return; }
    if (cid == BROADCAST) { error(cid, ERR_INVALID_CHANNEL); return; }
    if (cmd == HID_CANCEL) {
      if (pend.on && pend.cid == cid) cancel_pending("cancelled", true);
      return;                                         /* CANCEL itself gets no answer */
    }
    if (in.on && in.cid != cid) { error(cid, ERR_CHANNEL_BUSY); return; }
    if (in.on) { in.on = false; error(cid, ERR_INVALID_SEQ); return; }
    if (pend.on) { error(cid, ERR_CHANNEL_BUSY); return; }
    if (bcnt > sizeof(msg)) { error(cid, ERR_INVALID_LEN); return; }
    in.cid = cid;
    in.cmd = cmd;
    in.len = bcnt;
    in.got = bcnt < 57u ? bcnt : 57u;
    in.seq = 0;
    in.t = HAL_GetTick();
    memcpy(msg, p + 7, in.got);
    if (in.got < in.len) in.on = true;
    else dispatch(cid, cmd, bcnt);
    return;
  }
  if (!in.on || cid != in.cid) return;                /* stray continuation: ignored */
  if (p[4] != in.seq) { in.on = false; error(cid, ERR_INVALID_SEQ); return; }
  in.seq++;
  uint16_t k = (uint16_t)(in.len - in.got) < 59u ? (uint16_t)(in.len - in.got) : 59u;
  memcpy(msg + in.got, p + 5, k);
  in.got = (uint16_t)(in.got + k);
  in.t = HAL_GetTick();
  if (in.got >= in.len) {
    in.on = false;
    dispatch(cid, in.cmd, in.len);
  }
}

/* ------------------------------------------------------------------ */
/* main loop                                                           */

void fido_hid_poll(void)
{
  uint32_t now = HAL_GetTick();
  if (usb_reset) {
    usb_reset = false;
    in.on = false;
    out.on = false;
    cancel_pending("cancelled", false);
  }
  send_next();
  if (in.on && now - in.t > MSG_TIMEOUT_MS && !out.on) {
    in.on = false;
    error(in.cid, ERR_MSG_TIMEOUT);
  }
  if (rx_ready && !out.on) {                          /* one answer at a time; the host waits for it */
    uint8_t p[USB_FIDO_EP_SIZE];
    memcpy(p, rx_pkt, sizeof(p));
    arm_rx();
    packet(p);
  }
  if (!pend.on) return;
  now = HAL_GetTick();                                /* a request may have started the wait just now */
  if (pend.p.op != FIDO_OP_SELECT && pend.p.op != FIDO_OP_PROBE && vault_state() != VAULT_UNLOCKED) {
    finish(false, "vault locked");
    return;
  }
  if (now - pend.t0 > CONFIRM_MS) {
    cnt.timeouts++;
    cancel_pending("timed out", false);
    rsp[0] = CTAP2_ERR_USER_ACTION_TIMEOUT;
    reply(pend.cid, HID_CBOR, rsp, 1);
    return;
  }
  int a = ui_link_answer();
  if (a > 0) finish(true, NULL);
  else if (a < 0) finish(false, NULL);
  else if (now - pend.t_keep >= KEEPALIVE_MS) {
    pend.t_keep = now;
    keepalive();
  }
}

void fido_cmd(int argc, char **argv)
{
  (void)argc; (void)argv;
  console_printf("fido: USB %s, passkeys %u, %s\n", configured ? "configured" : "not configured",
                 (unsigned)fido_passkeys(), pend.on ? "waiting for the owner" : "idle");
  console_printf("fido: %lu messages, %lu keys made, %lu sign-ins, %lu refused, %lu timed out, %lu cancelled, "
                 "%lu errors\n", (unsigned long)cnt.msgs, (unsigned long)cnt.made, (unsigned long)cnt.logins,
                 (unsigned long)cnt.refused, (unsigned long)cnt.timeouts, (unsigned long)cnt.cancels,
                 (unsigned long)cnt.errors);
  uint32_t now = HAL_GetTick();
  for (uint8_t i = 0; i < TRACE_N; i++) {
    uint8_t k = (uint8_t)(trace_at - TRACE_N + i);
    if ((uint8_t)(trace_at - k) > trace_at || trace[k % TRACE_N].t == 0u) continue;
    console_printf("fido: %5lu s ago  cmd %02X  %4u B  -> %02X\n", (unsigned long)((now - trace[k % TRACE_N].t) / 1000u),
                   trace[k % TRACE_N].cmd, (unsigned)trace[k % TRACE_N].len, trace[k % TRACE_N].status);
  }
}
