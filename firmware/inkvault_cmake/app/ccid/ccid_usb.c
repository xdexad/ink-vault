/* USB CCID interface + owner confirmation + console, see ccid_usb.h. */
#include "ccid_usb.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ccid.h"
#include "console.h"
#include "crypto.h"
#include "ecc_p256.h"
#include "main.h"
#include "piv.h"
#include "piv_port.h"
#include "ui.h"
#include "audit.h"
#include "usb_desc.h"
#include "usb_port.h"

/* Endpoint / packet-memory budget: EP 7 must not collide with
 * the other functions, and all buffers must fit the 2 KB PMA. */
_Static_assert((USB_EP_CCID_OUT & 0x7Fu) < USB_MAX_EP, "CCID endpoint number");
_Static_assert((USB_EP_CCID_OUT & 0x7Fu) == (USB_EP_CCID_IN & 0x7Fu), "CCID OUT/IN share one endpoint register");
_Static_assert((USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_KBD_IN & 0x7Fu) &&
               (USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_CDC_NOTIFY & 0x7Fu) &&
               (USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_CDC_OUT & 0x7Fu) &&
               (USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_MSC_OUT & 0x7Fu) &&
               (USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_CON_NOTIFY & 0x7Fu) &&
               (USB_EP_CCID_OUT & 0x7Fu) != (USB_EP_CON_OUT & 0x7Fu), "CCID endpoint collides");
_Static_assert(USB_MAX_EP * 8u + 2u * USB_EP0_MPS + USB_KBD_EP_SIZE + USB_CDC_NOTIFY_SIZE + 2u * USB_CDC_EP_SIZE +
               2u * USB_MSC_EP_SIZE + (INKVAULT_USB_CONSOLE ? USB_CDC_NOTIFY_SIZE + 2u * USB_CDC_EP_SIZE : 0u) +
               2u * USB_CCID_EP_SIZE <= 2048u, "USB packet memory");

#define CONFIRM_TIMEOUT_MS  60000u   /* an unanswered confirmation screen closes */
#define TIME_EXT_MS         1000u
#define TX_STUCK_MS         5000u    /* nobody reads the bulk IN: the host program is gone */
#define RX_MAX              (CCID_MSG_MAX + USB_CCID_EP_SIZE)

bool piv_fw_verify(const uint8_t pub[PIV_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s[32]);

typedef enum { SRC_NONE = 0, SRC_USB, SRC_CONSOLE, SRC_DEVICE_GEN, SRC_DEVICE_PINRESET } src_t;

/* IRQ side */
static uint8_t rx[RX_MAX];
static volatile uint16_t rx_len;
static volatile bool rx_ready;
static volatile bool tx_busy;
static volatile bool tx_zlp;
static volatile bool configured;
static volatile bool usb_reset;   /* deconfigured / bus reset since the last poll */

/* main loop side */
static uint8_t tx[CCID_MSG_MAX];
static struct {
  bool inited;
  bool was_present;
  src_t pending;            /* who waits for the owner */
  bool asked;               /* the confirmation screen is up */
  bool refuse_next;          /* the XfrBlock that cancelled a pending request is refused too */
  uint32_t t0, t_ext;
  uint32_t t_tx;             /* when the message now in the IN endpoint was queued */
  uint16_t req_no;           /* signature requests since unlock, shown on the screen */
  uint32_t msgs, signs, refused, cancelled, host_gone;
} s;

/* ------------------------------------------------------------------ */
/* USB class (IRQ context) */

static void arm_rx(void)
{
  rx_len = 0;
  rx_ready = false;
  (void)usb_ep_receive(USB_EP_CCID_OUT, rx, USB_CCID_EP_SIZE);
}

static void ccid_configure(bool on)
{
  configured = on;
  tx_busy = false;
  tx_zlp = false;
  if (!on) {
    usb_reset = true;
    return;
  }
  (void)usb_ep_open(USB_EP_CCID_OUT, USB_CCID_EP_SIZE, USB_EP_TYPE_BULK);
  (void)usb_ep_open(USB_EP_CCID_IN, USB_CCID_EP_SIZE, USB_EP_TYPE_BULK);
  arm_rx();
}

/* Class requests: ABORT (0x01) is acknowledged; no clock / data-rate lists. */
static usb_ctrl_t ccid_control(const usb_setup_t *st, const uint8_t **buf, uint16_t *len)
{
  (void)buf;
  (void)len;
  if (USB_REQ_TYPE(st) == USB_REQ_TYPE_CLASS && st->bRequest == 0x01u) return USB_CTRL_ACK;
  return USB_CTRL_STALL;
}

static void ccid_out_done(uint8_t ep, uint16_t len)
{
  (void)ep;
  uint16_t n = (uint16_t)(rx_len + len);
  rx_len = n;
  bool done = len < USB_CCID_EP_SIZE;            /* short packet ends a message */
  if (n >= CCID_HDR) {
    uint32_t dl = (uint32_t)rx[1] | ((uint32_t)rx[2] << 8) | ((uint32_t)rx[3] << 16) | ((uint32_t)rx[4] << 24);
    if ((uint32_t)n >= CCID_HDR + dl) done = true;
  }
  if (n + USB_CCID_EP_SIZE > RX_MAX) done = true; /* too long: answered as a bad length */
  if (done) {
    rx_ready = true;                             /* re-armed after processing */
  } else {
    (void)usb_ep_receive(USB_EP_CCID_OUT, rx + n, USB_CCID_EP_SIZE);
  }
}

static void ccid_in_done(uint8_t ep)
{
  (void)ep;
  if (tx_zlp) {
    tx_zlp = false;
    (void)usb_ep_transmit(USB_EP_CCID_IN, tx, 0);
    return;
  }
  tx_busy = false;
}

const usb_class_t usb_ccid_class = {
  .name = "ccid",
  .if_first = USB_IF_CCID,
  .if_count = 1,
  .configure = ccid_configure,
  .control = ccid_control,
  .control_out = NULL,
  .ep_in_done = ccid_in_done,
  .ep_out_done = ccid_out_done,
};

/* ------------------------------------------------------------------ */
/* main loop */

static void send(uint16_t len)
{
  if (len == 0u || !configured) return;
  tx_busy = true;
  tx_zlp = (len % USB_CCID_EP_SIZE) == 0u;
  s.t_tx = HAL_GetTick();
  if (!usb_ep_transmit(USB_EP_CCID_IN, tx, len)) {
    tx_busy = false;
    tx_zlp = false;
  }
}

static void print_rsp(const uint8_t *r, uint16_t n)
{
  console_printf("ccid apdu: ");
  for (uint16_t i = 0; i < n; i++) console_printf("%02X", r[i]);
  console_printf("\n");
}

static bool ask(piv_op_t op)
{
  const char *l[5] = { 0 };
  char head[20];
  if (op == PIV_OP_SIGN) {
    /* say only what the device knows; the request number binds the hold */
    snprintf(head, sizeof(head), "PIV SIGN  #%u", (unsigned)s.req_no);
    l[0] = "a program on this";
    l[1] = "computer wants a";       /* 20 characters per line at most (128 px panel) */
    l[2] = "signature, key 9A";
    l[3] = "approve only if you";
    l[4] = "just started a login";
  } else if (op == PIV_OP_GENERATE) {
    snprintf(head, sizeof(head), "REPLACE PIV KEY?");
    l[0] = "new key in slot 9A";
    l[1] = piv_has_key() ? "the old key is lost:" : "(no key yet)";
    l[2] = piv_has_key() ? "its logins stop" : "";
    l[3] = piv_has_key() ? "working" : "";
  } else if (op == PIV_OP_CERT) {
    snprintf(head, sizeof(head), "NEW CERTIFICATE?");
    l[0] = "a program sends a";
    l[1] = "certificate for the";
    l[2] = "slot 9A key";
  } else if (op == PIV_OP_PIN) {
    snprintf(head, sizeof(head), "CHANGE PIV PIN?");
    l[0] = "a program asks to";
    l[1] = "change the PIV PIN";
    l[2] = "(old PIN was right)";
  } else {
    snprintf(head, sizeof(head), "RESET PIV PIN?");
    l[0] = "PIV PIN back to";
    l[1] = "123456, 3 tries";
  }
  return ui_link_ask(head, l);
}

static piv_op_t pending_op(void)
{
  if (s.pending == SRC_DEVICE_GEN) return PIV_OP_GENERATE;
  if (s.pending == SRC_DEVICE_PINRESET) return PIV_OP_NONE;
  return piv_pending();
}

static void close_screen(bool allowed, piv_op_t op, const char *why)
{
  if (!s.asked) return;
  s.asked = false;
  if (allowed) ui_link_done(op == PIV_OP_SIGN ? "signed" : "done", NULL, false);
  else ui_link_done(why, NULL, false);
}

/* One audit record per PIV operation outcome (no digest, no data). */
static void log_op(piv_op_t op, uint8_t result, const char *what)
{
  char note[AUDIT_NOTE_MAX + 1u];
  const char *name = op == PIV_OP_SIGN ? "sign" : op == PIV_OP_GENERATE ? "new key" : op == PIV_OP_CERT ? "certificate"
                     : op == PIV_OP_PIN ? "PIN change" : "PIN reset";
  if (op == PIV_OP_SIGN) snprintf(note, sizeof(note), "PIV %s #%u %s", name, (unsigned)s.req_no, what);
  else snprintf(note, sizeof(note), "PIV %s %s", name, what);
  audit_add(result, 0, 0, "smart card", "PIV 9A key", NULL, 0, 0, 0, note);
}

/* Owner decided (or timeout / screen busy / vault locked): finish the pending operation. */
static void finish(bool allowed, const char *why)
{
  src_t src = s.pending;
  piv_op_t op = pending_op();
  if (src == SRC_DEVICE_PINRESET) op = PIV_OP_NONE;
  bool timeout = why != NULL && strcmp(why, "timed out") == 0;
  log_op(op, allowed ? AUDIT_TYPED : timeout ? AUDIT_TIMEOUT : AUDIT_REFUSED,
         allowed ? "allowed" : timeout ? "timed out" : "refused");
  s.pending = SRC_NONE;
  if (allowed && op == PIV_OP_SIGN) s.signs++;
  if (!allowed) s.refused++;
  if (src == SRC_USB) {
    uint16_t n = ccid_resume(allowed, tx);
    send(n);
  } else if (src == SRC_CONSOLE) {
    uint8_t r[PIV_RSP_MAX];
    uint16_t n = 0;
    piv_resume(allowed, r, &n);
    print_rsp(r, n);
  } else if (src == SRC_DEVICE_GEN) {
    bool ok = allowed && piv_generate_now();
    console_printf("ccid gen: %s\n", ok ? "new key in slot 9A" : allowed ? "FAILED" : "refused");
  } else if (src == SRC_DEVICE_PINRESET) {
    bool ok = allowed && piv_pin_reset();
    console_printf("ccid pinreset: %s\n", ok ? "PIN 123456, 3 tries" : allowed ? "FAILED" : "refused");
  }
  close_screen(allowed, op, why);
}

/* Host abort / power off / new request / USB reset: drop the pending request,
 * close its screen so that a later hold approves nothing. */
static void cancel(bool answer)
{
  piv_op_t op = pending_op();
  s.cancelled++;
  log_op(op, AUDIT_REFUSED, "cancelled");
  if (s.pending == SRC_USB) {
    uint16_t n = ccid_cancel(tx);
    if (answer) send(n);
  } else if (s.pending == SRC_CONSOLE) {
    piv_cancel();
    console_printf("ccid apdu: cancelled\n");
  }
  s.pending = SRC_NONE;
  close_screen(false, op, "cancelled");
}

/* Failed DataBlock "slot busy" for the XfrBlock in rx. */
static void reply_busy(void)
{
  tx[0] = CCID_RDR_DATA_BLOCK;
  memset(tx + 1, 0, CCID_HDR - 1u);
  tx[6] = rx_len > 6u ? rx[6] : 0u;
  tx[7] = (uint8_t)((piv_port_present() ? (ccid_powered() ? CCID_ICC_ACTIVE : CCID_ICC_INACTIVE) : CCID_ICC_ABSENT) |
                    CCID_CMD_FAILED);
  tx[8] = CCID_ERR_BUSY;
  s.msgs++;
  arm_rx();
  send(CCID_HDR);
}

/* The IN message has not been read for TX_STUCK_MS: a host program that used the
 * interface directly was killed or closed it while it waited (Linux sends nothing
 * on the bus for that). Take the message back (endpoint NAK) and cancel the
 * pending request without an answer, so that the 60 s timeout and the owner's
 * answer are not blocked behind a time extension nobody collects. pcscd keeps
 * reading while it waits, so a normal client never gets here. */
static void drop_stuck_tx(void)
{
  hal_pcd_handle_t *pcd = usb_port_pcd();
  usb_lock();
  if (pcd != NULL) (void)HAL_PCD_AbortEndpointTransfer(pcd, USB_EP_CCID_IN);
  tx_busy = false;
  tx_zlp = false;
  usb_unlock();
  s.host_gone++;
  if (s.pending == SRC_USB) cancel(false);
}

static void start_pending(src_t src)
{
  s.pending = src;
  s.t0 = s.t_ext = HAL_GetTick();
  if (pending_op() == PIV_OP_SIGN) s.req_no++;
  /* one confirmation screen at a time; another one up -> refused now */
  s.asked = ask(pending_op());
  if (!s.asked) finish(false, NULL);
}

static void poll_pending(void)
{
  uint32_t now = HAL_GetTick();
  if (s.pending == SRC_USB && !tx_busy && now - s.t_ext >= TIME_EXT_MS) {
    s.t_ext = now;
    send(ccid_time_extension(tx));
    return;
  }
  if (now - s.t0 > CONFIRM_TIMEOUT_MS) {
    if (s.pending == SRC_USB && tx_busy) return;
    finish(false, "timed out");
    return;
  }
  int a = ui_link_answer();
  if (a != 0 && s.pending == SRC_USB && tx_busy) return;   /* a time extension is still going out */
  if (a > 0) finish(true, NULL);
  else if (a < 0) finish(false, NULL);
}

/* Console gen / pinreset: the owner decides on the device screen. */
static bool request_device(bool new_key)
{
  if (!piv_port_present() || s.pending != SRC_NONE || ccid_busy()) return false;
  start_pending(new_key ? SRC_DEVICE_GEN : SRC_DEVICE_PINRESET);
  return true;
}

void ccid_usb_poll(void)
{
  if (!s.inited) {
    ccid_init();
    s.inited = true;
  }
  if (usb_reset) {                              /* bus reset / deconfigured: card state is gone */
    usb_reset = false;
    if (s.pending == SRC_USB) cancel(false);
    ccid_card_removed();
  }
  if (tx_busy && configured && HAL_GetTick() - s.t_tx > TX_STUCK_MS) drop_stuck_tx();
  bool present = piv_port_present();
  if (s.was_present && !present) {              /* vault locked: the card is removed */
    if (s.pending != SRC_NONE) {
      if (s.pending == SRC_USB && tx_busy) return;   /* the answer must go out first */
      finish(false, NULL);
    }
    ccid_card_removed();
    s.req_no = 0;
  }
  s.was_present = present;

  if (s.pending != SRC_NONE) {
    if (s.pending == SRC_USB && rx_ready && !tx_busy && rx_len >= 1u && rx[0] != CCID_PC_SLOT_STATUS) {
      /* any other host message cancels the pending request (Abort, IccPowerOff,
       * a new XfrBlock); the message itself is handled on the next poll */
      s.refuse_next = (rx[0] == CCID_PC_XFR_BLOCK);
      cancel(true);
      return;
    }
    if (s.pending != SRC_USB && rx_ready && !tx_busy && rx_len >= 1u && rx[0] == CCID_PC_XFR_BLOCK) {
      reply_busy();                             /* console / device request owns the screen */
      return;
    }
    if (rx_ready && !tx_busy) {                 /* GetSlotStatus etc. while waiting */
      s.msgs++;
      uint16_t n = ccid_handle(rx, rx_len, tx);
      arm_rx();
      send(n);
      return;
    }
    poll_pending();
    return;
  }
  if (!rx_ready || tx_busy) return;
  s.msgs++;
  if (s.refuse_next && rx_len >= CCID_HDR && rx[0] == CCID_PC_XFR_BLOCK) {
    /* a second request while one was pending is refused, not queued */
    s.refuse_next = false;
    reply_busy();
    return;
  }
  s.refuse_next = false;
  uint16_t n = ccid_handle(rx, rx_len, tx);
  arm_rx();
  if (n) send(n);
  else if (ccid_busy()) start_pending(SRC_USB);
}

/* ------------------------------------------------------------------ */
/* console */

#if INKVAULT_DEV_COMMANDS
static int hexval(char c)
{
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
#endif

static void selftest(void)
{
  uint8_t d[32], pub[65], h[32], r[32], sg[32];
  bool ok = ecc_p256_keygen(d, pub) && crypto_sha256("InkVault PIV selftest", sizeof("InkVault PIV selftest") - 1u, h) && piv_port_sign(d, NULL, h, r, sg);
  bool good = ok && piv_fw_verify(pub, h, r, sg);
  h[0] ^= 1u;
  bool bad = ok && piv_fw_verify(pub, h, r, sg);
  crypto_wipe(d, sizeof(d));
  console_printf("ccid selftest: ECDSA P-256 sign %s, verify %s, tampered hash %s -> %s\n", ok ? "ok" : "FAILED",
                 good ? "ok" : "FAILED", bad ? "ACCEPTED" : "rejected", ok && good && !bad ? "PASS" : "FAIL");
}

void ccid_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "status";
  if (strcmp(sub, "status") == 0) {
    bool present = piv_port_present();
    console_printf("ccid: USB %s, card %s, %s, key 9A %s, PIN tries %u, pending %s\n",
                   configured ? "configured" : "not configured", present ? "present" : "absent (vault locked)",
                   ccid_powered() ? "powered" : "not powered", present && piv_has_key() ? "yes" : "no",
                   present ? piv_pin_tries() : 0u, s.pending ? "yes" : "no");
    console_printf("ccid: %lu messages, %lu signatures, %lu refused, %lu cancelled, %lu host gone, "
                   "%u sign requests since unlock\n",
                   (unsigned long)s.msgs, (unsigned long)s.signs, (unsigned long)s.refused,
                   (unsigned long)s.cancelled, (unsigned long)s.host_gone, (unsigned)s.req_no);
  } else if (strcmp(sub, "pub") == 0) {
    uint8_t pub[65];
    if (!piv_port_present() || !piv_public_key(pub)) {
      console_printf("ccid pub: no key in slot 9A (or vault locked)\n");
      return;
    }
    console_printf("ccid pub 9A: ");
    for (int i = 0; i < 65; i++) console_printf("%02X", pub[i]);
    console_printf("\n");
  } else if (strcmp(sub, "selftest") == 0) {
    selftest();
  } else if (strcmp(sub, "gen") == 0) {
    if (!request_device(true)) {
      console_printf("ccid gen: vault locked or busy\n");
      return;
    }
    console_printf("ccid gen: confirm on the device (hold B4)\n");
#if INKVAULT_DEV_COMMANDS
  } else if (strcmp(sub, "apdu") == 0 && argc > 2) {
    uint8_t a[PIV_APDU_MAX], r[PIV_RSP_MAX];
    size_t hl = strlen(argv[2]);
    if (hl % 2u || hl / 2u > sizeof(a)) {
      console_printf("ccid apdu: hex, at most %u bytes\n", (unsigned)sizeof(a));
      return;
    }
    for (size_t i = 0; i < hl / 2u; i++) {
      int hi = hexval(argv[2][2 * i]), lo = hexval(argv[2][2 * i + 1]);
      if (hi < 0 || lo < 0) {
        console_printf("ccid apdu: bad hex\n");
        return;
      }
      a[i] = (uint8_t)(hi << 4 | lo);
    }
    if (s.pending != SRC_NONE || ccid_busy() || !piv_port_present()) {
      console_printf("ccid apdu: busy or vault locked\n");
      return;
    }
    uint16_t n = 0;
    if (piv_apdu(a, (uint16_t)(hl / 2u), r, &n) == PIV_PENDING) {
      console_printf("ccid apdu: confirm on the device (hold B4)\n");
      start_pending(SRC_CONSOLE);
    } else {
      print_rsp(r, n);
    }
#endif
  } else if (strcmp(sub, "pinreset") == 0) {   /* unblock only after the device screen */
    if (!request_device(false)) {
      console_printf("ccid pinreset: vault locked or busy\n");
      return;
    }
    console_printf("ccid pinreset: confirm on the device (hold B4)\n");
  } else {
    console_printf("usage: ccid [status|pub|selftest|gen|pinreset%s]\n", INKVAULT_DEV_COMMANDS ? "|apdu <hex>" : "");
  }
}
