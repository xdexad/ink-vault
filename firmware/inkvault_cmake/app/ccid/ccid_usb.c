/* USB CCID interface + owner confirmation + console, see ccid_usb.h. */
#include "ccid_usb.h"
#include "kconfirm.h"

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
  uint8_t gen_slot;          /* SRC_DEVICE_GEN: 0x9A / 0x9C / 0x9D */
  uint8_t gen_alg;           /* and the curve: 0x11 P-256, 0x14 P-384 */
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

static piv_op_t pending_op(void)
{
  if (s.pending == SRC_DEVICE_GEN) return PIV_OP_GENERATE;
  if (s.pending == SRC_DEVICE_PINRESET) return PIV_OP_PINRESET;
  return piv_pending();
}

/* the slot of the pending operation (0x9A / 0x9C / 0x9D, 0 for PIN / PUK operations) */
static uint8_t pending_slot(void)
{
  if (s.pending == SRC_DEVICE_GEN) return s.gen_slot;
  if (s.pending == SRC_DEVICE_PINRESET) return 0u;
  return (uint8_t)(piv_confirm_arg() >> 8);
}

static bool slot_has_key(uint8_t slot)
{
  uint8_t bit = slot == 0x9Au ? 1u : slot == 0x9Cu ? 2u : slot == 0x9Du ? 4u : 0u;
  return (piv_key_slots() & bit) != 0u;
}

static bool ask(piv_op_t op, uint8_t slot)
{
  const char *l[5] = { 0 };
  char head[20], key[20];
  snprintf(key, sizeof(key), "%s, key %02X", op == PIV_OP_ECDH ? "to decrypt" : "a signature", (unsigned)slot);
  if (op == PIV_OP_SIGN || op == PIV_OP_ECDH) {
    /* say only what the device knows; the request number binds the hold */
    snprintf(head, sizeof(head), "%s  #%u", op == PIV_OP_ECDH ? "PIV KEY" : "PIV SIGN", (unsigned)s.req_no);
    l[0] = "a program on this";
    l[1] = "computer wants";        /* 20 characters per line at most (128 px panel) */
    l[2] = key;
    l[3] = "approve only if you";
    l[4] = op == PIV_OP_ECDH ? "just opened a file" : slot == 0x9Cu ? "are signing now" : "just started a login";
  } else if (op == PIV_OP_GENERATE) {
    snprintf(head, sizeof(head), "REPLACE PIV KEY?");
    snprintf(key, sizeof(key), "new key in slot %02X", (unsigned)slot);
    bool had = slot_has_key(slot);
    l[0] = key;
    l[1] = had ? "the old key is lost:" : "(no key yet)";
    l[2] = had ? "its logins and files" : "";
    l[3] = had ? "stop working" : "";
  } else if (op == PIV_OP_CERT) {
    snprintf(head, sizeof(head), "NEW CERTIFICATE?");
    snprintf(key, sizeof(key), "slot %02X key", (unsigned)slot);
    l[0] = "a program sends a";
    l[1] = "certificate for the";
    l[2] = key;
  } else if (op == PIV_OP_PIN) {
    snprintf(head, sizeof(head), "CHANGE PIV PIN?");
    l[0] = "a program asks to";
    l[1] = "change the PIV PIN";
    l[2] = "(old PIN was right)";
  } else if (op == PIV_OP_PUK) {
    snprintf(head, sizeof(head), "CHANGE PIV PUK?");
    l[0] = "a program asks to";
    l[1] = "change the PIV PUK";
    l[2] = "(old PUK was right)";
  } else if (op == PIV_OP_UNBLOCK) {
    snprintf(head, sizeof(head), "UNBLOCK PIV PIN?");
    l[0] = "a program sends the";
    l[1] = "right PUK and a new";
    l[2] = "PIV PIN";
  } else {
    snprintf(head, sizeof(head), "RESET PIV PIN?");
    l[0] = "PIN back to 123456,";
    l[1] = "PUK to 12345678,";
    l[2] = "3 tries each";
  }
  if (!ui_link_ask(head, l)) return false;
  /* the kernel lets exactly this operation on this slot through after the hold */
  kconfirm_arm(KC_OP_PIV, PIV_CONFIRM_ARG(op, slot));
  return true;
}

static void close_screen(bool allowed, piv_op_t op, const char *why)
{
  if (!s.asked) return;
  s.asked = false;
  if (!allowed) kconfirm_cancel();
  if (allowed) ui_link_done(op == PIV_OP_SIGN ? "signed" : "done", NULL, false);
  else ui_link_done(why, NULL, false);
}

static const char *op_name(piv_op_t op)
{
  switch (op) {
    case PIV_OP_SIGN:     return "sign";
    case PIV_OP_ECDH:     return "key agreement";
    case PIV_OP_GENERATE: return "new key";
    case PIV_OP_CERT:     return "certificate";
    case PIV_OP_PIN:      return "PIN change";
    case PIV_OP_PUK:      return "PUK change";
    case PIV_OP_UNBLOCK:  return "PIN unblock";
    default:              return "PIN reset";
  }
}

/* One audit record per PIV operation outcome (no digest, no data). */
static void log_op(piv_op_t op, uint8_t slot, uint8_t result, const char *what)
{
  char note[AUDIT_NOTE_MAX + 1u], title[12];
  if (slot) snprintf(title, sizeof(title), "PIV %02X key", (unsigned)slot);
  else snprintf(title, sizeof(title), "PIV PIN");
  if (op == PIV_OP_SIGN || op == PIV_OP_ECDH) {
    snprintf(note, sizeof(note), "PIV %s #%u %s", op_name(op), (unsigned)s.req_no, what);
  } else {
    snprintf(note, sizeof(note), "PIV %s %s", op_name(op), what);
  }
  audit_add(result, 0, 0, "smart card", title, NULL, 0, 0, 0, note);
}

/* Owner decided (or timeout / screen busy / vault locked): finish the pending operation. */
static void finish(bool allowed, const char *why)
{
  src_t src = s.pending;
  piv_op_t op = pending_op();
  uint8_t slot = pending_slot();
  bool timeout = why != NULL && strcmp(why, "timed out") == 0;
  log_op(op, slot, allowed ? AUDIT_TYPED : timeout ? AUDIT_TIMEOUT : AUDIT_REFUSED,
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
    if (op == PIV_OP_ECDH && n > 2u) {           /* never a shared secret on the console */
      console_printf("ccid apdu: %u bytes (secret, not shown) %02X%02X\n", (unsigned)(n - 2u), r[n - 2u], r[n - 1u]);
      memset(r, 0, sizeof(r));
    } else {
      print_rsp(r, n);
    }
  } else if (src == SRC_DEVICE_GEN) {
    bool ok = allowed && piv_generate_now(slot, s.gen_alg);
    if (ok) console_printf("ccid gen: new %s key in slot %02X\n", s.gen_alg == 0x14u ? "P-384" : "P-256", (unsigned)slot);
    else console_printf("ccid gen: %s\n", allowed ? "FAILED" : "refused");
  } else if (src == SRC_DEVICE_PINRESET) {
    bool ok = allowed && piv_pin_reset();
    console_printf("ccid pinreset: %s\n", ok ? "PIN 123456, PUK 12345678, 3 tries each" : allowed ? "FAILED" : "refused");
  }
  close_screen(allowed, op, why);
}

/* Host abort / power off / new request / USB reset: drop the pending request,
 * close its screen so that a later hold approves nothing. */
static void cancel(bool answer)
{
  piv_op_t op = pending_op();
  s.cancelled++;
  log_op(op, pending_slot(), AUDIT_REFUSED, "cancelled");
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
  if (pending_op() == PIV_OP_SIGN || pending_op() == PIV_OP_ECDH) s.req_no++;
  /* one confirmation screen at a time; another one up -> refused now */
  s.asked = ask(pending_op(), pending_slot());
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
static bool request_device(bool new_key, uint8_t slot, uint8_t alg)
{
  if (!piv_port_present() || s.pending != SRC_NONE || ccid_busy()) return false;
  s.gen_slot = slot;
  s.gen_alg = alg;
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

/* "9a" / "9c" / "9d" (any case) -> the slot reference, 0 otherwise */
static uint8_t slot_arg(const char *a)
{
  if (a[0] != '9' || a[1] == 0 || a[2] != 0) return 0u;
  char c = (char)(a[1] | 0x20);
  return c == 'a' ? 0x9Au : c == 'c' ? 0x9Cu : c == 'd' ? 0x9Du : 0u;
}

void ccid_cmd(int argc, char **argv)
{
  const char *sub = argc > 1 ? argv[1] : "status";
  if (strcmp(sub, "status") == 0) {
    bool present = piv_port_present();
    uint8_t keys = present ? piv_key_slots() : 0u;
    const char *k[3];
    for (unsigned i = 0; i < 3u; i++) k[i] = !(keys & 1u << i) ? "no" : keys & 8u << i ? "P-384" : "P-256";
    console_printf("ccid: USB %s, card %s, %s, key 9A %s, key 9C %s, key 9D %s, PIN tries %u, PUK tries %u, "
                   "pending %s\n",
                   configured ? "configured" : "not configured", present ? "present" : "absent (vault locked)",
                   ccid_powered() ? "powered" : "not powered", k[0], k[1], k[2], present ? piv_pin_tries() : 0u,
                   present ? piv_puk_tries() : 0u, s.pending ? "yes" : "no");
    console_printf("ccid: %lu messages, %lu signatures, %lu refused, %lu cancelled, %lu host gone, "
                   "%u sign requests since unlock\n",
                   (unsigned long)s.msgs, (unsigned long)s.signs, (unsigned long)s.refused,
                   (unsigned long)s.cancelled, (unsigned long)s.host_gone, (unsigned)s.req_no);
  } else if (strcmp(sub, "pub") == 0) {
    uint8_t pub[97], slot = argc > 2 ? slot_arg(argv[2]) : 0x9Au;
    if (slot == 0u) {
      console_printf("ccid pub: slot 9a, 9c or 9d\n");
      return;
    }
    uint16_t pl = piv_port_present() ? piv_public_key(slot, pub) : 0u;
    if (pl == 0u) {
      console_printf("ccid pub: no key in slot %02X (or vault locked)\n", (unsigned)slot);
      return;
    }
    console_printf("ccid pub %02X %s: ", (unsigned)slot, pl == 97u ? "P-384" : "P-256");
    for (uint16_t i = 0; i < pl; i++) console_printf("%02X", pub[i]);
    console_printf("\n");
  } else if (strcmp(sub, "selftest") == 0) {
    piv_port_selftest();
  } else if (strcmp(sub, "gen") == 0) {
    uint8_t slot = argc > 2 ? slot_arg(argv[2]) : 0x9Au;
    uint8_t alg = argc > 3 && strcmp(argv[3], "p384") == 0 ? 0x14u : 0x11u;
    if (slot == 0u || (argc > 3 && alg == 0x11u && strcmp(argv[3], "p256") != 0)) {
      console_printf("ccid gen: [9a|9c|9d] [p256|p384]\n");
      return;
    }
    if (!request_device(true, slot, alg)) {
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
    if (!request_device(false, 0u, 0u)) {
      console_printf("ccid pinreset: vault locked or busy\n");
      return;
    }
    console_printf("ccid pinreset: confirm on the device (hold B4)\n");
  } else {
    console_printf("usage: ccid [status|pub [9a|9c|9d]|selftest|gen [9a|9c|9d] [p256|p384]|pinreset%s]\n",
                   INKVAULT_DEV_COMMANDS ? "|apdu <hex>" : "");
  }
}
