/* Host tests for the smart-card USB glue (app/ccid/ccid_usb.c): the pending owner
 * confirmation against a host that reads, a host that vanished (killed
 * direct-libusb client: the IN endpoint is never read again), the 60 s
 * timeout, the owner's B1 / B4, USB reset and a new host message.
 * ccid_usb.c is included directly so that its IRQ callbacks and state can be
 * driven; USB core, HAL tick, UI screen, audit and console are fakes here.
 * Build and run: firmware/tests/host/run_ccid.sh */
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/sha.h>

#include "ccid_fake_port.h"

#include "ccid_usb.c"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL %s:%d: ", __FILE__, __LINE__); \
                           printf(__VA_ARGS__); printf("\n"); } } while (0)

/* ------------------------------------------------------------------ */
/* fakes */

static uint32_t tick = 1000;
uint32_t HAL_GetTick(void) { return tick; }

static int aborts;
hal_status_t HAL_PCD_AbortEndpointTransfer(hal_pcd_handle_t *hpcd, uint8_t ep_addr)
{
  (void)hpcd;
  if (ep_addr == USB_EP_CCID_IN) aborts++;
  return HAL_OK;
}
static hal_pcd_handle_t pcd_obj;
hal_pcd_handle_t *usb_port_pcd(void) { return &pcd_obj; }

static uint8_t last_tx[CCID_MSG_MAX];
static uint16_t last_len;
static int transmits;
bool usb_ep_open(uint8_t ep_addr, uint16_t mps, uint8_t type) { (void)ep_addr; (void)mps; (void)type; return true; }
bool usb_ep_receive(uint8_t ep_addr, uint8_t *buf, uint16_t len) { (void)ep_addr; (void)buf; (void)len; return true; }
bool usb_ep_transmit(uint8_t ep_addr, const uint8_t *buf, uint16_t len)
{
  (void)ep_addr;
  if (len) {
    memcpy(last_tx, buf, len);
    last_len = len;
    transmits++;
  }
  return true;
}
void usb_lock(void) {}
void usb_unlock(void) {}

/* the generic confirmation screen (ui_link.c): one at a time, answer kept until done */
static bool ui_active;
static int ui_ans, ui_done;
static char ui_head[32], ui_msg[32];
bool ui_link_ask(const char *head, const char *const lines[5])
{
  (void)lines;
  if (ui_active) return false;
  ui_active = true;
  ui_ans = 0;
  snprintf(ui_head, sizeof(ui_head), "%s", head);
  return true;
}
int ui_link_answer(void) { return ui_active ? ui_ans : -1; }
void ui_link_done(const char *msg1, const char *msg2, bool to_list)
{
  (void)msg2;
  (void)to_list;
  ui_active = false;
  ui_done++;
  snprintf(ui_msg, sizeof(ui_msg), "%s", msg1 ? msg1 : "");
}

static uint8_t audit_result;
static char audit_note[64];
static int audits;
void audit_add(uint8_t result, uint8_t reason, uint8_t kind, const char *domain, const char *title,
               const uint8_t *types, uint8_t n, uint16_t done, uint8_t step, const char *note)
{
  (void)reason; (void)kind; (void)domain; (void)title; (void)types; (void)n; (void)done; (void)step;
  audit_result = result;
  snprintf(audit_note, sizeof(audit_note), "%s", note ? note : "");
  audits++;
}

static char con[4096];
void console_puts(const char *s2) { strncat(con, s2, sizeof(con) - strlen(con) - 1); }
void console_printf(const char *fmt, ...)
{
  size_t n = strlen(con);
  va_list ap;
  va_start(ap, fmt);
  vsnprintf(con + n, sizeof(con) - n, fmt, ap);
  va_end(ap);
}

/* selftest only (not exercised here) */
bool crypto_sha256(const void *data, size_t len, uint8_t out[CRYPTO_SHA256_LEN]) { SHA256(data, len, out); return true; }
void crypto_wipe(void *p, size_t len) { memset(p, 0, len); }
bool ecc_p256_keygen(uint8_t d[ECC_P256_LEN], uint8_t pub[ECC_P256_PUB]) { return piv_port_keygen(d, pub); }
bool piv_fw_verify(const uint8_t pub[PIV_P256_PUB], const uint8_t h[32], const uint8_t r[32], const uint8_t s2[32])
{
  (void)pub; (void)h; (void)r; (void)s2;
  return false;
}

/* ------------------------------------------------------------------ */
/* host side */

static uint8_t hseq;
static bool host_alive = true;    /* reads every IN message */

/* The host reads what the device queued in the bulk IN endpoint. */
static void host_read(void)
{
  for (int i = 0; i < 4 && tx_busy; i++) ccid_in_done(USB_EP_CCID_IN);
}

static void poll_ms(uint32_t ms)
{
  for (uint32_t t = 0; t < ms; t += 10) {
    tick += 10;
    ccid_usb_poll();
    if (host_alive) host_read();
  }
}

/* Host -> device message through the OUT endpoint callback, then one poll. */
static void host_send(uint8_t type, const uint8_t *data, uint16_t dlen)
{
  uint8_t m[CCID_MSG_MAX];
  memset(m, 0, CCID_HDR);
  m[0] = type;
  m[1] = (uint8_t)dlen;
  m[2] = (uint8_t)(dlen >> 8);
  m[6] = ++hseq;
  if (dlen) memcpy(m + CCID_HDR, data, dlen);
  uint16_t n = (uint16_t)(CCID_HDR + dlen), off = 0;
  CHECK(!rx_ready, "previous host message was taken");
  do {
    unsigned left = (unsigned)n - off;
    uint16_t c = (uint16_t)(left > USB_CCID_EP_SIZE ? USB_CCID_EP_SIZE : left);
    memcpy(rx + off, m + off, c);
    ccid_out_done(USB_EP_CCID_OUT, c);
    off = (uint16_t)(off + c);
  } while (off < n && !rx_ready);
  poll_ms(10);
}

static uint16_t sw(void) { return (uint16_t)((last_tx[last_len - 2] << 8) | last_tx[last_len - 1]); }
static bool is_answer(void) { return last_len >= CCID_HDR + 2u && last_tx[0] == CCID_RDR_DATA_BLOCK && last_tx[7] == 0; }

static const uint8_t SELECT[] = { 0x00, 0xA4, 0x04, 0x00, 0x0B, 0xA0, 0x00, 0x00, 0x03, 0x08,
                                  0x00, 0x00, 0x10, 0x00, 0x01, 0x00 };
static const uint8_t VERIFY[] = { 0x00, 0x20, 0x00, 0x80, 0x08, '1', '2', '3', '4', '5', '6', 0xFF, 0xFF };

/* Power on, SELECT, VERIFY, then GENERAL AUTHENTICATE: the request is pending. */
static void start_sign(void)
{
  uint8_t ga[5 + 38];
  uint8_t h[32];
  SHA256((const uint8_t *)"login", 5, h);
  memcpy(ga, (const uint8_t[]){ 0x00, 0x87, 0x11, 0x9A, 38, 0x7C, 36, 0x82, 0x00, 0x81, 32 }, 11);
  memcpy(ga + 11, h, 32);
  host_send(CCID_PC_POWER_ON, NULL, 0);
  host_send(CCID_PC_XFR_BLOCK, SELECT, sizeof(SELECT));
  CHECK(is_answer() && sw() == 0x9000, "SELECT (%04X)", sw());
  host_send(CCID_PC_XFR_BLOCK, VERIFY, sizeof(VERIFY));
  CHECK(is_answer() && sw() == 0x9000, "VERIFY (%04X)", sw());
  host_send(CCID_PC_XFR_BLOCK, ga, sizeof(ga));
  CHECK(s.pending == SRC_USB && ui_active && strncmp(ui_head, "PIV SIGN", 8) == 0, "sign request pending on screen");
}

static void reset_world(void)
{
  host_alive = true;
  ui_active = false;
  ui_ans = 0;
  tick += 100000;
  poll_ms(50);                       /* nothing pending, IN drained */
  CHECK(s.pending == SRC_NONE && !tx_busy, "clean start");
}

static bool status_says_pending_no(void)
{
  con[0] = '\0';
  char *argv[] = { "ccid", "status" };
  ccid_cmd(2, argv);
  return strstr(con, "pending no") != NULL;
}

/* ------------------------------------------------------------------ */

/* stale client: the client is killed while the request is on screen. */
static void test_host_vanished(void)
{
  reset_world();
  int sc = sign_calls, ab = aborts;
  start_sign();
  poll_ms(3000);                     /* live host collects time extensions */
  CHECK(last_tx[0] == CCID_RDR_DATA_BLOCK && (last_tx[7] & 0xC0u) == CCID_CMD_TIME_EXT, "time extensions sent");
  CHECK(s.pending == SRC_USB && ui_active, "still pending while the host waits");
  host_alive = false;                /* killed: nobody reads the bulk IN any more */
  poll_ms(TIME_EXT_MS + TX_STUCK_MS + 200u);
  CHECK(s.pending == SRC_NONE, "stale request dropped within ~6 s");
  CHECK(!ui_active && strcmp(ui_msg, "cancelled") == 0, "screen closed (%s)", ui_msg);
  CHECK(aborts == ab + 1 && !tx_busy, "unread IN message taken back");
  CHECK(audit_result == AUDIT_REFUSED && strstr(audit_note, "cancelled"), "audit: %s", audit_note);
  CHECK(status_says_pending_no(), "ccid status: pending no");
  /* a later B4 hold approves nothing; a new client works at once */
  ui_ans = 1;
  host_alive = true;
  poll_ms(100);
  CHECK(sign_calls == sc, "nothing signed");
  host_send(CCID_PC_POWER_ON, NULL, 0);
  CHECK(last_tx[0] == CCID_RDR_DATA_BLOCK && last_tx[7] == 0, "new client gets an ATR");
  host_send(CCID_PC_XFR_BLOCK, SELECT, sizeof(SELECT));
  CHECK(is_answer() && sw() == 0x9000, "new client SELECT (%04X)", sw());
}

/* Nobody answers on the device: 6982 to the card side after 60 s. */
static void test_timeout(void)
{
  reset_world();
  int sc = sign_calls;
  start_sign();
  poll_ms(CONFIRM_TIMEOUT_MS - 1000u);
  CHECK(s.pending == SRC_USB && ui_active, "still pending at 59 s");
  poll_ms(1500);
  CHECK(s.pending == SRC_NONE && !ui_active, "timed out at 60 s");
  CHECK(is_answer() && sw() == 0x6982, "card side gets 6982 (%04X)", sw());
  CHECK(audit_result == AUDIT_TIMEOUT && sign_calls == sc, "audit timeout, nothing signed");
  CHECK(status_says_pending_no(), "ccid status: pending no");
}

/* The timeout also fires when the host stops reading right before it. */
static void test_timeout_host_gone_late(void)
{
  reset_world();
  start_sign();
  poll_ms(CONFIRM_TIMEOUT_MS - 2000u);
  host_alive = false;
  poll_ms(TX_STUCK_MS + 3000u);
  CHECK(s.pending == SRC_NONE && !ui_active && !tx_busy, "no pending, screen closed, IN free");
  CHECK(status_says_pending_no(), "ccid status: pending no");
}

/* B1 (deny): live host gets 6982; with a vanished host the state is cleared too. */
static void test_deny(void)
{
  reset_world();
  start_sign();
  poll_ms(1500);
  ui_ans = -1;
  poll_ms(50);
  CHECK(s.pending == SRC_NONE && !ui_active && is_answer() && sw() == 0x6982, "B1: refused, 6982 (%04X)", sw());
  CHECK(audit_result == AUDIT_REFUSED && status_says_pending_no(), "B1: audit refused, pending no");

  reset_world();
  start_sign();
  poll_ms(1500);
  host_alive = false;
  poll_ms(1200);                     /* a time extension is now stuck in IN */
  CHECK(tx_busy, "IN stuck");
  ui_ans = -1;
  poll_ms(TX_STUCK_MS + 200u);
  CHECK(s.pending == SRC_NONE && !ui_active && !tx_busy, "B1 with a vanished host: cleared");
  CHECK(status_says_pending_no(), "ccid status: pending no");
}

/* B4 (approve) still signs for a live host. */
static void test_approve(void)
{
  reset_world();
  int sc = sign_calls;
  start_sign();
  poll_ms(2500);
  ui_ans = 1;
  poll_ms(50);
  CHECK(s.pending == SRC_NONE && is_answer() && sw() == 0x9000 && last_tx[CCID_HDR] == 0x7C, "signed (%04X)", sw());
  CHECK(sign_calls == sc + 1 && strcmp(ui_msg, "signed") == 0, "one signature");
}

/* USB reset / deconfigure and a new host message cancel the request. */
static void test_reset_and_new_message(void)
{
  reset_world();
  start_sign();
  poll_ms(1500);
  ccid_configure(false);
  poll_ms(20);
  CHECK(s.pending == SRC_NONE && !ui_active, "USB reset cancels");
  ccid_configure(true);
  poll_ms(20);

  reset_world();
  start_sign();
  poll_ms(1500);
  host_send(CCID_PC_XFR_BLOCK, SELECT, sizeof(SELECT));
  CHECK(s.pending == SRC_NONE && !ui_active, "new APDU cancels");
  CHECK(last_tx[0] == CCID_RDR_DATA_BLOCK && last_tx[8] == CCID_ERR_ABORTED, "pending XfrBlock answered CMD_ABORTED");
  poll_ms(20);
  CHECK(last_tx[8] == CCID_ERR_BUSY, "the cancelling APDU itself is refused");
  host_send(CCID_PC_XFR_BLOCK, SELECT, sizeof(SELECT));
  CHECK(is_answer() && sw() == 0x9000, "next APDU works (%04X)", sw());

  /* a new message while a time extension is stuck: handled within the stuck limit */
  reset_world();
  start_sign();
  poll_ms(1500);
  host_alive = false;
  poll_ms(1200);
  host_alive = true;                 /* new client: its first read takes the stale extension */
  host_send(CCID_PC_POWER_OFF, NULL, 0);
  poll_ms(50);
  CHECK(s.pending == SRC_NONE && !ui_active, "power off cancels");
}

int main(void)
{
  present = true;
  stored = false;
  ccid_configure(true);
  poll_ms(20);                       /* ccid_init() on the first poll */
  CHECK(piv_generate_now(), "key in slot 9A");
  test_host_vanished();
  test_timeout();
  test_timeout_host_gone_late();
  test_deny();
  test_approve();
  test_reset_and_new_message();
  printf("test_ccid_usb: %s (%d failures)\n", fails ? "FAILED" : "ok", fails);
  return fails ? 1 : 0;
}
