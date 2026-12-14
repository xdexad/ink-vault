/* USB MSC, bulk-only transport + SCSI, see usb_msc.h.
 *
 * The IRQ callbacks only record events (CBW received, IN/OUT finished);
 * usb_msc_poll() runs the BOT state machine and the SCSI commands. */
#include "usb_msc.h"

#include <string.h>

#include "usb_desc.h"

#define CBW_SIGNATURE 0x43425355u
#define CSW_SIGNATURE 0x53425355u
#define CBW_LEN       31u
#define CSW_LEN       13u

#define BOT_GET_MAX_LUN  0xFEu
#define BOT_RESET        0xFFu

/* SCSI opcodes */
#define SCSI_TEST_UNIT_READY        0x00u
#define SCSI_REQUEST_SENSE          0x03u
#define SCSI_INQUIRY                0x12u
#define SCSI_MODE_SENSE6            0x1Au
#define SCSI_START_STOP_UNIT        0x1Bu
#define SCSI_PREVENT_ALLOW          0x1Eu
#define SCSI_READ_FORMAT_CAPACITIES 0x23u
#define SCSI_READ_CAPACITY10        0x25u
#define SCSI_READ10                 0x28u
#define SCSI_WRITE10                0x2Au
#define SCSI_VERIFY10               0x2Fu
#define SCSI_SYNC_CACHE10           0x35u
#define SCSI_MODE_SENSE10           0x5Au

/* Sense keys / additional sense codes */
#define SK_NOT_READY        0x02u
#define SK_MEDIUM_ERROR     0x03u
#define SK_ILLEGAL_REQUEST  0x05u
#define SK_UNIT_ATTENTION   0x06u
#define SK_DATA_PROTECT     0x07u
#define ASC_INVALID_OPCODE  0x20u
#define ASC_LBA_OUT_OF_RANGE 0x21u
#define ASC_INVALID_FIELD   0x24u
#define ASC_WRITE_PROTECTED 0x27u
#define ASC_MEDIUM_CHANGED  0x28u
#define ASC_NO_MEDIUM       0x3Au
#define ASC_READ_ERROR      0x11u
#define ASC_WRITE_ERROR     0x0Cu

typedef enum {
  M_IDLE = 0,       /* waiting for a CBW */
  M_DATA_IN,        /* sending data (blocks or a reply) */
  M_DATA_OUT,       /* receiving blocks */
  M_STALL_WAIT,     /* data endpoint stalled, CSW after the host clears it */
  M_CSW,            /* CSW being sent */
  M_RESET_WAIT,     /* invalid CBW: both endpoints stalled until BOT reset */
} msc_state_t;

static const msc_disk_t *disk;
static bool present;
static bool write_protect = true;
static bool unit_attention;
static msc_stats_t stats;

/* IRQ -> main loop events */
static volatile bool configured;
static volatile bool cbw_ready;
static volatile uint16_t cbw_len;
static volatile bool in_done;
static volatile bool out_done;
static volatile bool reset_req;

static msc_state_t state;
static uint8_t cbw[USB_MSC_EP_SIZE];
static uint8_t csw[CSW_LEN];
static uint8_t blk[MSC_BLOCK_SIZE];
static uint32_t tag;
static uint32_t host_len;      /* dCBWDataTransferLength */
static uint32_t residue;
static uint8_t csw_status;
static uint8_t stall_ep;
static uint32_t cur_lba;
static uint32_t no_medium_answers; /* TEST UNIT READY answered "no medium" (the computer saw an eject) */
static uint32_t blocks_left;   /* blocks still to send / receive after the current one */
static uint8_t sense_key, sense_asc;

static uint32_t be32(const uint8_t *p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static uint16_t be16(const uint8_t *p) { return (uint16_t)((p[0] << 8) | p[1]); }
static uint32_t le32(const uint8_t *p) { return (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24); }
static void put_be32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)(v >> 24); p[1] = (uint8_t)(v >> 16); p[2] = (uint8_t)(v >> 8); p[3] = (uint8_t)v; }
static void put_le32(uint8_t *p, uint32_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24); }

/* ------------------------------------------------------------------ */
/* Class callbacks (USB IRQ)                                           */

static void arm_cbw(void)
{
  state = M_IDLE;
  (void)usb_ep_receive(USB_EP_MSC_OUT, cbw, sizeof(cbw));
}

static void msc_configure(bool on)
{
  configured = on;
  cbw_ready = in_done = out_done = reset_req = false;
  state = M_IDLE;
  if (on) {
    (void)usb_ep_open(USB_EP_MSC_OUT, USB_MSC_EP_SIZE, USB_EP_TYPE_BULK);
    (void)usb_ep_open(USB_EP_MSC_IN, USB_MSC_EP_SIZE, USB_EP_TYPE_BULK);
    arm_cbw();
  }
}

static usb_ctrl_t msc_control(const usb_setup_t *s, const uint8_t **buf, uint16_t *len)
{
  static const uint8_t max_lun = 0;
  if (USB_REQ_TYPE(s) != USB_REQ_TYPE_CLASS) {
    return USB_CTRL_STALL;
  }
  switch (s->bRequest) {
    case BOT_GET_MAX_LUN:
      *buf = &max_lun;
      *len = 1;
      return USB_CTRL_DATA_IN;
    case BOT_RESET:
      reset_req = true;
      return USB_CTRL_ACK;
    default:
      return USB_CTRL_STALL;
  }
}

static void msc_ep_out_done(uint8_t ep_addr, uint16_t len)
{
  (void)ep_addr;
  if (state == M_IDLE) {
    cbw_len = len;
    cbw_ready = true;
  } else {
    out_done = true;
  }
}

static void msc_ep_in_done(uint8_t ep_addr)
{
  (void)ep_addr;
  in_done = true;
}

const usb_class_t usb_msc_class = {
  .name = "msc",
  .if_first = USB_IF_MSC,
  .if_count = 1,
  .configure = msc_configure,
  .control = msc_control,
  .control_out = NULL,
  .ep_in_done = msc_ep_in_done,
  .ep_out_done = msc_ep_out_done,
};

/* ------------------------------------------------------------------ */
/* BOT helpers (main loop)                                             */

static void send_csw(void)
{
  put_le32(&csw[0], CSW_SIGNATURE);
  put_le32(&csw[4], tag);
  put_le32(&csw[8], residue);
  csw[12] = csw_status;
  state = M_CSW;
  in_done = false;
  (void)usb_ep_transmit(USB_EP_MSC_IN, csw, CSW_LEN);
}

static void set_sense(uint8_t key, uint8_t asc)
{
  sense_key = key;
  sense_asc = asc;
}

/* Command failed: stall the data stage the host expects, then CSW. */
static void fail(uint8_t key, uint8_t asc)
{
  set_sense(key, asc);
  stats.errors++;
  csw_status = 1;
  residue = host_len;
  if (host_len > 0u) {
    stall_ep = (cbw[12] & 0x80u) ? USB_EP_MSC_IN : USB_EP_MSC_OUT;
    usb_ep_stall(stall_ep);
    state = M_STALL_WAIT;
  } else {
    send_csw();
  }
}

static void pass_no_data(void)
{
  set_sense(0, 0);
  csw_status = 0;
  residue = host_len;
  if (host_len > 0u) {          /* host expected data we do not have */
    stall_ep = (cbw[12] & 0x80u) ? USB_EP_MSC_IN : USB_EP_MSC_OUT;
    usb_ep_stall(stall_ep);
    state = M_STALL_WAIT;
  } else {
    send_csw();
  }
}

/* Short reply (<= 512 bytes) for an IN command. */
static void reply(const uint8_t *data, uint32_t len)
{
  if (!(cbw[12] & 0x80u) || host_len == 0u) {
    pass_no_data();
    return;
  }
  uint32_t n = (len < host_len) ? len : host_len;
  memcpy(blk, data, n);
  set_sense(0, 0);
  csw_status = 0;
  residue = host_len - n;
  blocks_left = 0;
  state = M_DATA_IN;
  in_done = false;
  (void)usb_ep_transmit(USB_EP_MSC_IN, blk, (uint16_t)n);
}

static bool read_block(uint32_t lba)
{
  if (disk == NULL || !disk->read(lba, blk)) {
    return false;
  }
  stats.blocks_read++;
  return true;
}

/* ------------------------------------------------------------------ */
/* SCSI                                                                */

static void scsi_inquiry(void)
{
  static const uint8_t inq[36] = {
    0x00,             /* direct-access block device */
    0x80,             /* removable */
    0x04, 0x02, 31, 0, 0, 0,
    'I', 'n', 'k', 'V', 'a', 'u', 'l', 't',
    'V', 'a', 'u', 'l', 't', ' ', 'D', 'r', 'i', 'v', 'e', ' ', ' ', ' ', ' ', ' ',
    '0', '.', '1', '3',
  };
  reply(inq, sizeof(inq));
}

static void scsi_request_sense(void)
{
  uint8_t s[18] = { 0 };
  s[0] = 0x70;
  s[2] = sense_key;
  s[7] = 10;
  s[12] = sense_asc;
  reply(s, sizeof(s));
  set_sense(0, 0);
}

static void scsi_mode_sense(bool ten)
{
  uint8_t m[8] = { 0 };
  uint8_t wp = write_protect ? 0x80u : 0x00u;
  if (ten) {
    m[1] = 6;        /* mode data length */
    m[3] = wp;
    reply(m, 8);
  } else {
    m[0] = 3;
    m[2] = wp;
    reply(m, 4);
  }
}

static void scsi_read_capacity(void)
{
  uint8_t c[8];
  put_be32(&c[0], disk->block_count - 1u);
  put_be32(&c[4], MSC_BLOCK_SIZE);
  reply(c, sizeof(c));
}

static void scsi_read_format_capacities(void)
{
  uint8_t c[12] = { 0 };
  c[3] = 8;
  put_be32(&c[4], disk->block_count);
  c[8] = 0x02;      /* formatted media */
  c[10] = (uint8_t)(MSC_BLOCK_SIZE >> 8);
  c[11] = (uint8_t)(MSC_BLOCK_SIZE & 0xFFu);
  reply(c, sizeof(c));
}

static void scsi_read10(void)
{
  uint32_t lba = be32(&cbw[15 + 2]);
  uint32_t count = be16(&cbw[15 + 7]);
  if (count == 0u) {
    pass_no_data();
    return;
  }
  if (lba + count > disk->block_count || lba + count < lba) {
    fail(SK_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE);
    return;
  }
  if (!(cbw[12] & 0x80u) || host_len < count * MSC_BLOCK_SIZE) {
    fail(SK_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
    return;
  }
  if (!read_block(lba)) {
    fail(SK_MEDIUM_ERROR, ASC_READ_ERROR);
    return;
  }
  set_sense(0, 0);
  csw_status = 0;
  residue = host_len - count * MSC_BLOCK_SIZE;
  cur_lba = lba;
  blocks_left = count - 1u;
  state = M_DATA_IN;
  in_done = false;
  (void)usb_ep_transmit(USB_EP_MSC_IN, blk, MSC_BLOCK_SIZE);
}

static void scsi_write10(void)
{
  uint32_t lba = be32(&cbw[15 + 2]);
  uint32_t count = be16(&cbw[15 + 7]);
  if (write_protect || disk->write == NULL) {
    fail(SK_DATA_PROTECT, ASC_WRITE_PROTECTED);
    return;
  }
  if (count == 0u) {
    pass_no_data();
    return;
  }
  if (lba + count > disk->block_count || lba + count < lba) {
    fail(SK_ILLEGAL_REQUEST, ASC_LBA_OUT_OF_RANGE);
    return;
  }
  if ((cbw[12] & 0x80u) || host_len < count * MSC_BLOCK_SIZE) {
    fail(SK_ILLEGAL_REQUEST, ASC_INVALID_FIELD);
    return;
  }
  set_sense(0, 0);
  csw_status = 0;
  residue = host_len - count * MSC_BLOCK_SIZE;
  cur_lba = lba;
  blocks_left = count;
  state = M_DATA_OUT;
  out_done = false;
  (void)usb_ep_receive(USB_EP_MSC_OUT, blk, MSC_BLOCK_SIZE);
}

static void handle_cbw(uint16_t len)
{
  if (len != CBW_LEN || le32(&cbw[0]) != CBW_SIGNATURE) {
    /* Invalid CBW: stall both endpoints until Reset Recovery. */
    usb_ep_stall(USB_EP_MSC_IN);
    usb_ep_stall(USB_EP_MSC_OUT);
    state = M_RESET_WAIT;
    return;
  }
  tag = le32(&cbw[4]);
  host_len = le32(&cbw[8]);
  uint8_t op = cbw[15];
  stats.commands++;
  stats.last_opcode = op;

  if (op == SCSI_INQUIRY) { scsi_inquiry(); return; }
  if (op == SCSI_REQUEST_SENSE) { scsi_request_sense(); return; }

  if (disk == NULL || !present) {
    if (op == SCSI_TEST_UNIT_READY) no_medium_answers++;   /* the computer's medium poll; reads failing do not count */
    fail(SK_NOT_READY, ASC_NO_MEDIUM);
    return;
  }
  if (unit_attention) {
    unit_attention = false;
    fail(SK_UNIT_ATTENTION, ASC_MEDIUM_CHANGED);
    return;
  }

  switch (op) {
    case SCSI_TEST_UNIT_READY:
    case SCSI_PREVENT_ALLOW:
    case SCSI_START_STOP_UNIT:
    case SCSI_VERIFY10:
    case SCSI_SYNC_CACHE10:
      pass_no_data();
      break;
    case SCSI_MODE_SENSE6:            scsi_mode_sense(false); break;
    case SCSI_MODE_SENSE10:           scsi_mode_sense(true); break;
    case SCSI_READ_CAPACITY10:        scsi_read_capacity(); break;
    case SCSI_READ_FORMAT_CAPACITIES: scsi_read_format_capacities(); break;
    case SCSI_READ10:                 scsi_read10(); break;
    case SCSI_WRITE10:                scsi_write10(); break;
    default:
      fail(SK_ILLEGAL_REQUEST, ASC_INVALID_OPCODE);
      break;
  }
}

/* ------------------------------------------------------------------ */
/* Main loop                                                           */

void usb_msc_poll(void)
{
  if (!configured) {
    return;
  }
  if (reset_req) {
    usb_lock();
    reset_req = false;
    cbw_ready = in_done = out_done = false;
    arm_cbw();
    usb_unlock();
    return;
  }

  switch (state) {
    case M_IDLE:
      if (cbw_ready) {
        cbw_ready = false;
        handle_cbw(cbw_len);
      }
      break;

    case M_DATA_IN:
      if (!in_done) break;
      in_done = false;
      if (blocks_left > 0u) {
        cur_lba++;
        blocks_left--;
        if (!read_block(cur_lba)) {
          /* Data already partly sent: report the failure in the CSW. */
          set_sense(SK_MEDIUM_ERROR, ASC_READ_ERROR);
          stats.errors++;
          csw_status = 1;
          residue += (blocks_left + 1u) * MSC_BLOCK_SIZE;
          stall_ep = USB_EP_MSC_IN;
          usb_ep_stall(stall_ep);
          state = M_STALL_WAIT;
          break;
        }
        (void)usb_ep_transmit(USB_EP_MSC_IN, blk, MSC_BLOCK_SIZE);
      } else if (residue > 0u) {
        stall_ep = USB_EP_MSC_IN;     /* less data than the host asked for */
        usb_ep_stall(stall_ep);
        state = M_STALL_WAIT;
      } else {
        send_csw();
      }
      break;

    case M_DATA_OUT:
      if (!out_done) break;
      out_done = false;
      if (!disk->write(cur_lba, blk)) {
        set_sense(SK_MEDIUM_ERROR, ASC_WRITE_ERROR);
        stats.errors++;
        csw_status = 1;
      } else {
        stats.blocks_written++;
      }
      cur_lba++;
      if (--blocks_left > 0u) {
        (void)usb_ep_receive(USB_EP_MSC_OUT, blk, MSC_BLOCK_SIZE);
      } else {
        send_csw();
      }
      break;

    case M_STALL_WAIT:
      if (!usb_ep_is_halted(stall_ep)) {
        send_csw();
      }
      break;

    case M_CSW:
      if (in_done) {
        in_done = false;
        usb_lock();
        arm_cbw();
        usb_unlock();
      }
      break;

    case M_RESET_WAIT:
      break;   /* left by BOT reset (reset_req) */
  }
}

void usb_msc_set_disk(const msc_disk_t *d)
{
  disk = d;
}

void usb_msc_set_present(bool p)
{
  if (p && !present) {
    unit_attention = true;
  }
  present = p;
}

bool usb_msc_present(void) { return present && disk != NULL; }
uint32_t usb_msc_no_medium_answers(void) { return no_medium_answers; }
void usb_msc_set_write_protect(bool wp) { write_protect = wp; }
bool usb_msc_write_protected(void) { return write_protect || disk == NULL || disk->write == NULL; }
void usb_msc_get_stats(msc_stats_t *st) { *st = stats; }
