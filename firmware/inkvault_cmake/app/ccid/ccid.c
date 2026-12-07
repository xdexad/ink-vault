/* CCID message layer, see ccid.h. */
#include "ccid.h"

#include <string.h>

#include "piv.h"
#include "piv_port.h"

/* ATR: TS 3B, T0 88 (TD1 follows, 8 historical bytes), TD1 80 (TD2 follows,
 * T=0), TD2 01 (T=1), historical "InkVault", TCK (XOR of T0..TCK = 0). */
static const uint8_t ATR[] = { 0x3B, 0x88, 0x80, 0x01, 'I', 'n', 'k', 'V', 'a', 'u', 'l', 't', 0x00 };
static uint8_t atr[sizeof(ATR)];

/* T=1 protocol data for Get/SetParameters: Fi/Di 11, TCCKS 10, guard 0,
 * BWI/CWI 4D, no clock stop, IFSC FE, NAD 0. */
static const uint8_t T1_PARAMS[7] = { 0x11, 0x10, 0x00, 0x4D, 0x00, 0xFE, 0x00 };

static uint16_t fail(uint8_t *out, uint8_t answer_type, uint8_t seq, uint8_t error);

static struct {
  bool powered;
  bool pending;
  uint8_t seq;          /* bSeq of the pending XfrBlock */
} c;

const uint8_t *ccid_atr(uint8_t *len)
{
  *len = (uint8_t)sizeof(atr);
  return atr;
}

void ccid_init(void)
{
  memcpy(atr, ATR, sizeof(ATR));
  uint8_t x = 0;
  for (size_t i = 1; i + 1u < sizeof(atr); i++) x ^= atr[i];
  atr[sizeof(atr) - 1u] = x;
  memset(&c, 0, sizeof(c));
  piv_reset();
}

bool ccid_busy(void)
{
  return c.pending;
}

bool ccid_powered(void)
{
  return c.powered;
}

void ccid_card_removed(void)
{
  c.powered = false;
  c.pending = false;
  piv_reset();
}

uint16_t ccid_cancel(uint8_t *out)
{
  if (!c.pending) return 0;
  c.pending = false;
  piv_cancel();
  return fail(out, CCID_RDR_DATA_BLOCK, c.seq, CCID_ERR_ABORTED);
}

static uint8_t icc_status(void)
{
  if (!piv_port_present()) return CCID_ICC_ABSENT;
  return c.powered ? CCID_ICC_ACTIVE : CCID_ICC_INACTIVE;
}

static uint16_t hdr(uint8_t *out, uint8_t type, uint16_t dlen, uint8_t seq, uint8_t status, uint8_t error,
                    uint8_t specific)
{
  out[0] = type;
  out[1] = (uint8_t)dlen;
  out[2] = (uint8_t)(dlen >> 8);
  out[3] = 0;
  out[4] = 0;
  out[5] = 0;            /* bSlot */
  out[6] = seq;
  out[7] = status;
  out[8] = error;
  out[9] = specific;
  return (uint16_t)(CCID_HDR + dlen);
}

static uint16_t slot_status(uint8_t *out, uint8_t seq, uint8_t cmd_status, uint8_t error)
{
  return hdr(out, CCID_RDR_SLOT_STATUS, 0, seq, (uint8_t)(icc_status() | cmd_status), error, 0);
}

static uint16_t fail(uint8_t *out, uint8_t answer_type, uint8_t seq, uint8_t error)
{
  return hdr(out, answer_type, 0, seq, (uint8_t)(icc_status() | CCID_CMD_FAILED), error, 0);
}

static uint16_t params(uint8_t *out, uint8_t seq)
{
  memcpy(out + CCID_HDR, T1_PARAMS, sizeof(T1_PARAMS));
  return hdr(out, CCID_RDR_PARAMS, sizeof(T1_PARAMS), seq, icc_status(), 0, 0x01 /* T=1 */);
}

uint16_t ccid_handle(const uint8_t *msg, uint16_t len, uint8_t *out)
{
  if (len < CCID_HDR) return 0;                  /* not a message: no answer possible */
  uint8_t type = msg[0];
  uint32_t dlen = (uint32_t)msg[1] | ((uint32_t)msg[2] << 8) | ((uint32_t)msg[3] << 16) | ((uint32_t)msg[4] << 24);
  uint8_t slot = msg[5];
  uint8_t seq = msg[6];
  uint8_t answer = CCID_RDR_SLOT_STATUS;
  if (type == CCID_PC_POWER_ON || type == CCID_PC_XFR_BLOCK) answer = CCID_RDR_DATA_BLOCK;
  else if (type == CCID_PC_GET_PARAMS || type == CCID_PC_SET_PARAMS || type == CCID_PC_RESET_PARAMS) answer = CCID_RDR_PARAMS;
  else if (type == CCID_PC_ESCAPE) answer = CCID_RDR_ESCAPE;

  if (dlen != (uint32_t)(len - CCID_HDR)) return fail(out, answer, seq, CCID_ERR_BAD_LENGTH);
  if (slot != 0u) return fail(out, answer, seq, CCID_ERR_BAD_SLOT);
  if (c.pending && type != CCID_PC_SLOT_STATUS) return fail(out, answer, seq, CCID_ERR_BUSY);
  if (!piv_port_present()) c.powered = false;

  switch (type) {
    case CCID_PC_POWER_ON: {
      if (!piv_port_present()) return fail(out, answer, seq, CCID_ERR_ICC_MUTE);
      c.powered = true;
      piv_reset();
      memcpy(out + CCID_HDR, atr, sizeof(atr));
      return hdr(out, CCID_RDR_DATA_BLOCK, sizeof(atr), seq, CCID_ICC_ACTIVE, 0, 0);
    }
    case CCID_PC_POWER_OFF:
      c.powered = false;
      piv_reset();
      return slot_status(out, seq, 0, 0);
    case CCID_PC_SLOT_STATUS:
      return slot_status(out, seq, 0, 0);
    case CCID_PC_ABORT:
      return slot_status(out, seq, 0, 0);
    case CCID_PC_GET_PARAMS:
    case CCID_PC_RESET_PARAMS:
      if (!piv_port_present()) return fail(out, answer, seq, CCID_ERR_ICC_MUTE);
      return params(out, seq);
    case CCID_PC_SET_PARAMS:
      if (!piv_port_present()) return fail(out, answer, seq, CCID_ERR_ICC_MUTE);
      if (msg[7] != 0x01u) return fail(out, answer, seq, 7 /* offset of bProtocolNum */);
      return params(out, seq);
    case CCID_PC_XFR_BLOCK: {
      if (!piv_port_present() || !c.powered) return fail(out, answer, seq, CCID_ERR_ICC_MUTE);
      uint16_t rl = 0;
      piv_status_t st = piv_apdu(msg + CCID_HDR, (uint16_t)dlen, out + CCID_HDR, &rl);
      if (st == PIV_PENDING) {
        c.pending = true;
        c.seq = seq;
        return 0;
      }
      return hdr(out, CCID_RDR_DATA_BLOCK, rl, seq, CCID_ICC_ACTIVE, 0, 0);
    }
    default:
      return fail(out, answer, seq, CCID_ERR_NOT_SUPPORTED);
  }
}

uint16_t ccid_time_extension(uint8_t *out)
{
  return hdr(out, CCID_RDR_DATA_BLOCK, 0, c.seq, (uint8_t)(icc_status() | CCID_CMD_TIME_EXT), 0x01, 0);
}

uint16_t ccid_resume(bool allowed, uint8_t *out)
{
  if (!c.pending) return 0;
  c.pending = false;
  uint16_t rl = 0;
  if (!piv_port_present()) {
    piv_resume(false, out + CCID_HDR, &rl);
    c.powered = false;
    return fail(out, CCID_RDR_DATA_BLOCK, c.seq, CCID_ERR_ICC_MUTE);
  }
  piv_resume(allowed, out + CCID_HDR, &rl);
  return hdr(out, CCID_RDR_DATA_BLOCK, rl, c.seq, CCID_ICC_ACTIVE, 0, 0);
}
