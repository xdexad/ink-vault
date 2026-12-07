/* USB CCID (rev 1.1) message layer for the smart-card mode: one slot, an
 * always-built-in "card" (the PIV applet), APDU-level exchange (short APDUs).
 *
 * Plain C, no HAL: ccid_usb.c moves the bulk messages, the host tests feed
 * messages directly. Card present <=> the vault is unlocked (piv_port_present).
 *
 * Messages handled: IccPowerOn (ATR), IccPowerOff, GetSlotStatus, XfrBlock,
 * GetParameters / SetParameters / ResetParameters (fixed T=1 values), Abort;
 * everything else fails with CMD_NOT_SUPPORTED. While the owner decides on a
 * PIV operation, XfrBlock is pending: the transport sends time extensions
 * (ccid_time_extension) and the final answer from ccid_resume(). */
#ifndef CCID_H
#define CCID_H

#include <stdbool.h>
#include <stdint.h>

#define CCID_HDR          10u
#define CCID_MSG_MAX      (CCID_HDR + 261u)   /* dwMaxCCIDMessageLength: short APDU + header */

/* PC_to_RDR */
#define CCID_PC_SET_PARAMS     0x61u
#define CCID_PC_POWER_ON       0x62u
#define CCID_PC_POWER_OFF      0x63u
#define CCID_PC_SLOT_STATUS    0x65u
#define CCID_PC_ESCAPE         0x6Bu
#define CCID_PC_GET_PARAMS     0x6Cu
#define CCID_PC_RESET_PARAMS   0x6Du
#define CCID_PC_XFR_BLOCK      0x6Fu
#define CCID_PC_ABORT          0x72u
/* RDR_to_PC */
#define CCID_RDR_DATA_BLOCK    0x80u
#define CCID_RDR_SLOT_STATUS   0x81u
#define CCID_RDR_PARAMS        0x82u
#define CCID_RDR_ESCAPE        0x83u

/* bStatus: bmICCStatus (bits 0-1) | bmCommandStatus (bits 6-7) */
#define CCID_ICC_ACTIVE        0x00u
#define CCID_ICC_INACTIVE      0x01u
#define CCID_ICC_ABSENT        0x02u
#define CCID_CMD_FAILED        0x40u
#define CCID_CMD_TIME_EXT      0x80u
/* bError */
#define CCID_ERR_NOT_SUPPORTED 0x00u
#define CCID_ERR_BAD_LENGTH    0x01u
#define CCID_ERR_BAD_SLOT      0x05u
#define CCID_ERR_ICC_MUTE      0xFEu
#define CCID_ERR_BUSY          0xE0u   /* CMD_SLOT_BUSY */
#define CCID_ERR_ABORTED       0xFFu   /* CMD_ABORTED */

void ccid_init(void);
/* Process one complete PC_to_RDR message. Returns the length of the answer
 * written to out (CCID_MSG_MAX bytes), or 0 if the command is pending. */
uint16_t ccid_handle(const uint8_t *msg, uint16_t len, uint8_t *out);
bool ccid_busy(void);
/* Time-extension answer for the pending XfrBlock (bError = multiplier). */
uint16_t ccid_time_extension(uint8_t *out);
/* Finish the pending XfrBlock (owner allowed / refused / timed out). */
uint16_t ccid_resume(bool allowed, uint8_t *out);
/* Cancel the pending XfrBlock (host Abort / IccPowerOff / new request): the
 * PIV operation is dropped, the answer is a failed DataBlock with CMD_ABORTED.
 * Returns 0 if nothing was pending. */
uint16_t ccid_cancel(uint8_t *out);
/* The vault locked: the card is "removed" (power off, PIV state forgotten). */
void ccid_card_removed(void);
/* Card powered (an IccPowerOn since insertion). */
bool ccid_powered(void);

/* The ATR of the virtual card (for tests and the console). */
const uint8_t *ccid_atr(uint8_t *len);

#endif /* CCID_H */
