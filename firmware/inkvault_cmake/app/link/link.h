/* Companion link: request/response protocol with the host tool over the
 * "InkVault Companion" USB CDC port. */
#ifndef LINK_H
#define LINK_H

#include <stdint.h>

#define LINK_PROTO_VERSION  10u
#define LINK_MAX_PAYLOAD    256u

/* Commands (requests); a response carries cmd | 0x80. */
#define LINK_CMD_PING       0x01u
#define LINK_CMD_GET_INFO   0x02u
#define LINK_CMD_GET_TIME   0x03u
#define LINK_CMD_SET_TIME   0x04u
#define LINK_CMD_ENTER_DFU  0x05u   /* reboot into ROM USB DFU (confirmed on the device) */
#define LINK_CMD_LOCK       0x06u   /* v2: lock the vault now */
#define LINK_CMD_POLL       0x07u   /* v2: outcome of the pending request */
#define LINK_CMD_CANCEL     0x08u   /* v2: withdraw the pending request */
#define LINK_CMD_SESSION    0x10u   /* v2: ask the owner for access (confirmed) */
#define LINK_CMD_LIST       0x11u   /* v2: entry ids, types, field flags, titles */
#define LINK_CMD_GET        0x12u   /* v2: public fields of one entry */
#define LINK_CMD_PUT        0x13u   /* v2: add / change an entry (confirmed) */
#define LINK_CMD_DELETE     0x14u   /* v2: delete an entry (confirmed) */
#define LINK_CMD_BACKUP     0x15u   /* v3: start an encrypted backup (confirmed) -> header */
#define LINK_CMD_BACKUP_READ 0x16u  /* v3: record n of the running backup */
#define LINK_CMD_RESTORE    0x17u   /* v3: start a restore from a header (confirmed, words) */
#define LINK_CMD_RESTORE_WRITE 0x18u /* v3: pass u8, index u32, record: check / apply */
#define LINK_CMD_IMPORT     0x19u   /* v5: count u16: one confirmation for that many new entries */
#define LINK_CMD_APPEND     0x1Au   /* v6: id u16, tag u8, bytes: grow the notes of the entry just added */
#define LINK_CMD_FILL_BEGIN 0x20u   /* v4: fill request (policy + owner) */
#define LINK_CMD_FILL_FIELD 0x21u   /* v4: type one allowed field */
#define LINK_CMD_FILL_END   0x22u   /* v4: end the fill */
#define LINK_CMD_AUDIT_READ 0x23u   /* v4: audit records after a number (session) */
#define LINK_CMD_FILL_CONTINUE 0x25u /* v4: next guarded chunk of a secret field */
#define LINK_CMD_SETTINGS_GET 0x26u  /* v4: device settings (nothing secret, no session) */
#define LINK_CMD_SETTINGS_SET 0x27u  /* v4: change one setting, confirmed on the device */
#define LINK_CMD_FILL_STEP  0x28u   /* v4: next page of a flow grant */
#define LINK_CMD_HOST_STATUS 0x29u  /* v4: CPU/RAM + notice codes for the idle screen (not activity) */
#define LINK_CMD_PAIR_COMMIT 0x30u  /* v4: host commitment H -> dev_pub */
#define LINK_CMD_SECURE     0x31u   /* v4: encrypted inner command */
#define LINK_CMD_PAIR_REVEAL 0x32u  /* v4: host_pub -> SAS on the device, confirmed */
#define LINK_CMD_PAIR_RESUME 0x33u  /* v5: paired computer's id + nonce -> device nonce (no confirmation) */
#define LINK_CMD_DEVICE_PROOF 0x34u /* v7: challenge (32) -> proof key + signature (crypto/devproof.h) */
#define LINK_CMD_BOOT_UPDATE 0x35u  /* v8: bootloader self-update (bootupd.h): begin / write / check / install */
#define LINK_CMD_HOST_PAGE  0x36u   /* v9: the computer's status page with its own words (SECURE only, host_page.h) */
#define LINK_RSP_BAD_FRAME  0xFFu   /* answer to a frame that failed COBS/CRC */

/* Field tag of PUT outside the entry fields: let the device generate the
 * password with its generator settings (the host never sees it). */
#define LINK_FIELD_GEN_PASSWORD 0x80u

/* Entry flags of LIST / GET. */
#define LINK_EF_PASSWORD    0x01u
#define LINK_EF_TOTP        0x02u
#define LINK_EF_USER        0x04u
#define LINK_EF_URL         0x08u
#define LINK_EF_NOTES       0x10u
#define LINK_EF_TRUNCATED   0x40u   /* GET: some public fields did not fit */
#define LINK_EF_ERROR       0x80u   /* LIST: record could not be decrypted */

/* Status byte, first byte of every response payload. */
#define LINK_OK             0u
#define LINK_ERR_UNKNOWN    1u
#define LINK_ERR_LENGTH     2u
#define LINK_ERR_FRAME      3u
#define LINK_ERR_DENIED     4u
#define LINK_ERR_VALUE      5u
#define LINK_ERR_BUSY       6u    /* another request pending / screen busy */
#define LINK_PENDING        7u    /* v2: shown on the device, poll for the outcome */
#define LINK_ERR_LOCKED     8u    /* v2: vault locked (or none) */
#define LINK_ERR_NO_SESSION 9u    /* v2: SESSION first */
#define LINK_ERR_NOT_FOUND  10u   /* v2: no such entry */
#define LINK_ERR_FULL       11u   /* v2: vault full */
#define LINK_ERR_NO_REQUEST 12u   /* v2: POLL without a request */
#define LINK_ERR_DEVICE     13u   /* v2: flash / crypto error */
#define LINK_ERR_NO_KEY     14u   /* v3: no backup words set up on the device */
#define LINK_ERR_AUTH       15u   /* v3: backup does not authenticate (wrong key / damaged) */
#define LINK_ERR_NO_FILL    16u   /* v4: no active fill (unknown id, ended, expired) */
#define LINK_ERR_NOT_PAIRED 17u   /* v4: must be sent inside SECURE */

typedef struct {
  uint32_t frames_ok;
  uint32_t frames_bad;
  uint32_t overflows;
  uint32_t slowest_ms;     /* longest frame handling (inner command of SECURE frames included) */
  uint8_t slowest_cmd;     /* its command (the inner one for SECURE) */
} link_stats_t;

/* Call from the main loop: reads the CDC port, answers complete frames. */
void link_poll(void);
void link_get_stats(link_stats_t *st);

#endif /* LINK_H */
