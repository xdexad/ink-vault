/* Companion link: request/response protocol with the host tool over the
 * "InkVault Companion" USB CDC port. Specification: firmware/LINK_PROTOCOL.md. */
#ifndef LINK_H
#define LINK_H

#include <stdint.h>

#define LINK_PROTO_VERSION  3u
#define LINK_MAX_PAYLOAD    256u

/* Commands (requests); a response carries cmd | 0x80. */
#define LINK_CMD_PING       0x01u
#define LINK_CMD_GET_INFO   0x02u
#define LINK_CMD_GET_TIME   0x03u
#define LINK_CMD_SET_TIME   0x04u
#define LINK_CMD_ENTER_DFU  0x05u   /* development builds: reboot into ROM USB DFU */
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

typedef struct {
  uint32_t frames_ok;
  uint32_t frames_bad;
  uint32_t overflows;
} link_stats_t;

/* Call from the main loop: reads the CDC port, answers complete frames. */
void link_poll(void);
void link_get_stats(link_stats_t *st);

#endif /* LINK_H */
