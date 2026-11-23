/* Companion link: request/response protocol with the host tool over the
 * "InkVault Companion" USB CDC port. Specification: firmware/LINK_PROTOCOL.md. */
#ifndef LINK_H
#define LINK_H

#include <stdint.h>

#define LINK_PROTO_VERSION  1u
#define LINK_MAX_PAYLOAD    256u

/* Commands (requests); a response carries cmd | 0x80. */
#define LINK_CMD_PING       0x01u
#define LINK_CMD_GET_INFO   0x02u
#define LINK_CMD_GET_TIME   0x03u
#define LINK_CMD_SET_TIME   0x04u
#define LINK_CMD_ENTER_DFU  0x05u   /* development builds: reboot into ROM USB DFU */
#define LINK_RSP_BAD_FRAME  0xFFu   /* answer to a frame that failed COBS/CRC */

/* Status byte, first byte of every response payload. */
#define LINK_OK             0u
#define LINK_ERR_UNKNOWN    1u
#define LINK_ERR_LENGTH     2u
#define LINK_ERR_FRAME      3u
#define LINK_ERR_DENIED     4u
#define LINK_ERR_VALUE      5u
#define LINK_ERR_BUSY       6u

typedef struct {
  uint32_t frames_ok;
  uint32_t frames_bad;
  uint32_t overflows;
} link_stats_t;

/* Call from the main loop: reads the CDC port, answers complete frames. */
void link_poll(void);
void link_get_stats(link_stats_t *st);

#endif /* LINK_H */
