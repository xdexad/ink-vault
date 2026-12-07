/* COBS (Consistent Overhead Byte Stuffing) and CRC-16/CCITT-FALSE for the
 * companion link framing. Pure C, no hardware dependencies (host-tested). */
#ifndef LINK_COBS_H
#define LINK_COBS_H

#include <stddef.h>
#include <stdint.h>

/* Worst-case encoded size of n bytes (without the 0x00 delimiter). */
#define COBS_MAX_ENCODED(n) ((n) + ((n) / 254u) + 1u)

/* Encode len bytes; out must hold COBS_MAX_ENCODED(len). Returns the
 * encoded length (no zero bytes in the output, no delimiter appended). */
size_t cobs_encode(const uint8_t *in, size_t len, uint8_t *out);
/* Decode len bytes (without the delimiter) into out (>= len bytes).
 * Returns the decoded length, or (size_t)-1 if the input is malformed. */
size_t cobs_decode(const uint8_t *in, size_t len, uint8_t *out);
/* Same, but never writes more than max bytes: (size_t)-1 if the decoded
 * data would not fit (decode received frames with this one). */
size_t cobs_decode_max(const uint8_t *in, size_t len, uint8_t *out, size_t max);

/* CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection, no xorout.
 * Check value for "123456789" is 0x29B1. */
uint16_t crc16_ccitt(const uint8_t *data, size_t len);

#endif /* LINK_COBS_H */
