/* CRC-32 (IEEE 802.3, reflected, poly 0xEDB88320), used for torn-write
 * detection of flash records. Not a security check (AES-GCM tags are). */
#ifndef CRC32_H
#define CRC32_H

#include <stddef.h>
#include <stdint.h>

uint32_t crc32_update(uint32_t crc, const void *data, size_t len);   /* start with 0 */

#endif /* CRC32_H */
