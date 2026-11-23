/* Non-volatile memory for the vault: flash bank 2 only (64 pages x 8 KB at
 * 0x0808 0000). Bank 1 holds the firmware and is never touched here.
 *
 * Flash rules (RM0522 ch. 6): 8 KB erase pages, 10 k cycles, programming
 * unit = 16 bytes (128-bit word + 9-bit ECC), each unit is written once per
 * erase. Reading a unit whose write was interrupted may raise an ECC double
 * error (NMI); the NMI handler here records it and nvm_read() fails instead
 * of hanging. Offsets below are relative to the start of bank 2.
 *
 * Blocking: page erase takes milliseconds, a 16-byte write microseconds; the
 * CPU keeps running from bank 1 meanwhile (read-while-write across banks). */
#ifndef NVM_H
#define NVM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define NVM_BASE        0x08080000u
#define NVM_PAGE_SIZE   8192u
#define NVM_PAGES       64u
#define NVM_SIZE        (NVM_PAGE_SIZE * NVM_PAGES)
#define NVM_UNIT        16u

typedef enum {
  NVM_OK = 0,
  NVM_ERR_RANGE,        /* outside bank 2 / not aligned to 16 bytes */
  NVM_ERR_NOT_ERASED,   /* target unit already programmed */
  NVM_ERR_FLASH,        /* flash controller error flag */
  NVM_ERR_TIMEOUT,
  NVM_ERR_ECC,          /* uncorrectable ECC error while reading */
  NVM_ERR_VERIFY,       /* read-back differs */
} nvm_status_t;

typedef struct {
  uint32_t erases;
  uint32_t units_written;
  uint32_t ecc_corrected;
  uint32_t ecc_errors;
  uint32_t last_ecc_addr;
  uint32_t last_flash_error;  /* FLASH_SR error bits */
} nvm_stats_t;

nvm_status_t nvm_erase_page(uint32_t page);
/* Program len bytes (multiple of 16) at a 16-byte aligned offset; every
 * target unit must be erased. Verifies the result. */
nvm_status_t nvm_program(uint32_t offset, const void *data, size_t len);
/* Copy out, failing on an uncorrectable ECC error. */
nvm_status_t nvm_read(uint32_t offset, void *buf, size_t len);
/* True if [offset, offset+len) reads as 0xFF everywhere. */
bool nvm_is_erased(uint32_t offset, size_t len);
const char *nvm_status_name(nvm_status_t s);
void nvm_get_stats(nvm_stats_t *st);

#endif /* NVM_H */
