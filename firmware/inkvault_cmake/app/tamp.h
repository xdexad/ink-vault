/* Tamper detection (TAMP, runtime only: nothing is written to option bytes;
 * the TAMP configuration lives in the RTC domain and is cleared with it).
 *
 * Enabled internal tamper sources, all in confirmed mode:
 *   ITAMP4  HSE clock failure (clock security system on)
 *   ITAMP5  RTC calendar overflow
 *   ITAMP9  cryptographic peripheral fault (SAES, AES, PKA, RNG)
 * Not enabled: ITAMP3 (LSE monitor: PC13 transitions disturb the LSE on this
 * silicon, errata ES0677, so it would fire without an attack) and ITAMP6
 * (debug access: the development board is flashed over SWD; 'tamp test
 * debug' enables it until the next start). The board has no free tamper
 * input pin; an enclosure switch is simulated ('tamp test ext').
 *
 * On a detection the hardware erases the device secrets at once: backup
 * registers, SRAM2 (the vault key and the RAM disk live there, see
 * secret_ram.h), the instruction cache and the SAES/AES/HASH/PKA state.
 * The interrupt then clears the flag, notes whether the erase really
 * happened (canary words in a backup register and in SRAM2), stores a short
 * record in backup registers 21..23 and wipes all of SRAM with the fault
 * trap's hardware erase before a reset. The next start shows the record. */
#ifndef TAMP_H
#define TAMP_H

#include <stdbool.h>
#include <stdint.h>

typedef struct {
  uint32_t sources;     /* TAMP_SR bits of the event */
  uint32_t unix_s;      /* RTC time of the event, 0 = clock not set */
  bool simulated;       /* 'tamp test ext' */
  bool at_boot;         /* flag found at start (event during reset or Standby) */
  bool via_fault;       /* the fault trap found the flag first */
  bool bkp_erased;      /* the backup-register canary read 0 after the event */
  bool sram2_erased;    /* the SRAM2 canary read 0 after the event */
} tamp_record_t;

/* Call once at start, after rtc_clock_init() and fault_init() and before
 * anything uses a SECRET_RAM buffer: clears a pending flag, collects the
 * record of the last event, zeroes SRAM2, enables the sources.
 * Returns true if there is a record. */
bool tamp_init(void);
const tamp_record_t *tamp_last(void);
void tamp_forget(void);
/* One or two console lines describing a record. */
void tamp_print(const tamp_record_t *r);
uint32_t tamp_enabled_sources(void);
uint32_t tamp_status(void);
/* Comma-separated names of TAMP_SR bits, e.g. "RTC overflow". */
const char *tamp_source_names(uint32_t sr, char *buf, uint32_t len);
/* Fault trap: a tamper flag may be the cause of the fault (blocked SRAM2);
 * keep its record and clear it so the backup registers are writable. */
void tamp_note_from_fault(void);

/* Console tests (development builds). */
void tamp_test_ext(void) __attribute__((noreturn));   /* hardware erase (BKERASE) + response */
bool tamp_test_rtc_overflow(void);                    /* calendar to 2099-12-31 23:59:58 */
void tamp_test_debug(void);                           /* ITAMP6 on until the next start */

#endif
