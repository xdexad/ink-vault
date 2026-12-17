/* Fake platform for the smart-card host tests and fuzz targets: piv_port.h with an
 * in-memory slot store and OpenSSL crypto, plus oracle hooks. */
#ifndef CCID_FAKE_PORT_H
#define CCID_FAKE_PORT_H

#include <stdbool.h>
#include <stdint.h>

#include "piv_port.h"

extern bool present;                    /* card present (vault unlocked) */
extern bool stored[PIV_SLOTS];          /* a slot record exists (0 = 9A, 1 = 9C, 2 = 9D) */
extern piv_slot_t store[PIV_SLOTS];     /* the stored slots */
extern uint8_t store_d[PIV_SLOTS][PIV_KEY_MAX];  /* the stored private scalars (oracle: never in an answer) */
extern bool pins_stored;                /* PIN / PUK record exists */
extern piv_pins_t pins;                 /* the stored PIN / PUK (defaults until pins_stored) */
extern int ecdh_calls;                  /* piv_port_ecdh calls (oracle: only after an approval) */

/* Forget everything stored (no keys, default PIN / PUK). */
void fake_store_clear(void);
extern int saves;           /* successful store writes */
extern int sign_calls;      /* piv_port_sign calls (oracle: only after an approval) */
extern bool fail_saves;     /* simulate flash write failures */

#endif /* CCID_FAKE_PORT_H */
