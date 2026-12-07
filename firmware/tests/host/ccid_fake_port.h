/* Fake platform for the smart-card host tests and fuzz targets: piv_port.h with an
 * in-memory slot store and OpenSSL crypto, plus oracle hooks. */
#ifndef CCID_FAKE_PORT_H
#define CCID_FAKE_PORT_H

#include <stdbool.h>
#include <stdint.h>

#include "piv_port.h"

extern bool present;        /* card present (vault unlocked) */
extern bool stored;         /* a slot record exists */
extern piv_slot_t store;    /* the stored slot */
extern uint8_t store_d[32]; /* the stored private scalar (oracle: must never appear in an answer) */
extern int saves;           /* successful store writes */
extern int sign_calls;      /* piv_port_sign calls (oracle: only after an approval) */
extern bool fail_saves;     /* simulate flash write failures */

#endif /* CCID_FAKE_PORT_H */
