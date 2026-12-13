/* Device proof (kernel): an answer that only this chip can give.
 *
 * A P-256 key pair is derived from the chip's hardware unique key (SAES with DHUK, as the device
 * fingerprint, devfp.h), so it is the same at every start and on no other chip, and no software or
 * debugger can read its private half. A computer that paired with the device keeps the public key; later it
 * sends a random challenge and checks the signature, also while the vault is locked, before the PIN is
 * typed. A look-alike that shows a copied fingerprint picture cannot answer.
 *
 * The signature covers SHA-256("InkVault device proof v1" || challenge): the key signs nothing else. */
#ifndef DEVPROOF_H
#define DEVPROOF_H

#include <stdbool.h>
#include <stdint.h>

#define DEVPROOF_CHALLENGE  32u
#define DEVPROOF_PUB        65u                       /* 0x04 || X || Y */
#define DEVPROOF_ANSWER     (DEVPROOF_PUB + 64u)      /* pub || r || s */

/* Kernel call: answer = public key, then the signature (r, s) of the challenge. */
bool devproof_answer(const uint8_t challenge[DEVPROOF_CHALLENGE], uint8_t answer[DEVPROOF_ANSWER]);

#endif
