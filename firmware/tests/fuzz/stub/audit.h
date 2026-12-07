/* fuzz stub of vault/audit.h (fill audit log): the record is checked for secrets by stub/fuzz_stubs.c */
#ifndef FUZZ_AUDIT_H
#define FUZZ_AUDIT_H
#include "fuzz_stubs.h"
enum { AUDIT_TYPED = 1, AUDIT_PARTIAL, AUDIT_NOTHING, AUDIT_REFUSED, AUDIT_BLOCKED, AUDIT_NOENTRY, AUDIT_TIMEOUT,
       AUDIT_STEP, AUDIT_MOVED, AUDIT_MANUAL, AUDIT_PW_SAVED, AUDIT_PW_KEPT };
void audit_add(uint8_t result, uint8_t reason, uint8_t kind, const char *domain, const char *title,
               const uint8_t *types, uint8_t n, uint16_t done, uint8_t step, const char *note);
#endif
