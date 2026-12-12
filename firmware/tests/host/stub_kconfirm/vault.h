#ifndef VAULT_H
#define VAULT_H
typedef enum { VAULT_NONE = 0, VAULT_LOCKED, VAULT_UNLOCKED } vault_state_t;
vault_state_t vault_state(void);
#endif
