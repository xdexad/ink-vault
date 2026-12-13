/* FIDO2 / CTAP2 authenticator (kernel): passkeys and security-key logins with ES256 (P-256, the PKA).
 *
 * Commands: authenticatorGetInfo, MakeCredential, GetAssertion, GetNextAssertion, Selection. No clientPIN:
 * user verification is built in, it is the vault unlocked with the device PIN (makeCredential and
 * getAssertion are refused while the vault is locked). User presence is a B4 hold on the device, seen by the
 * kernel (kconfirm.h, KC_OP_FIDO) with the site's name in the kernel's band.
 *
 * Keys are never stored. A credential id carries a random nonce and a MAC; the private key is
 * HMAC(master, rpIdHash || nonce), master = HMAC(vault key, SAES-DHUK of a fixed label): only this chip with
 * this vault can use it, and a vault wipe ends every credential (that is the reset). Discoverable
 * credentials (passkeys) are also written to the vault as entries of type ENTRY_PASSKEY (relying party, user
 * name, user handle, credential id: nothing secret), shown in the entry list and deleted there. They never go
 * into a backup. Attestation: "packed" self attestation (no certificate, no device-wide key); the signature
 * counter is always 0 (nothing written per login).
 *
 * The transport (CTAPHID over a USB HID interface, fido_hid.c) is application code; it calls
 * fido_request() and, after the owner's answer, fido_resume(). */
#ifndef FIDO_AUTH_H
#define FIDO_AUTH_H

#include <stdbool.h>
#include <stdint.h>

#define FIDO_MSG_MAX       1200u   /* CTAP2 message, request and response (maxMsgSize in getInfo) */
#define FIDO_CRED_ID_LEN   50u     /* version, flags, nonce 32, MAC 16 */
#define FIDO_SHOW          32u     /* characters of the site / user name the screen gets */

/* CTAP2 status codes used here */
#define CTAP2_OK                       0x00u
#define CTAP1_ERR_INVALID_COMMAND      0x01u
#define CTAP1_ERR_INVALID_PARAMETER    0x02u
#define CTAP1_ERR_INVALID_LENGTH       0x03u
#define CTAP2_ERR_CBOR_UNEXPECTED_TYPE 0x11u
#define CTAP2_ERR_INVALID_CBOR         0x12u
#define CTAP2_ERR_MISSING_PARAMETER    0x14u
#define CTAP2_ERR_LIMIT_EXCEEDED       0x15u
#define CTAP2_ERR_CREDENTIAL_EXCLUDED  0x19u
#define CTAP2_ERR_UNSUPPORTED_ALGORITHM 0x26u
#define CTAP2_ERR_OPERATION_DENIED     0x27u
#define CTAP2_ERR_KEY_STORE_FULL       0x28u
#define CTAP2_ERR_UNSUPPORTED_OPTION   0x2Bu
#define CTAP2_ERR_INVALID_OPTION       0x2Cu
#define CTAP2_ERR_KEEPALIVE_CANCEL     0x2Du
#define CTAP2_ERR_NO_CREDENTIALS       0x2Eu
#define CTAP2_ERR_USER_ACTION_TIMEOUT  0x2Fu
#define CTAP2_ERR_NOT_ALLOWED          0x30u
#define CTAP2_ERR_PIN_NOT_SET          0x35u
#define CTAP2_ERR_OTHER                0x7Fu

typedef enum {
  FIDO_DONE = 0,        /* response in rsp: status byte + CBOR */
  FIDO_PENDING,         /* waiting for the owner's B4 hold: fido_resume() */
} fido_status_t;

typedef enum {
  FIDO_OP_NONE = 0,
  FIDO_OP_MAKE,         /* new credential (passkey if resident) */
  FIDO_OP_GET,          /* login */
  FIDO_OP_SELECT,       /* "which key?": presence only */
  FIDO_OP_EXCLUDED,     /* the key is already registered: presence, then an error */
  FIDO_OP_PROBE,        /* empty pinUvAuthParam: presence, then "PIN not set" */
} fido_op_t;

typedef struct {
  uint8_t op;                       /* fido_op_t */
  uint8_t count;                    /* login: matching passkeys (0: a credential from the site's list) */
  bool resident;                    /* new credential: a passkey */
  uint32_t seq;                     /* binds the B4 hold (kconfirm_arm(KC_OP_FIDO, seq)) */
  char rp[FIDO_SHOW + 1u];
  char user[FIDO_SHOW + 1u];
} fido_pending_t;

/* One CTAP2 request (command byte + CBOR) -> response. */
fido_status_t fido_request(const uint8_t *req, uint16_t len, uint8_t *rsp, uint16_t *rsp_len);
/* The owner allowed (B4 hold, checked by the kernel) or not (refused, timed out). */
void fido_resume(bool allowed, uint8_t *rsp, uint16_t *rsp_len);
/* Drop the pending request (host CANCEL, USB reset, vault locked). */
void fido_cancel(void);
/* The pending request for the confirmation screen; false if none. */
bool fido_pending(fido_pending_t *p);
/* Number of passkeys in the vault (0 while locked). */
uint16_t fido_passkeys(void);

/* Kernel side (kconfirm_text.c): the band lines while a FIDO hold is armed. */
void fido_band(uint32_t seq, char *l1, char *l2, uint32_t n);

#endif
