# InkVault vault — design (draft v1, 2026-11-23)

Status: **implemented** (firmware 0.5–0.10). The device state lives in flash bank 2.

## 1. Goals and threat model (short)

- Secrets (passwords, TOTP seeds, private keys, files, notes) are stored only encrypted in the
  internal flash and are decryptable **only on this chip** and **only with the PIN**.
- Attacker with the device but without the PIN: at most 3 PIN guesses, then the vault is wiped.
  Guessing must not be possible off-chip (no offline brute force of a flash dump).
- Attacker controlling the host (malware): sees only what the user lets the device type/export after
  a physical confirmation on the device; cannot read the vault over USB.
- Out of scope for the development board: lab attacks on the silicon, a debugger on an unprotected
  chip. On the released device the user sets RDP (manually, never an agent) and DFU entry needs a
  physical confirmation; RDP regression mass-erases the flash (the portable backup restores).

## 2. Key hierarchy

| Key | Size | Where it lives | Purpose |
|---|---|---|---|
| DHUK | 256 bit | inside SAES, derived by hardware, never readable | binds everything to this chip |
| `K_pin` | 256 bit | RAM only, during unlock | `K_pin = SAES-ECB[DHUK]( SHA-256(salt ‖ PIN ‖ "InkVault PIN v1") )` (two 16-byte blocks) |
| `VK` vault key | 256 bit | flash only wrapped: `AES-256-GCM(K_pin, VK)`; RAM while unlocked | encrypts records |
| record nonce | 96 bit | per record, from the TRNG | AES-GCM nonce, never reused |
| backup key | 256 bit | PBKDF2-HMAC-SHA256 (HASH peripheral) from six device-generated words; stored in the system record (id 511), encrypted with VK | portable backup only ([BACKUP_FORMAT.md](BACKUP_FORMAT.md)) |

- A wrong PIN produces a wrong `K_pin`, so the GCM tag of the wrapped `VK` fails: the tag *is* the PIN
  check, no PIN hash is stored.
- Because `K_pin` needs the DHUK, every guess needs this chip; the attempt counter limits guesses.
- `salt` is 16 random bytes stored with the wrapped key; changing the PIN re-wraps `VK` (records stay).
- Secrets in RAM are wiped on lock, timeout, before Standby and on PVD (low voltage); MPU isolation of
  the vault code comes in M2.

## 3. Unlock, attempt counter, wipe

1. Read the state record: `failed`, `salt`, wrapped `VK`.
2. **Before** checking, write a new state record with `failed + 1` (power loss or reset after this
   point cannot give a free guess).
3. Derive `K_pin`, try to unwrap `VK`.
4. Success: write state with `failed = 0`, keep `VK` in RAM. Failure: if `failed + 1 >= 3` → wipe.
5. Wipe = erase all vault and state pages, clear RAM, show "vault erased". A new vault can be created
   or restored from a backup.

The UI warns before the last attempt (TODO "PIN entry UX").

## 4. Flash layout (bank 2, 64 × 8 KB pages, base 0x0808 0000)

| Pages | Size | Content |
|---|---|---|
| 0–1 | 16 KB | device state A/B: append-only 96-byte state records (salt, wrapped VK, failed counter, settings word, seq) |
| 2–55 | 432 KB | record log (encrypted records) |
| 56–63 | 64 KB | spare pages for garbage collection |

Bank 1 holds only the firmware, so flash writes never stall code execution (read-while-write
across banks). Firmware updates (ST-LINK or USB DFU) write bank 1 only, so the vault survives them.

Flash facts that shape the format: 8 KB erase pages, 10 k erase cycles, programming unit 128 bit
(16 bytes) with ECC — every 16-byte unit is written **once** per erase; an interrupted write can leave
an ECC error in that unit, so readers must tolerate (and skip) it.

## 5. Record format (log-structured)

```
16 B  header     magic "IVR1", seq u32, id u16, type u8, flags u8, len u16, reserved
12 B  nonce   ┐
 n B  ciphertext (AES-256-GCM, AAD = header)  │ padded to 16 B
16 B  tag     ┘
16 B  commit     magic "DONE", seq u32, CRC-32 of the record, reserved  (written last)
```

- A record counts only with a valid commit unit (power-loss safe).
- Update = append a newer record with the same `id`; delete = append a tombstone. Newest `seq` wins.
- Garbage collection copies live records of the most-garbage page to a spare page, then erases it.
- Types: password (title, user, password, URL, notes, auto-type sequence), TOTP (seed, digits,
  period, algorithm, issuer/account), key (SSH/other), file (for the USB drive), secure note,
  settings. Plaintext is a small TLV list inside the ciphertext.

## 6. Crypto primitives (hardware)

| Need | Peripheral | Notes |
|---|---|---|
| random | RNG (NIST config) | health test at boot (AN4230), errata seed errors handled by HAL recovery |
| SHA-256, HMAC-SHA1/256 | HASH | TOTP (RFC 6238 vectors), PIN hashing, PBKDF2 for backups |
| AES-256-GCM | AES | records, wrapped VK |
| DHUK operations | SAES (`HAL_AES_KEY_SELECT_DHUK`) | `K_pin` derivation |

Boot self-tests: AES-GCM and HMAC known-answer tests, RNG health — failure blocks unlock.

**Implemented 2026-11-23** in `app/crypto/` (`crypto.c`, `crypto_selftest.c`), all passing on the board
(boot + console `selftest`, 24 ms): SHA-256 "abc", HMAC-SHA1 RFC 2202 #1, HMAC-SHA256 RFC 4231 #1,
AES-256-GCM spec cases 14 and 16 (+ tampered-tag rejection), SAES-DHUK determinism, basic RNG health.
HAL2 notes: AES keys/IVs are big-endian words, GCM IV word 3 = 2; data swapping (byte) must be set
**after** `*_SetConfig` and the key (SetConfig rewrites CR). The DHUK byte order is now fixed — it must
never change once vaults exist.

## 7. Implementation steps

1. **Done 2026-11-23:** flash driver for bank 2 `app/storage/nvm.c` (LL register level, no CubeMX2
   change needed): erase page 3 ms, program 8 KB 14 ms, write-once / alignment / bank bounds enforced,
   ECC double error → NMI handler flags it, ICACHE invalidated after changes; console `nvm test 56-63`.
   Verified: bank-2 data survives firmware flashing over USB DFU and ST-LINK.
2. Crypto wrappers + known-answer self-tests (RNG, SHA-256, HMAC, AES-GCM, SAES-DHUK).
3. **Done 2026-11-23:** `app/vault/vault.c` — state records (96 B: magic "IVS1", seq, failed, version,
   CRC-32, salt, GCM nonce, wrapped VK, tag, settings word — the former 4 reserved bytes, 0 in old
   records = defaults; added 2026-11-24, see `app/settings.c`) appended to bank-2 pages 0/1 (85 per page, switch = erase the
   other page); newest valid seq wins at boot, torn records fail CRC/ECC and are ignored. Create 25 ms,
   unlock ~1 ms. Counter written and read back before the PIN check; PIN format errors cost no attempt;
   3rd failure wipes bank 2; a counter at 3 found at boot (power lost before the wipe) wipes too.
   PIN change re-wraps VK. Console `vault create|unlock|lock|pin|wipe yes`. Tested on the board incl.
   reset between attempts and 120 records across the page switch.
4. **Done 2026-11-23:** record log `app/vault/vlog.c` (pages 2–63, header + nonce + GCM ciphertext with the
   header as AAD + commit unit with CRC-32; RAM index of 512 ids; tombstones; lowest-id reuse; GC copies
   current records verbatim to a reserve erased page, works while locked) and TLV entries
   `app/vault/entries.c` (title, user, password, URL, notes, auto-type, TOTP fields). Console
   `entry list|add|show|type|del|stats|gc|stress`; passwords are never printed, only typed via USB.
   Stress: 2700 random updates (16–2047 B) with hundreds of GC rounds, read back and compared: 0 errors
   after the RNG seed-error fix (st-errata IV-ERR-011) and the GCM padding fix (IV-ERR-010).
5. **Done 2026-11-25 (0.12):** id 511 is the system record (type 0xB0, the backup key; never listed,
   read or changed by the entry functions, the console or the link); entries use ids 1–510.
   Encrypted backup and restore: [BACKUP_FORMAT.md](BACKUP_FORMAT.md).
5. **TOTP done 2026-11-23:** `app/otp/` — HOTP/TOTP with HMAC-SHA1/256/512 on the HASH peripheral, 6–8
   digits, any period, 64-bit counter; Base32 decoding (RFC 4648); TOTP entries (fields secret, digits,
   period, algo); boot self-test with all RFC 4226 App. D and RFC 6238 App. B vectors (28); live codes
   verified against a Python reference on the host. Next: UI screens and the Grid PIN.
6. Link protocol commands for the companion tool (after unlock + on-device confirmation).

## 8. Open questions for the user

1. ~~The 16 Grid-PIN symbols~~ — **decided 2026-11-23: hex `0–9 A–F`** (6 symbols, 16⁶ ≈ 16.7 M).
2. OK to move the device state to bank 2 (above)?
3. ~~FLASH HAL features in CubeMX2~~ — the option was not found in CubeMX2; the driver uses the LL
   (register) layer instead (decided 2026-11-23).
