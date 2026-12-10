# InkVault vault — design

Status: **implemented** (the device state lives in flash bank 2).

## 1. Goals and threat model (short)

- Secrets (passwords, TOTP seeds, notes, identity profiles, payment cards, the smart-card key) are stored only encrypted in the
  internal flash and are decryptable **only on this chip** and **only with the PIN**.
- Attacker with the device but without the PIN: at most 3 PIN guesses, then the vault is wiped.
  Guessing must not be possible off-chip (no offline brute force of a flash dump).
- Attacker controlling the host (malware): sees only what the user lets the device type/export after
  a physical confirmation on the device; cannot read the vault over USB.
- Out of scope for the development board: lab attacks on the silicon, a debugger on an unprotected
  chip. On a released device the owner sets RDP by hand (no InkVault tool ever does) and DFU entry needs a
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
- Secrets in RAM are wiped on lock, timeout and before Standby. The unlocked `VK` lives in SRAM2, which the
  chip's tamper detection erases in hardware; a supply drop locks the vault; a crash erases all SRAM before
  the reset. The MPU keeps RAM non-executable, and data from the computer (link frames, entry changes, smart-card
  commands) is parsed in an unprivileged sandbox that cannot reach `VK`. The vault code runs in the privileged
  kernel; the USB stack, link protocol and user interface run unprivileged and reach it only through checked kernel
  calls (`app/kapi.h`, [docs/SECURITY.md](../docs/SECURITY.md) §6.5).

## 3. Unlock, attempt counter, wipe

1. Read the state record: `failed`, `salt`, wrapped `VK`.
2. **Before** checking, write a new state record with `failed + 1` (power loss or reset after this
   point cannot give a free guess).
3. Derive `K_pin`, try to unwrap `VK`.
4. Success: write state with `failed = 0`, keep `VK` in RAM. Failure: if `failed + 1 >= 3` → wipe.
5. Wipe = erase all vault and state pages, clear RAM, show "vault erased". A new vault can be created
   or restored from a backup.

The UI warns before the last attempt.

## 4. Flash layout (bank 2, 64 × 8 KB pages, base 0x0808 0000)

| Pages | Size | Content |
|---|---|---|
| 0–1 | 16 KB | device state A/B: append-only 96-byte state records (salt, wrapped VK, failed counter, settings word, seq) |
| 2–63 | 496 KB | record log (encrypted records); one erased page is always kept for garbage collection |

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
- Restore is one transaction: the backup's entries are written as *staged* records (flag 0x02) and
  switched on together by a commit record (id 512, header `reserved` = low 16 bits of the
  transaction's first `seq`). The newest commit decides: entry records older than it count only if
  they are staged and belong to its transaction; newer ones count only if they are not staged. Staged
  records without a commit (power cut, lock, error) never count and are collected later, so the old
  vault stays intact until the very last write. Fill history and the system record are never staged.
  A restore needs room for the old and the new entries at the same time; without it, it fails and
  changes nothing.
- Garbage collection copies the live records of the page with the most garbage to the erased reserve page,
  then erases the old page, which becomes the new reserve.
- Types: 1 password (title, user, password, URL, notes, auto-type sequence, expiry), 2 TOTP (seed,
  digits, period, algorithm), 3 secure note, 4 smart-card key (made on the device, never exported),
  5 identity profile (name, address, phone, e-mail, …), 6 payment card (holder, number, expiry; never a
  CVV). Plaintext is a small TLV list inside the ciphertext.
- Ids: entries 1–446, fill history ring 447–510, system record 511 (the backup key), restore commit 512.

## 6. Crypto primitives (hardware)

| Need | Peripheral | Notes |
|---|---|---|
| random | RNG (NIST config) | health test at boot (AN4230), errata seed errors handled by HAL recovery |
| SHA-256, HMAC-SHA1/256 | HASH | TOTP (RFC 6238 vectors), PIN hashing, PBKDF2 for backups |
| AES-256-GCM | AES | records, wrapped VK |
| DHUK operations | SAES (`HAL_AES_KEY_SELECT_DHUK`) | `K_pin` derivation |

Boot self-tests: AES-GCM and HMAC known-answer tests, RNG health — failure blocks unlock.

**Implemented** in `app/crypto/` (`crypto.c`, `crypto_selftest.c`), all passing on the board
(boot + console `selftest`, 24 ms): SHA-256 "abc", HMAC-SHA1 RFC 2202 #1, HMAC-SHA256 RFC 4231 #1,
AES-256-GCM spec cases 14 and 16 (+ tampered-tag rejection), SAES-DHUK determinism, basic RNG health.
HAL2 notes: AES keys/IVs are big-endian words, GCM IV word 3 = 2; data swapping (byte) must be set
**after** `*_SetConfig` and the key (SetConfig rewrites CR). The DHUK byte order is now fixed — it must
never change once vaults exist.

## 7. Implementation steps

1. **Done:** flash driver for bank 2 `app/storage/nvm.c` (LL register level, no CubeMX2
   change needed): erase page 3 ms, program 8 KB 14 ms, write-once / alignment / bank bounds enforced,
   ECC double error → NMI handler flags it, ICACHE invalidated after changes; console `nvm test 56-63`.
   Verified: bank-2 data survives firmware flashing over USB DFU and ST-LINK.
2. **Done:** crypto wrappers + known-answer self-tests (RNG, SHA-256, HMAC, AES-GCM, SAES-DHUK).
3. **Done:** `app/vault/vault.c` — state records (96 B: magic "IVS1", seq, failed, version,
   CRC-32, salt, GCM nonce, wrapped VK, tag, settings word — the former 4 reserved bytes, 0 in old
   records = defaults; added, see `app/settings.c`) appended to bank-2 pages 0/1 (85 per page, switch = erase the
   other page); newest valid seq wins at boot, torn records fail CRC/ECC and are ignored. Create 25 ms,
   unlock ~1 ms. Counter written and read back before the PIN check; PIN format errors cost no attempt;
   3rd failure wipes bank 2; a counter at 3 found at boot (power lost before the wipe) wipes too.
   PIN change re-wraps VK. Console `vault create|unlock|lock|pin|wipe yes`. Tested on the board incl.
   reset between attempts and 120 records across the page switch.
4. **Done:** record log `app/vault/vlog.c` (pages 2–63, header + nonce + GCM ciphertext with the
   header as AAD + commit unit with CRC-32; RAM index of 513 ids; tombstones; restore transactions
   (staged records + one commit record, host unit test with power cuts and GC, board test with a reset
   while a transaction is open); lowest-id reuse; GC copies
   current records verbatim to a reserve erased page, works while locked) and TLV entries
   `app/vault/entries.c` (title, user, password, URL, notes, auto-type, TOTP fields). Console
   `entry list|add|show|type|del|stats|gc|stress`; passwords are never printed, only typed via USB.
   Stress: 2700 random updates (16–2047 B) with hundreds of GC rounds, read back and compared: 0 errors
   after the RNG seed-error fix (st-errata IV-ERR-011) and the GCM padding fix (IV-ERR-010).
5. **Done:** id 511 is the system record (type 0xB0, the backup key; never listed,
   read or changed by the entry functions, the console or the link); entries use ids 1–446, the fill
   history ring 447–510.
   Encrypted backup and restore: [BACKUP_FORMAT.md](BACKUP_FORMAT.md).
6. **Done:** TOTP `app/otp/` — HOTP/TOTP with HMAC-SHA1/256/512 on the HASH peripheral, 6–8
   digits, any period, 64-bit counter; Base32 decoding (RFC 4648); TOTP entries (fields secret, digits,
   period, algo); boot self-test with all RFC 4226 App. D and RFC 6238 App. B vectors (28); live codes
   verified against a Python reference on the host.
7. **Done:** UI with the Grid PIN, and the link to the computer (vault commands only after unlock and a
   confirmation on the device): [LINK_PROTOCOL.md](LINK_PROTOCOL.md) v4.

## 8. Design decisions

1. Grid PIN symbols: hex `0–9 A–F`, 6 symbols (16⁶ ≈ 16.7 M).
2. The device state lives in flash bank 2 with the records; bank 1 holds only the firmware.
3. The flash driver uses the LL (register) layer: the FLASH HAL options were not available in CubeMX2.
