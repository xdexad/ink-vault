# InkVault companion link protocol — version 3

Binary request/response protocol between the host tool (companion app) and the device.
Firmware: `firmware/inkvault_cmake/app/link/`. Reference host client: `firmware/tools/inkvault_link.py`.
Status: **v3, development** (2026-11-25). v1 (2026-11-23) had the device commands only; v2 adds
the vault commands with on-device confirmation; v3 adds the encrypted backup and restore. Each
version is a superset of the previous one; `GET_INFO.proto` tells which one the device speaks.

## Transport

- USB CDC ACM port **"InkVault Companion"** = USB interface 1 of VID:PID `1209:0001`
  (Linux `/dev/serial/by-id/usb-InkVault_project_InkVault_<UID>-if01`, Windows COMx, macOS
  `/dev/cu.usbmodem*`). Baud rate and line settings are ignored. The host must open the port
  (assert DTR), otherwise the device does not send.
- The other CDC port (interface 4, "InkVault Console") is the human debug console of development
  builds; it is not part of the protocol and will be removed from release builds.

## Framing

Every frame is COBS-encoded and terminated by a single `0x00` byte. A receiver collects bytes up to
`0x00`, COBS-decodes them and checks the CRC. Garbage between frames is harmless: the next `0x00`
resynchronises.

Decoded frame (little endian):

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | `cmd`: request 0x01–0x7F; response = `cmd | 0x80`; `0xFF` = frame rejected |
| 1 | 1 | `seq`: chosen by the host, echoed in the response |
| 2 | 2 | `len`: payload length, ≤ 256 in requests, ≤ 257 in responses (status + 256) |
| 4 | len | payload |
| 4 + len | 2 | CRC-16/CCITT-FALSE (poly 0x1021, init 0xFFFF, no reflection, check "123456789" = 0x29B1) over bytes 0 … 3 + len |

Response payload always starts with a **status** byte:

| Status | Meaning |
|---|---|
| 0 | OK |
| 1 | unknown command |
| 2 | bad length |
| 3 | bad frame (COBS/CRC error; response `cmd = 0xFF`, `seq` = received seq if readable, else 0) |
| 4 | denied (e.g. device locked, user refused on the device) |
| 5 | bad value |
| 6 | busy (another request is pending, or the device screen must not be interrupted: PIN entry, typing, generator, settings) |
| 7 | pending: shown on the device for confirmation, poll with POLL (v2) |
| 8 | vault locked or no vault (v2) |
| 9 | no session: send SESSION first (v2) |
| 10 | no such entry (v2) |
| 11 | vault full (v2) |
| 12 | POLL without a request (v2) |
| 13 | device error: flash / crypto (v2) |
| 14 | no backup words set up on the device (v3) |
| 15 | backup does not authenticate: wrong key or damaged data (v3) |

The host sends one request and waits for its response (timeout 1 s) before the next one. A response
can be late (the debug console blocks the main loop while it prints); the host skips responses whose
`seq` is not the one it waits for.

## Commands

| Cmd | Name | Request payload | Response data (after status) |
|---|---|---|---|
| 0x01 | PING | any bytes (≤ 256) | the same bytes |
| 0x02 | GET_INFO | — | `proto u8`, `fw_major u8`, `fw_minor u8`, `fw_patch u8`, `flags u16`, `uid 3×u32`, `name` ASCII (rest) |
| 0x03 | GET_TIME | — | `valid u8`, `unix u32` (UTC seconds), `ms u16` |
| 0x04 | SET_TIME | `unix u32` (2000-01-01 … 2099-12-31) | — |
| 0x05 | ENTER_DFU | — | — (then the device reboots into the ROM USB DFU bootloader after ~200 ms; status 4 if not compiled in or not possible) |
| 0x06 | LOCK | — | — (locks the vault now; v2) |
| 0x07 | POLL | — | outcome of the last confirmed request: status 7 while it waits, then its status and data (v2) |
| 0x08 | CANCEL | — | — (withdraws a pending request, the device screen goes back; v2) |
| 0x10 | SESSION | — | — (confirmed; v2) |
| 0x11 | LIST | `after u16` | entries with id > after: `[id u16][type u8][flags u8][tlen u8][title]` … (v2) |
| 0x12 | GET | `id u16` | `id u16`, `type u8`, `flags u8`, public fields `[tag u8][len u8][value]` … (v2) |
| 0x13 | PUT | `id u16`, `type u8`, fields `[tag u8][len u8][value]` … | `id u16` after confirmation (v2) |
| 0x14 | DELETE | `id u16` | `id u16` after confirmation (v2) |
| 0x15 | BACKUP | — | the 60-byte backup header after confirmation (v3) |
| 0x16 | BACKUP_READ | `index u32` | record `index` of the running backup (v3) |
| 0x17 | RESTORE | the 60-byte header of a backup | — after confirmation (and the words, if needed) (v3) |
| 0x18 | RESTORE_WRITE | `pass u8`, `index u32`, record | `done u8`, `entries u16` (v3) |

`GET_INFO.flags`: bit 0 RTC set, bit 1 vault present, bit 2 unlocked, bit 3 USB drive medium
present, bit 4 USB drive writable, bit 5 companion session open (v2).

`SET_TIME` accepts 2000-01-01 … 2099-12-31. When a vault exists and the clock is set, a change of
more than 300 s is shown on the device first (answer 7, poll with POLL). Once allowed, the next
`SET_TIME` within 15 s is accepted without asking, so the host can send the exact time aligned to a
whole second.

## Vault commands (v2)

### Rules

- All vault commands need the vault **unlocked on the device** (else status 8).
- The host first sends **SESSION**. The device asks the owner ("ALLOW HOST?"); once allowed, the
  session lasts until the vault locks (auto-lock, B3+B4, LOCK, wrong PIN, reset).
- The host can read **titles, user names, URLs and TOTP parameters**. No command returns passwords,
  TOTP secrets or notes.
- Every **PUT** and **DELETE** is shown on the device in plain words (title, type, which fields are
  set or removed). The owner holds **B4 for 1 s** to allow it or presses **B1** to refuse. Unanswered
  requests are refused after 60 s.
- Only one request waits at a time (another one gets status 6). A request is not shown, and gets
  status 6, while the owner is entering the PIN, typing, using the generator or the settings.

### Confirmation flow

1. The host sends SESSION / PUT / DELETE (or a large SET_TIME). The device validates it, shows it
   and answers **7 (pending)**. Invalid requests are answered at once (2, 5, 10).
2. The host sends **POLL** every ~300 ms. Answer 7 while the owner decides; then 0 with the result
   data, or 4 if refused / timed out / the vault locked meanwhile. The outcome stays readable until
   the next request, so a lost answer can be polled again.
3. **CANCEL** withdraws a waiting request (the host tool sends it on Ctrl-C).

A pending PUT may contain a password; the device keeps it in RAM only until the request is done,
refused or cancelled, then wipes it.

### Entry types and field tags

Types: 1 password (login), 2 totp, 3 note.

| Tag | Field | Value | Readable by GET |
|---|---|---|---|
| 1 | title | UTF-8, 1–64 bytes, required for a new entry | yes |
| 2 | user | UTF-8 | yes |
| 3 | password | UTF-8 | **no** |
| 4 | url | UTF-8 | yes |
| 5 | notes | UTF-8 | **no** |
| 6 | autotype | reserved | no |
| 7 | TOTP secret | raw bytes (base32-decoded), 10–64 | **no** |
| 8 | TOTP digits | u8, 6–8 | yes |
| 9 | TOTP period | u16 seconds, 10–300 | yes |
| 10 | TOTP algorithm | u8: 0 SHA-1, 1 SHA-256, 2 SHA-512 | yes |
| 0x80 | generate password | empty: the device generates the password with its generator settings | — |

Entry flags (LIST, GET): bit 0 password, bit 1 TOTP secret, bit 2 user, bit 3 url, bit 4 notes,
bit 6 GET: some public fields did not fit the response, bit 7 LIST: record could not be decrypted.

### PUT

- `id = 0` creates an entry: `type` 1–3 and a title are required, a totp entry needs a secret.
- `id ≠ 0` changes an entry: every given field replaces the stored one, a field with length 0
  removes it, all other fields stay. `type = 0` keeps the type. So the host can rename an entry or
  add 2FA to it without knowing its password.
- A field must appear at most once; unknown tags and out-of-range values are rejected (status 5).
- One request carries at most 256 bytes, so a single PUT holds at most ~250 bytes of fields. Longer
  notes need a later protocol extension.

### LIST and GET

LIST returns as many entries as fit in 256 bytes (titles cut to 48 bytes); the host repeats with
`after` = the last id until the answer is empty. GET returns the public fields in the order title,
user, url, digits, period, algorithm.

A response payload is at most 257 bytes (status + 256 data bytes).

## Backup and restore (v3)

The file format and the cryptography are in [BACKUP_FORMAT.md](BACKUP_FORMAT.md). All four commands
need the vault unlocked and a session.

**Backup.** `BACKUP` answers 14 if no backup words are set up (device menu → backup words), else 7:
the device shows "EXPORT BACKUP?". After the hold of B4, POLL returns the header. The host then
reads the records with `BACKUP_READ` 0, 1, 2 … until a record has flag bit 0 (last). Asking for the
same index again returns the same record (a lost answer); any other index is 5. The file is the
header followed by the records as received.

**Restore.** `RESTORE` with the header: the device shows "RESTORE ALL?" with the date, the number of
entries in the backup and how many entries it replaces. If the backup was made with the key stored
on this device, the hold of B4 is enough. Otherwise the device then asks for the six words on its
own screen (word picker, see BACKUP_FORMAT.md) and checks them against the header (wrong words:
it asks again; hold B2 cancels). POLL stays 7 meanwhile (up to 10 minutes).

Then the host sends every record twice with `RESTORE_WRITE`:

- pass 0, index 0 … n−1: the device decrypts and checks each record and the entry stream; nothing
  changes. The last record answers `done = 1`.
- pass 1, index 0 … n−1: accepted only after a complete pass 0. Index 0 deletes all entries, then
  every entry of the backup is written with its id. The last record answers `done = 1` and the
  number of entries; if the words were entered, this device now keeps the backup's key, so the
  same words open its next backups.

A damaged or foreign record answers 15, a record out of order 5. Sending the last index again
repeats the previous answer. Locking the vault or `CANCEL` ends a backup or restore.

## Security notes

- Threat: malware on the host talking to the port. It can see the entry list only after the owner
  allowed a session on the device while unlocked; it can never read passwords, TOTP secrets or
  notes; it cannot change or delete anything without a hold of B4 on a screen that says what will
  happen; it can lock the vault (harmless).
- A host can read secrets it writes itself (a typed password, an imported TOTP URI): they come
  from the host anyway. `0x80` lets the device make the password so that the host never sees it.
- The link is plain over USB (no encryption, no pairing yet). The device is the only trust anchor:
  read the confirmation screen, not the host's output.
- `ENTER_DFU` is a development command; release builds need a physical confirmation there too.
- Backups (v3) are encrypted on the device with a key from six words that only the device and the
  owner's paper know; the host stores and returns ciphertext. See below and
  [BACKUP_FORMAT.md](BACKUP_FORMAT.md).

## Measured (2026-11-23, Linux)

200 PINGs with 0–256-byte payloads: 3.35 ms per round trip. Garbage, oversize frames (> 263 bytes
decoded) and CRC errors are answered with status 3 / 2 and do not disturb the following requests.

Tested on the board (2026-11-25, firmware 0.11.0): session allow / refuse / 60 s timeout, LIST,
GET, PUT (new login with a typed and with a device-made password, otpauth import, rename with a
removed field, 2FA added to an existing login), DELETE (refused, allowed), large and small clock
changes, and the invalid requests (missing title, digits 9, unknown or repeated tag, truncated
field, unknown id, removing the title, commands while locked). The TOTP code of an imported secret
matched the host's RFC 6238 computation.

Tested on the board (2026-11-25, firmware 0.12.0): BACKUP without words (14), words setup with a
wrong and then right quiz answer, export of 8 entries (3 records), the file decrypted on the host
with the words (`inkvault_link.py decrypt`) and refused with a wrong word, restore with the stored
key (an extra entry disappeared), restore after forgetting the key with wrong words first (asked
again) and then the right words, a flipped ciphertext bit (15, nothing changed), pass 1 before a
complete pass 0 (12), a record out of order (5), the same record read twice (identical), and
locking during an export (8).
