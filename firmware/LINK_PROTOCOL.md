# InkVault companion link protocol — version 10

Binary request/response protocol between the host tool (companion app) and the device.
Firmware: `firmware/inkvault_cmake/app/link/`. Reference host client: `firmware/tools/inkvault_link.py`.
Status: **v10**. v1 had the device commands only; v2 adds
the vault commands with on-device confirmation; v3 adds the encrypted backup and restore; v4 adds
**FILL** (the host agent asks the device to type an entry into the focused fields, the device checks
the request against its own policy and asks the owner), identity profiles, pairing + an encrypted
link, the audit log, payment cards and the host status line; v5 adds paired computers (PAIR_RESUME: a paired
computer reopens the encrypted link after an unlock without a new code); v6 adds APPEND (long notes); v7 adds
DEVICE_PROOF (the device proves which chip it is, also while locked); v8 adds BOOT_UPDATE (the firmware replaces
the bootloader); v9 adds HOST_PAGE (the computer's status page in its own words, encrypted link only); v10 adds the merge option of
RESTORE and the device fingerprint after the DEVICE_PROOF answer (on request, flag byte 01). Each version is a superset of the previous one;
`GET_INFO.proto` tells which one the device speaks. Python client library:
`host/inkvault_agent/link/` (`Device`, `MockDevice`).

## Transport

- USB CDC ACM port **"InkVault Companion"** = USB interface 1 of VID:PID `1209:0001`
  (Linux `/dev/serial/by-id/usb-InkVault_project_InkVault_<UID>-if01`, Windows COMx, macOS
  `/dev/cu.usbmodem*`). Baud rate and line settings are ignored. The host must open the port
  (assert DTR), otherwise the device does not send.
- The other CDC port (interface 4, "InkVault Console") is the human debug console of development
  builds; it is not part of the protocol and is absent in the demo build (`DEMO=1`).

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
| 16 | no active fill: the `fill_id` is unknown, ended or expired (v4) |
| 17 | not paired / must be sent inside SECURE (v4) |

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
| 0x05 | ENTER_DFU | — | 7: "UPDATE FIRMWARE?" on the device → POLL 0, then the device restarts into the update mode of its own bootloader after ~300 ms (signed images only, `UPDATE_FORMAT.md`; before 1.3.0: ST's ROM DFU); 4 if refused, not compiled in or not possible (v4: confirmed) |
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
| 0x19 | IMPORT | `count u16` (1–250) | — after confirmation; then `count` PUTs with `id = 0` need none (firmware 0.14, see "Import") |
| 0x20 | FILL_BEGIN | fill request, see "Fill" | 7 → POLL → `fill_id u8`, `n u8`, `tlen u8`, title; refused: 4 + `reason u8` (v4) |
| 0x21 | FILL_FIELD | `fill_id u8`, `index u8`, `after u8` | 7 → POLL → `typed u8` (v4) |
| 0x22 | FILL_END | `fill_id u8` | — (v4) |
| 0x29 | HOST_STATUS | `ver u8 = 1`, `cpu u8`, `ram u8` (0–100, 255 unknown), `n u8` (0–4), n × {`code u8` 1–5, `arg u16`} | — (v4; see "Host status") |
| 0x28 | FILL_STEP | `fill_id u8`, `dlen u8` + domain, `kind u8`, `n u8`, `indices[n]` | 0, or 4 + reason 6 (v4, flow grant) |
| 0x26 | SETTINGS_GET | — | `ver 1`, `mode u8`, `autolock_s u16`, `sleep_s u16`, `tz_min i16`, `full_refresh u8`, `leds u8`, `idle_s u16`, `usb_lock u8`, `host_info u8`, `list_order u8`, `theme u8` (v4) |
| 0x27 | SETTINGS_SET | `field u8`, value | 7 → device shows old → new, hold B4 → POLL 0 (v4) |
| 0x25 | FILL_CONTINUE | `fill_id u8`, `index u8`, `chunk u8` | 7 → POLL → `typed u8`, `more u8` (v4, guarded typing) |
| 0x23 | AUDIT_READ | `after u32` | `last u32` + `[len u8][record]…`, see "Audit log" (v4; needs a session) |
| 0x24 | POINTER_CLICK | `fill_id u8`, `x u16`, `y u16` | — (v4, planned) |
| 0x30 | PAIR_COMMIT | `H` 32 B = SHA-256("IV-COMMIT" ‖ host_pub) | `dev_pub` 65 B (v4, option SECURE) |
| 0x32 | PAIR_REVEAL | `host_pub` 65 B | 7 (SAS on the e-paper) → POLL → — (v4, option SECURE) |
| 0x31 | SECURE | `counter u32`, ciphertext, tag 16 B | the same, device → host (v4, option SECURE) |
| 0x33 | PAIR_RESUME | `id` 8 B, `nonce_h` 16 B | `nonce_d` 16 B; 8 locked, 10 unknown computer, 6 a used session is active (v5, option SECURE) |
| 0x34 | DEVICE_PROOF | `challenge` 32 B, or (v10) `challenge` ‖ `01` | proof key 65 B ‖ `r` 32 B ‖ `s` 32 B, and after `01` also the fingerprint 5 B (v10; firmware before v10 answers "bad length" to 33 bytes, so ask again with 32); works locked and plain (v7, see "Device proof") |
| 0x35 | BOOT_UPDATE | `sub u8` + data, see "Bootloader self-update" | `status u8` (+ check data); install: 7 → POLL → `status u8` (v8; needs a session) |
| 0x36 | HOST_PAGE | `ver u8 = 1`, `flags u8`, `n u8` (0–6), n × {`pct u8`, `llen u8`, label, `tlen u8`, text}, [`nlen u8`, note] | — (v9; inside SECURE only; see "Status page") |

`GET_INFO.flags`: bit 0 RTC set, bit 1 vault present, bit 2 unlocked, bit 3 USB drive medium
present, bit 4 USB drive writable, bit 5 companion session open (v2), bit 6 a fill is active,
bit 7 paired (encrypted link up), bit 8 secure link required (a computer is paired, or was since boot: plain
FILL / vault → 17) (v4; v5 also while a paired computer is stored, so it is set right after power-up).

`SET_TIME` accepts 2000-01-01 … 2099-12-31. When a vault exists and the clock is set, a change of
more than 300 s is shown on the device first (answer 7, poll with POLL). Small changes are free only
up to 300 s **in total** since boot or the last owner-confirmed change (v4; locking does not reset it): ten corrections of 120 s each are
not free, the third one asks. Once allowed, the next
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
  set or removed). The owner holds **B4 (0.7 s)** to allow it or presses **B1** to refuse. Unanswered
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

Types: 1 password (login), 2 totp, 3 note, 5 identity profile (v4), 6 payment card (v4). Type 4 (smart-card key) is
made only on the device and is refused by PUT.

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
| 11, 12 | new / previous password (change-password flow) | set by the device only | **no** |
| 13 | expires | u32 LE unix UTC, see "Entry expiry" | yes |
| 14 | pinned | u8 = 1 (length 0 unpins); the entry stays at the top of the device's list. Every entry type, also identity profiles and cards (firmware 0.15) | yes |
| 15 | password set | u32 LE unix UTC: when the password was last set. Written by the device only: a write that brings a password different from the stored one stamps the current time (dropped when the clock is not set); a PUT that gives or removes tag 15 is refused (status 5). The password check calls a password older than 365 days "old" (firmware 1.0) | yes |
| 32–43 | identity profile fields (type 5), see "Identity profiles" | | |
| 44–47 | payment card fields (type 6), see "Payment card" | | |
| 0x80 | generate password | empty: the device generates the password with its generator settings | — |

Entry flags (LIST, GET): bit 0 password, bit 1 TOTP secret, bit 2 user, bit 3 url, bit 4 notes,
bit 6 GET: some public fields did not fit the response, bit 7 LIST: record could not be decrypted.

### PUT

- `id = 0` creates an entry: `type` 1, 2, 3, 5 or 6 and a title are required; a totp entry needs a secret, an
  identity profile its profile byte (tag 43), a card its number and expiry.
- `id ≠ 0` changes an entry: every given field replaces the stored one, a field with length 0
  removes it, all other fields stay. `type = 0` keeps the type. So the host can rename an entry or
  add 2FA to it without knowing its password.
- A field must appear at most once; unknown tags and out-of-range values are rejected (status 5).
- One request carries at most 256 bytes, so a single PUT holds at most ~250 bytes of fields. Longer
  notes follow with APPEND (v6, below).

### APPEND (v6, firmware 1.3): long notes

`0x1A` request: `id u16`, `tag u8` (5, notes), bytes (1..253; 232 per request fit the encrypted link).
The notes of the entry **this session added last** (a confirmed PUT with `id = 0`, or one under an IMPORT
grant) grow by these bytes; status 0. Any other entry, an entry changed since, or after the session ended:
status 4. Another tag: status 5; more than 3900 bytes of notes in all: status 5, nothing changed. No
confirmation: growing the entry just added is the same as having added it whole. The kernel checks it again
(`entry_append`, `app/vault/entries.c`): the application can only append to the entry it created last,
anything else needs the owner's CHANGE hold like any change. A key file (0.4 to 3.4 KB) or a long secure note
is stored this way; the device shows long notes page by page while SHOW is held. GET_INFO's protocol byte is 6
on firmware that has APPEND; older firmware answers 1 (unknown command). Python: `Device.append(id, tag, data)`,
`Device.long_notes()`; `csv_import.put_entry()` sends the rest of a long note after the PUT.

### Import (firmware 0.14)

IMPORT asks the owner once for a number of new entries: the device shows "IMPORT?" with the count
and "only additions: nothing changed or deleted"; the owner holds B4 (POLL 0) or presses B1 (POLL 4). While
the grant is open, a PUT with `id = 0` is stored at once and answered `0` + `id u16` (no POLL); the idle
screen shows "importing k of n" now and then. A PUT with `id ≠ 0`, DELETE and every other request are
confirmed as always. The grant ends after `count` additions, 60 s without a PUT, CANCEL, a new IMPORT, a
lock or when the port closes; one audit record (result 13 `import`, title "k of n added", note why it
ended) is written then. A count of 0 or above 250 is status 5. Firmware before 0.14 answers 1 (unknown
command): the host then confirms every entry on its own (`Device.import_begin()` returns False).
Python: `python3 -m inkvault_agent.link import-csv EXPORT.csv [--dry-run]` (Chrome / Edge, Firefox,
Safari, Bitwarden, KeePassXC CSV exports; `inkvault_agent/link/csv_import.py`), `import-ssh [DIR]` (the private
keys of `~/.ssh` as notes, `ssh_keys.py`).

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
- pass 1, index 0 … n−1: accepted only after a complete pass 0. Every entry of the backup is staged
  with its id; the old entries stay until the last record, which commits the new set at once (see
  [VAULT_DESIGN.md](VAULT_DESIGN.md) §5) and answers `done = 1` and the number of entries. Anything
  that stops pass 1 earlier (power, lock, `CANCEL`, an error) leaves the old entries unchanged; if the words were entered, this device now keeps the backup's key, so the
  same words open its next backups.

**Merge (v10).** `RESTORE` with the header followed by one option byte `0x01` merges instead of replacing:
the device shows "MERGE BACKUP?" ("keeps all n here", "adds what is new") and the kernel's band says
"MERGE BACKUP / adds new entries"; the hold allows only a merge. Pass 0 is the same. In pass 1 each backup entry
that has no identical entry on the device (same type, same fields byte for byte) is added under a new id; nothing
is deleted or changed, smart-card keys and passkeys stay, and the device keeps its own backup words. The entries
are written one by one: an interrupted merge keeps what it added, and the same merge again adds only the rest. The
last record answers the number of entries added. Any other option value is 3 (format); a device before v10 answers
3 to a 61-byte header.

A damaged or foreign record answers 15, a record out of order 5. Sending the last index again
repeats the previous answer. Locking the vault or `CANCEL` ends a backup or restore.

## Fill (v4)

The host agent looks at the active window and builds a *fill plan* (JSON, no secrets:
`host/inkvault_agent/schema/fill_plan.schema.json`). The Python library turns it into FILL_BEGIN.
The device decides by its **own policy** (below) and the owner's button; the plan's hints (page kind,
`looks_like`, risk) can only make the device more careful, never less. The device types the values
itself as the USB keyboard; values never travel over the link.

### Rules

- FILL needs the vault **unlocked** (else 8). No SESSION is needed: every fill is confirmed on the
  device, and the only thing the host learns is the title of the entry or profile the owner allowed.
- One fill at a time. A new FILL_BEGIN ends an active fill. While a request waits for the owner, other
  confirmed requests get 6. A fill is not shown (6) while the owner enters the PIN, types, uses the
  generator or the settings.
- After the owner allowed it, the host sends FILL_FIELD for the fields **in the order it wants them
  typed**, each after it focused that field. Every field index can be typed **once**.
- A fill ends with FILL_END, a new FILL_BEGIN, the vault locking, a USB reset, or **60 s** without a
  FILL_FIELD (counted from the allow and from the end of each typed field). The device then shows what
  was typed and what was not. Nothing is ever typed later on its own.
- Values are never printed on the console and are not shown on the screen.

### FILL_BEGIN (0x20)

Request:

| Size | Field | Values |
|---|---|---|
| 1 | `kind` | 1 login, 2 totp, 3 change_password, 4 identity_form (schema `page.kind`; `unknown` is not sent) |
| 1 | `risk` | 0 low, 1 medium, 2 high (schema `page.phishing.risk`) |
| 1 | `profile` | 0 none, 1 personal, 2 work (schema `profile`) |
| 1 + d | `dlen`, domain | ASCII, lower case, 1–100: the page's host name (schema `app.domain`, no port), or `app:<id>` for a native app |
| 1 + b | `blen`, looks_like | UTF-8, 0–40 (schema `page.looks_like`, empty = unknown) |
| 1 + n | `n`, `types[n]` | n = 1–16 wire field types in plan order (table below) |

Wire field types (one table: `host/inkvault_agent/link/wire.py`):

| Code | Schema name | Filled from | Kinds |
|---|---|---|---|
| 0 | other | nothing (FILL_FIELD on it is 5) | all |
| 1 | username | entry user | login, change_password |
| 2 | email | login: entry user; identity_form: profile e-mail | login, change_password, identity_form |
| 3 | password | entry password | login |
| 4 | current_password | entry password | login, change_password |
| 5 | new_password | device-generated password | change_password |
| 6 | totp | current TOTP code of the entry | login, totp |
| 16 | given_name | profile | identity_form |
| 17 | family_name | profile | identity_form |
| 18 | full_name | profile (given + family if empty) | identity_form |
| 19 | street | profile | identity_form |
| 20 | city | profile | identity_form |
| 21 | postal_code | profile | identity_form |
| 22 | country | profile | identity_form |
| 23 | phone | profile | identity_form |
| 24 | birth_date | profile | identity_form |
| 25 | id_number | profile | identity_form |

`after` of FILL_FIELD: 0 none, 1 Tab, 2 Enter (schema `none`, `tab`, `enter`).

Answers:

- 2 / 5 at once for a malformed request: lengths, unknown kind/type, a type not allowed for the kind
  (table), a plan of only `other` fields, domain not lower-case printable ASCII without spaces.
- **4 + `reason`** at once when the policy refuses; the device shows why:
  `2` phishing blocked (BLOCKED screen), `3` nothing on the device may fill this (screen
  "no entry for <domain>"), `7` card request whose shop host does not fit the screen in full.
- **7** pending: the request is on the screen. POLL then answers 7 while the owner decides, and
  - 0 + `fill_id u8` (1–255), `n u8` (= the plan's n), `tlen u8` + title of the chosen entry/profile;
  - 4 + `reason`: `1` the owner refused, `4` no answer within 60 s, `5` cancelled (vault locked,
    CANCEL, USB reset).

### Device policy

1. **Domain of an entry** = host of its URL field: scheme, user info, port, path, query and fragment
   removed, lower case. A URL `app:<id>` binds the entry to a native app and matches only the
   identical `app:<id>` domain.
2. **Binding (allows a fill): exact host.** An entry fills only where the plan's domain equals its
   host. An entry URL with an explicit wildcard host `*.base` (e.g. `https://*.northwind-bank.localhost`)
   matches `base` and every subdomain of it. No implicit "same site" (`a.github.io` and
   `b.github.io` are different owners).
3. **Registrable domain** of a host = its last two labels, or the last three if the last two are a
   known public suffix (`co.uk`, `org.uk`, `ac.uk`, `gov.uk`, `com.au`, `net.au`, `org.au`, `co.nz`,
   `co.jp`, `com.br`, `gov.sk`, `gov.cz`, `co.at`, `or.at`); IP addresses and one/two-label hosts as
   they are. Used **only** to tell a look-alike (other registrable domain) from a harmless miss
   (a subdomain of the entry's site without a wildcard → reason 3, not BLOCKED).
4. **Candidates** for login / totp / change_password: password entries (type 1) bound to the domain
   (rule 2). A `totp` field additionally needs a TOTP secret in that entry, or a TOTP entry (type 2)
   bound to the same domain.
5. **Look-alike block** (checked first, reason 2): the plan says `risk = 2` (high); or there is no
   candidate and `looks_like` and the title of an entry whose host has **another registrable domain**
   contain one another (ASCII case-insensitive, both at least 3 characters — shorter hints are
   ignored). The BLOCKED screen says "looks like <title> — but the site is <domain> — nothing
   was typed". Long domains are shown by their last 20 characters (the part an attacker cannot
   choose); `xn--` labels are shown raw, never decoded.
6. No candidate → reason 3. Several → the owner picks one on the request screen (B2/B3 move,
   hold B4 allows the selected one).
7. **identity_form**: the profile given by `profile` (or, if 0, the only profile on the device; with
   two profiles the owner picks). Allowed on any domain; the screen lists every field and the domain;
   `birth_date` and `id_number` are highlighted in red. No profile → reason 3.
8. Only the confirmed field list is typed, only on FILL_FIELD, each index once.
9. **Domain charset** (checked on the device, status 5 otherwise): a host name `[a-z0-9.-]`, or `app:`
   followed by `[a-z0-9:._-]`; 1–100 characters.

### Request screens

```
FILL REQUEST                 BLOCKED                   FILL FORM
site: devhub.localhost       looks like:               site: shop.localhost
entry: DevHub                  Northwind Bank          profile: personal
fields: user, password,      site:                     name, street, city,
  2FA code                     northwind-bank.example  postal code, phone
hold B4: allow  B1: deny     nothing was typed         hold B4: allow  B1: deny
```

While typing: `typing 2/3: password`. After the end: `filled: user, password` / `not typed: 2FA`.

### FILL_FIELD (0x21), FILL_END (0x22)

FILL_FIELD `fill_id u8`, `index u8` (0 … n−1), `after u8`. The device queues the value of field
`index` (plus Tab / Enter) on the USB keyboard and answers 7; POLL answers 7 while it types, then
0 + `typed u8`, `more u8`: typed 1 / 0 = the value is empty on the device (nothing typed, the `after` key neither); more 1 = a guarded chunk waits for FILL_CONTINUE (see below).
Errors at once: 16 no active fill (wrong id, ended, expired), 5 index out of range / `other` field /
already typed, 6 the previous field is still being typed, 13 the keyboard is not configured by the host.

**Guarded typing of secret fields** (v4). The device types `password`,
`current_password`, `new_password`, `totp`, `birth_date` and `id_number` in **chunks of 2
characters** (it decides by the field type, never by a host flag). FILL_FIELD types chunk 0; its POLL
answer is `typed u8`, `more u8` (1 = another chunk waits). The agent checks the focus, then sends
**FILL_CONTINUE** `fill_id`, `index`, `chunk` (1, 2, …) for each next chunk: 7 → POLL → `typed`, `more`.
The `after` key goes with the last chunk. A CONTINUE for a chunk that was already typed answers 0 +
`1, more` without typing again (a lost answer can be repeated); a chunk number ahead of the next one
is 5; a CONTINUE for another field is 5. If no CONTINUE arrives within **2 s after a chunk finished**,
the fill ends as "agent gone" (a hung or dead host). FILL_END, CANCEL, STOP, lock, USB reset, port
close and that timeout drop the keyboard queue at once and send a released-keys report; the screen
then says `stopped N/M chars` (counts only). Other field types are typed in one go (`more` = 0).
After pairing these commands are accepted only inside SECURE. With an agent that checks the focus between
POLLs (~30 ms) a focus change costs about one character, in the worst case one chunk (2 characters).
Python: `FillSession.type_field(index, after=None, watch=None)` drives the chunks; `watch()` is called
between POLLs and before each FILL_CONTINUE; False → FILL_END and LinkError("aborted").

**Submit key alone** (v4): FILL_FIELD with `index = 0xFF` and `after = 2` presses Enter without a value.
Allowed once per fill and only after every non-`other` field was typed (or answered empty), else 5.
The agent types the last value with `after = 0`, checks that the focus is still in that field (a page
script may move it during typing), and only then asks for the Enter. Answer 7 → POLL → 0 + `typed 1`.
`after = 2` on a value still works for agents that cannot check the focus.

FILL_END `fill_id u8` → 0 (also when the fill already ended: idempotent).

Typical exchange:

```
host                                   device
FILL_BEGIN login devhub.localhost       7  (FILL REQUEST on the e-paper)
POLL ... POLL                           7 ... 0 fill_id=17 n=2 "DevHub"   (owner held B4)
(focus user field) FILL_FIELD 17 0 tab  7 → POLL → 0 typed=1
(focus password)   FILL_FIELD 17 1 enter 7 → POLL → 0 typed=1
FILL_END 17                             0
```

## Flow grant (v4): one confirmation for a multi-page sign-in

> Build option: `INKVAULT_FLOW_GRANT` (CMake, default **OFF**, on in the demo build; `FLOW=ON
> firmware/tools/build_flash.sh`). With it off, a FILL_BEGIN with the flow flag answers the value error and
> FILL_STEP is not routed (error status); hosts fall back to one FILL_BEGIN per page. SIGN-IN MOVED: when the new host has no entry the screen adds
> "no entry for this site: nothing will be typed there.".

FILL_BEGIN may end with three more bytes `flags u8` (bit 0 = flow), `max_steps u8` (1–5), `ttl_s u8`
(1–180); only for login / totp plans (else 5). The plan's fields are the **login kit** of the whole
sign-in; the owner confirms once ("SIGN IN · up to N pages, same site, T s"). After the allow every page,
the first one too, is announced with **FILL_STEP** (0x28) `fill_id`, `dlen` + domain, `kind` (1 login, 2
totp), `n`, `indices[n]` (plan positions of the fields on that page). The device answers 0 at once and
shows "typing · step k/N" — or 4 + **reason 6** ("new confirmation needed") and the grant ends, when: the
TTL is over, more than max_steps pages, the domain is not the exact granted host (screen "SIGN-IN MOVED
from / to"), a kind other than login / totp, an index out of range / `other` / not allowed for the kind /
already typed / repeated (each field once per grant: a page that asks for the password again needs a
fresh confirmation). FILL_FIELD then accepts only the indices of the current page; the submit-only Enter
(index 0xFF) is allowed once **per page**, after that page's fields. The grant also ends on B1, lock,
idle 60 s, USB reset, port close and FILL_END. Python: `dev.fill_begin(plan, flow=True | {"max_steps": 3,
"ttl_s": 120})`, `fs.step(domain, kind, fields)` (raises Refused(6)).

## Settings (v4, for the host app)

SETTINGS_GET (0x26) needs no session and returns nothing secret (also allowed plain after a pairing):
`ver u8 = 1`, `mode u8` (0 strict, 1 geek), `autolock_s u16`, `sleep_s u16`, `tz_min i16`, `full_refresh u8`
(0 rare, 1 normal, 2 off), `leds u8`, `idle_s u16` (the idle screen, 0 = off; firmware without the idle screen ends after
`leds`, Python then reports `idle_s` None), `usb_lock u8`, `host_info u8` (both None from older
firmware), `list_order u8` (0 as added, 1 A-Z), `theme u8` (0 light, 1 dark) (both None before 0.15), `host_text u8` (v9: "pc text", the status page; set on the
device only, with a hold).

SETTINGS_SET (0x27) `field u8` + value: 1 mode u8 0/1, 2 autolock_s u16 ∈ {30, 60, 120, 300, 600} (off only on
the device), 3 sleep_s u16 ∈ {0, 60, 120, 300, 600}, 4 tz_min i16 (−720…840, step 15), 5 full_refresh u8 0–2,
6 leds u8 0/1, 7 idle_s u16 ∈ {0, 60, 120, 300, 600}, 8 usb_lock u8 = 1 only (switching it off is
device-only), 9 host_info u8 0/1, 10 list_order u8 0/1, 11 theme u8 0/1. Needs a vault (8 otherwise); out-of-range → 5. Always shown as "CHANGE SETTING? <name> <old> ->
<new>" and confirmed with a hold of B4 (7 → POLL). After a pairing since boot (secure builds) only inside SECURE.
PIN, wipe and autolock off are never changeable over the link. Python: `dev.settings()`, `dev.set_setting(name,
value, on_pending=None)` (names autolock_s, sleep_s, tz_min, full_refresh "rare|normal|off", mode, leds, idle_s,
usb_lock, host_info, list_order "added|az", theme "light|dark").

the idle screen: after `idle_s` without a button and without a new screen, the unlocked device replaces any
screen that may show vault content (entry, list, TOTP, generator, settings, menu, message, PIN entry) by a
neutral "screen idle — vault still open" screen (clock, logo, auto-lock time; fast B/W cleanup refresh, so no
ghost of a secret stays). Never while typing, during a fill or on a request screen (those end by their
own 60 s timeout). Any key goes back to the entry list, B3 locks. The auto-lock keeps running separately.
Default: 2 min in the demo build, 5 min in development builds; stored in the second settings byte (bits 2-4).
Console: `ui idle <s>` / `ui idle now`.

## Identity profiles (v4)

Entry type 5. Tags: 32 given_name, 33 family_name, 34 full_name (derived when empty), 35 street,
36 city, 37 postal_code, 38 country, 39 phone, 40 email, 41 birth_date, 42 id_number,
43 profile kind (u8: 1 personal, 2 work). Title (tag 1) and profile kind are required for a new
profile; text fields 0–64 bytes. Identity tags are accepted only in type 5, and a profile holds no
password / TOTP fields (title and notes only besides 32–43). GET returns 32–40 and 43, never
41 / 42 (treated as secrets). Console `identity` lists profiles and which fields are set (no values);
CLI `inkvault_link.py identity add --profile personal --given … --email …`.

## Pairing and encrypted link (v4/v5, firmware option INKVAULT_SECURE_LINK, on by default)

Commit-then-reveal, so an active man in the middle cannot grind keys until the 6-digit SAS matches:

1. **PAIR_COMMIT (0x30)** `H` (32 B) = SHA-256("IV-COMMIT" ‖ host_pub). The device makes an ephemeral
   P-256 key pair (PKA) and answers 0 + `dev_pub` (65 B, uncompressed). One commit per pairing attempt.
2. **PAIR_REVEAL (0x32)** `host_pub` (65 B). The device checks SHA-256("IV-COMMIT" ‖ host_pub) == H
   (else status 15 and the attempt ends), computes SAS = (first 4 bytes of
   SHA-256("IV-SAS" ‖ host_pub ‖ dev_pub) as a big-endian u32) mod 10^6, written as 6 digits with
   leading zeros, shows it on the e-paper and answers 7; the host prints the
   same digits; the owner compares and holds B4 → POLL 0 (B1 / 60 s → 4). One reveal per commit.
3. Keys: HKDF-SHA256(ECDH secret, salt = host_pub ‖ dev_pub, info = "InkVault link v4") → 32 B
   host→device key, then 32 B device→host key. The ECDH private key and the shared secret are wiped
   right after HKDF.
4. **SECURE (0x31)** `counter u32` (little endian, per direction, strictly increasing from 1) ‖
   AES-256-GCM ciphertext of the inner `[cmd u8][payload]` ‖ tag 16 B. Nonce = `dir u8` (0 host→device,
   1 device→host) ‖ 7 zero bytes ‖ `counter` as u32 big endian. AAD of a request = outer `cmd ‖ seq`;
   AAD of a response = `0xB1 ‖ seq ‖ request counter` (u32 little endian; binds the response to its
   request). The outer response is status 0 + `counter u32 LE ‖ ciphertext ‖ tag` of the inner
   `[status][data]`; inner payloads are at most 235 bytes each way (LIST pages get shorter).
   A counter that does not increase → status 3; counter 0xFFFFFFFF ends the session.
   SECURE before a completed pairing → status 9; the inner frame is never parsed as plain.
5. Once a computer is paired (v5: stored on the device) or was paired since boot, everything except PING,
   GET_INFO, GET_TIME, LOCK, SETTINGS_GET, HOST_STATUS, DEVICE_PROOF and PAIR_COMMIT / PAIR_REVEAL / PAIR_RESUME is accepted only
   inside SECURE (else 17) — also after the session ended (lock, re-plug, port closed). POLL and
   CANCEL may come plain only while a pairing waits for the owner, plus one POLL for its outcome (0 or 4). A plain PAIR_COMMIT or PAIR_RESUME while a
   session is **in use** (confirmed by the owner, or at least one authentic SECURE frame) answers 6 (no teardown
   without the key); counter 0xFFFFFFFF ends the session only in an authentic frame. The session and its keys end (and are wiped) on lock, USB reset or a failed
   pairing. Setting "secure link required": FILL only inside SECURE even before pairing;
   the FILL REQUEST screen shows `link: SECURE <first 2 SAS digits>` or `link: PLAIN`.

### Paired computers (v5)

6. **Pair key.** A confirmed pairing also gives a 32-byte pair key: HKDF-SHA256(ECDH secret, salt =
   host_pub ‖ dev_pub, info = "InkVault pair key v5"). The device stores it when the owner holds B4, in one
   encrypted device record of the vault (id 513: up to 4 computers, newest first, the oldest is replaced;
   never in a backup or a restore, erased with the vault). The computer keeps it in a file only its user can
   read (`~/.config/inkvault/pairs.json`, mode 0600, by device UID). Computer id = first 8 bytes of
   SHA-256("IV-PAIR-ID" ‖ pair key).
7. **PAIR_RESUME (0x33)** `id` (8 B) ‖ `nonce_h` (16 B, random), plain, vault unlocked. The device looks the
   id up (constant-time compare), answers 0 + `nonce_d` (16 B, TRNG) and both sides derive the session keys
   with HKDF-SHA256(pair key, salt = nonce_h ‖ nonce_d, info = "InkVault link v5 resume") → host→device
   key, device→host key; counters start again at 1. Nothing is shown and nothing is confirmed: the owner
   confirmed this computer when it was paired. Errors: 2 length, 8 locked, 10 unknown id (pair again with
   the code), 6 a session in use. The id is not secret; a resume without the key only opens a session nobody
   can use, and it is replaced by the next PAIR_RESUME or PAIR_COMMIT until its first authentic frame, so a
   stranger cannot lock out the paired computer.
8. **Forget.** The device menu "computers" lists the paired computers (short id and pairing date); holding
   FORGET (B4) erases all of them and ends the current session; plain vault / fill commands stay refused
   until the next restart (a pairing happened since boot). Console: `pair` (state and list),
   `pair forget`. The host library drops a stored key the device answers 10 to.
9. Host library (`Device`): `pair()` stores the key, `resume()` uses it; any request refused with 17, or a
   SECURE frame answered 9 (session ended), resumes once with the stored key and is sent again (the device
   did not execute it). The desktop app resumes on its own after every unlock. CLI: `inkvault_link.py pair`.

### Device proof (v7, firmware 1.5)

10. **DEVICE_PROOF (0x34)** `challenge` (32 B, random from the computer) → 0 + proof key (65 B, uncompressed
    P-256 point `04 ‖ X ‖ Y`) ‖ `r` ‖ `s` (32 B each, big endian): an ECDSA P-256 signature of
    SHA-256("InkVault device proof v1" ‖ challenge). Plain or inside SECURE, vault locked or unlocked, no
    confirmation, nothing on the screen. Errors: 2 length (a challenge of another size), 13 crypto error.
11. **The key.** The private key is derived in the kernel (`app/crypto/devproof.c`) from the hardware unique
    key: d = SHA-256(SAES-ECB with DHUK of the 32 bytes "inkvault-proof-1inkvault-proof-2" ‖ "InkVault device
    proof key v1" ‖ counter), the first counter (0, 1, …) that gives 1 ≤ d < n. It is the same at every start,
    also after a wipe or a restore, different on every chip, and never leaves the kernel (wiped after each
    signature; the signature is verified with the public key before it is sent, against fault injection). It
    signs nothing but the domain-separated challenge. One answer takes about 60 ms.
12. **The computer's check.** At pairing (after the owner confirmed the code, inside the encrypted link) the
    host library stores the proof key next to the pair key (`pairs.json`, `"proof"`); a pairing made with
    earlier firmware learns it at its next resume. Later, at every connect and before the PIN is typed, it
    sends a fresh challenge and compares: `Device.check_device()` → `verified` (the stored key signed it),
    `different` (another key, a bad signature or no answer: a look-alike with a copied fingerprint picture),
    `unknown` (no key stored), `unsupported` (firmware before v7). CLI: `python3 -m inkvault_agent.link verify`
    (exit 0 verified, 3 different, 2 not checked). The desktop app checks at every connect and blocks fills and
    the vault (gate state `not_genuine`) with a warning not to type the PIN when the answer is `different`.
13. The proof key is public; it identifies the chip to anyone who asks over USB, like the UID in GET_INFO
    and the fingerprint on the lock screen.

## Bootloader self-update (v8, firmware 1.5)

**BOOT_UPDATE (0x35)** replaces the bootloader with a signed `.ivbl` file (format and checks:
`firmware/UPDATE_FORMAT.md` "Bootloader self-update"). Vault command: needs the vault unlocked and a session.
The first payload byte is the sub-command:

| sub | Payload after it | Answer |
|---|---|---|
| 0 begin | — | `status u8`: the staging area is erased |
| 1 write | `offset u32` + file bytes (a multiple of 16, in order, each byte once) | `status u8` |
| 2 check | — | `status u8`, `version u32`, `installed u32`, `size u32`, `key u8` (0 release, 1 development), `dev u8` (a development bootloader), first 8 bytes of the image SHA-256 |
| 3 install | — | 7: **NEW BOOTLOADER?** on the device, hold B4 → POLL → `status u8` (0 installed) |

`status`: 0 ok, 1 nothing staged, 2 bad offset, 3 flash error, 4 the firmware reaches into the staging area,
5 not a bootloader file, 6 key not trusted by the installed bootloader, 7 bad signature, 8 hash differs, 9 not a
bootloader image, 10 not newer (release bootloader), 11 development bootloader for a release bootloader, 12 not
confirmed, 13 supply low, 14 bootloader pages write-protected. The kernel binds the owner's hold to the staged
image (first bytes of its hash), so the file cannot be swapped after the question. Host:
`Device.boot_update(blob)`, CLI `python3 -m inkvault_agent.link boot-update FILE.ivbl`; HIL check `bootupd`.

## Capabilities in GET_INFO (v4, build options)

GET_INFO `flags` bits 9..12 say what the firmware build can do (CMake options): bit 9 secure link,
bit 10 flow grant, bit 11 change password, bit 12 audit log. Python: `dev.info()["caps"]`
→ `{"secure_link", "flow_grant", "new_password", "audit"}`; builds before these bits report all False.

Bit 13 **pin_off** (for the app's "debug: PIN off" banner): a development build — its UART console can
unlock the vault (`vault unlock <PIN>`) and emulate buttons, so the PIN is not only entered on the device. The
demo build (INKVAULT_DEMO_BUILD) never sets it. Python: `dev.info()["pin_off"]` (bool; None on firmware
before 0.13, which did not send it; MockDevice: None unless a test sets `mock.pin_off`).

Bit 14 **expiry** (tag 13, FILL_OK `exp_days`), bit 15 **host_status** (HOST_STATUS 0x29). Python
`caps["expiry"]`, `caps["host_status"]`.

## Entry expiry (v4)

Field tag 13 `expires`: u32 LE unix UTC seconds, exactly 4 bytes, 2000-01-01 … 2100-01-01 (else 5); length 0 removes
it; public in GET; "exp" on the CHANGE ENTRY screen. The device shows (only while its clock is valid) in the list:
nothing > 30 days, `12d` 7–30 days, inverted `!5d` 1–6 days, `!5h` < 24 h, `!` expired; the entry view always shows
`expires 3 dec 2026` + the marker (+ "expired N days ago"). FILL_OK (POLL answer of FILL_BEGIN) gets a trailing
`exp_days i16` after the title: days left rounded up, expired = −1 − whole days since; 0x7FFF = no date or clock not
valid. Python: `FillSession.expires_days` (None for 0x7FFF or older firmware), `wire.encode_expires(unix | None)`,
`wire.expiry_days()`. Console: `entry exp <id> <unix>|+<d>|+<h>h|-<d>|off`.

## Host status (v4)

HOST_STATUS 0x29 shows the computer's CPU / RAM load and the newest notice code on the idle screen only (never on
a request or PIN screen). Plain allowed after a pairing (numbers and codes only). Not activity: it does not reset the
idle / auto-lock / standby timers (`power_note_activity` skipped for this frame, also inside SECURE since v9). Answers: 2 bad length, 5 bad version / value / code, 8 vault locked, 4 switched off on the device (setting
"host info"), 6 sooner than 5 s after the last accepted one, 1 on firmware without it. Codes (device texts, never
host text): 1 fill done, 2 fill blocked (!), 3 clock synced, 4 entry expires (!), 5 backup due (!); the arg is kept
by the app (the device never names an entry or site on the idle screen). A notice is cleared by any key and on lock;
no packet for 30 s → `--`. Redraw at most every 10 s for changed numbers (≥ 5 points), at once for a new code.
Python: `dev.host_status(cpu_pct, ram_pct, codes=[(code | name, arg)])`, MockDevice `host_status_last`. Console:
`ui host <cpu> <ram> [code]`, `ui hostinfo on|off`.

## Status page (v9)

HOST_PAGE 0x36 carries the computer's **own words**, so it has stricter rules than HOST_STATUS: it is accepted only
**inside SECURE** (a paired computer; plain → 17), only while **unlocked** (8), and only with both "host info" and
**"pc text"** on (4). "pc text" is off by default; switching it on counts as a weaker setting, so the kernel stores it
only after the owner held B4 on its band ("WEAKER +PC TEXT"); SETTINGS_SET cannot switch it. At most one page per
2 s (6). Not activity.

Request: `ver u8 = 1`, `flags u8` (bit 0: a note follows and replaces the shown one; bit 1: clear the note; never
both; other bits 0), `n u8` (0–6), n × {`pct u8` (0–100, 255 = no bar), `llen u8` (1–8), label, `tlen u8` (0–8),
text}, then with bit 0 `nlen u8` (1–96) and the note. All text is printable ASCII (0x20–0x7E); anything else → 5;
the request must end exactly after the last field (2). The gauges replace the previous ones; the note stays until
replaced, cleared or the vault locks.

The device shows the page only on the idle screen, under the clock, inside an inverted **FROM COMPUTER** frame:
one row per gauge (label, text on the right, a bar under it) and the note word-wrapped below; a note longer than the
box turns its page every 6 s (`2/3` in the corner). Never on the lock screen, a request or PIN screen or the list.
No page for 2 minutes → the normal idle screen again. Locking drops the page. Redraws: a new note at once (at most
every 3 s), changed gauges (≥ 5 points or new text) at most every 10 s.

Python: `dev.host_page([(label, pct | None, text)], note=None | str, clear_note=False)`; `wire.encode_host_page()`
cuts labels / texts to 8 characters and the note to 96 and replaces non-ASCII with `?`. MockDevice
`host_page_last`. Console: `ui hosttext on|off`, `ui page` (state), `ui page demo [note]` (development builds:
a sample page).

## USB drive and USB loss

the USB drive's medium is present only while the vault is unlocked (a read-only volume generated on the fly,
`app/vdrive.h`; inserted after an unlock, ejected before the key is wiped on lock); the USB function stays enumerated (a card reader without a
card). when the USB host was configured while unlocked and then is gone (unconfigured or suspended) for 1.5 s,
the device locks like the manual lock. Setting `usb_lock` (default on); console `usb stop` emulates the loss.

## Audit log (v4, firmware option INKVAULT_AUDIT, on)

The device appends one record per fill outcome, kept encrypted in the vault record log as a ring of the
newest 64 (vlog ids 447..510, hidden from LIST / GET / PUT / DELETE and from backups; entries use ids
1..446). Nothing is logged while the vault is locked. Records never hold a value: only the domain, the
entry title, field types and the result.

AUDIT_READ (session required, like LIST): request `after u32` (0 = from the oldest kept). Response
`last u32` (newest number) then `[len u8][record]` for the records numbered above `after`, oldest first,
as many as fit the frame; no records = up to date. Record (little endian):

| Bytes | Field |
|---|---|
| 4 | `no` running number |
| 4 | `time` unix UTC |
| 1 | flags: bit 0 time valid (RTC set) |
| 1 | result: 1 typed, 2 partial, 3 nothing, 4 refused, 5 blocked, 6 no_entry, 7 timeout, 8 step (flow page), 9 moved, 10 manual (typed from the device menu), 11 pw_saved, 12 pw_kept, 13 import (an import grant ended) |
| 1 | reason (refusal reason 1–7, 0 none) |
| 1 | kind (1 login, 2 totp, 3 change_password, 4 identity_form, 5 card_form, 0 device menu) |
| 1 | step (flow page number) |
| 1 + n | `n`, `types[n]` (wire field types of the request) |
| 2 | `done` u16: bit i = field i typed (step records: fields announced on that page) |
| 1 + d | domain (moved: the new host; manual: empty) |
| 1 + t | entry title (blocked: the entry the page imitates) |
| 1 + m | note: why it ended ("fill done", "agent gone", "refused on the device", "sign-in moved", …) |

Python: `dev.audit(after=0)` → list of dicts (`no, time, result, reason, kind, step, types, done, domain,
title, note`); MockDevice keeps the same records. Device: menu → "history" (newest first, B1 newer / B2
older); console `audit [n]`.

## Change password (v4, firmware option INKVAULT_NEW_PASSWORD, off by default)

Plan `page.kind = change_password` with `current_password` and one or two `new_password` fields (plus
username / email). When the owner allows the fill, the device generates the new password (generator
settings; characters, at least 16, else the default 20 of all classes) and stores it in the entry as a
*pending* field (tag 11) **before** anything is typed — so a lock or reset never loses it. `new_password`
fields type the pending value (guarded chunks like every secret), `current_password` the stored one.

After FILL_END of a fill that typed a new_password, the device shows NEW PASSWORD: "did the site accept
the new password?" — hold B4 = SAVE (the pending value becomes the password, the old one is kept as tag
12), B1 = NO (the pending value is dropped). No timeout. FILL_END then answers one byte `1` (the owner is
being asked; `FillSession.end()` returns True / `fs.new_password_pending`), and FILL_BEGIN answers BUSY
until the owner has answered. If the vault locks first, nothing is decided: the pending value stays and
the next change-password fill types the same one again. Audit records `pw_saved` / `pw_kept`.

## Absolute pointer (v4, planned)

POINTER_CLICK `fill_id u8`, `x u16`, `y u16` (0–32767 across the screen): one left click through an
absolute-pointer HID interface, allowed only inside an allowed fill before its FILL_FIELD calls
(zero-install mode: the host has no software, a second computer sees its screen).

## Security notes

- Threat: malware on the host talking to the port. It can see the entry list only after the owner
  allowed a session on the device while unlocked; it can never read passwords, TOTP secrets or
  notes; it cannot change or delete anything without a hold of B4 on a screen that says what will
  happen; it can lock the vault (harmless).
- A host can read secrets it writes itself (a typed password, an imported TOTP URI): they come
  from the host anyway. `0x80` lets the device make the password so that the host never sees it.
- The link is plain over USB until pairing. The device is the only trust anchor: read the
  confirmation screen, not the host's output.
- FILL (v4): the host agent and its AI are untrusted input. A compromised or prompt-injected agent
  can at most ask; the device types only an entry bound to the page's domain, only after the owner's
  hold of B4 on a screen that names the site and the fields. A wrong focus can make the device type
  a value into the wrong field of the *same* window: the agent focuses, the device cannot see it.
- `ENTER_DFU` is confirmed on the device ("UPDATE FIRMWARE?", hold B4) since v4.
- Demo build (`DEMO=1 firmware/tools/build_flash.sh`): no USB debug console interface (only HID,
  the companion CDC, MSC and, with `CCID=ON` / `FIDO=ON`, the smart-card reader and the FIDO2 security key;
  `USB_BCD_DEVICE` in `app/usb/usb_desc.h`), the ST-LINK UART console keeps only `help`, `info`, `btn`, `time` (read-only, including `time cal`), `epd`, `selftest [bench]`,
  `fp` (device fingerprint), `fault` (show or clear the last crash record), `mpu` (memory protection regions), `pvd` (supply monitor), `tamp` (tamper detection) (plus `ccid` with `CCID=ON`, `fido` with `FIDO=ON` and `stack`, `firewall`, `defrag`, `worm`, `packer` with `GAMES=ON`);
  GET_INFO name "InkVault demo". Development
  builds keep both consoles: they can emulate buttons and must never be used as the demo.
- Backups (v3) are encrypted on the device with a key from six words that only the device and the
  owner's paper know; the host stores and returns ciphertext. See below and
  [BACKUP_FORMAT.md](BACKUP_FORMAT.md).

## Measured

200 PINGs with 0–256-byte payloads: 3.35 ms per round trip. Garbage, oversize frames (> 263 bytes
decoded) and CRC errors are answered with status 3 / 2 and do not disturb the following requests.

Tested on the board: session allow / refuse / 60 s timeout, LIST,
GET, PUT (new login with a typed and with a device-made password, otpauth import, rename with a
removed field, 2FA added to an existing login), DELETE (refused, allowed), large and small clock
changes, and the invalid requests (missing title, digits 9, unknown or repeated tag, truncated
field, unknown id, removing the title, commands while locked). The TOTP code of an imported secret
matched the host's RFC 6238 computation.

Tested on the board: BACKUP without words (14), words setup with a
wrong and then right quiz answer, export of 8 entries (3 records), the file decrypted on the host
with the words (`inkvault_link.py decrypt`) and refused with a wrong word, restore with the stored
key (an extra entry disappeared), restore after forgetting the key with wrong words first (asked
again) and then the right words, a flipped ciphertext bit (15, nothing changed), pass 1 before a
complete pass 0 (12), a record out of order (5), the same record read twice (identical), and
locking during an export (8).

Tested on the board (link v4, FILL from the uConsole with the keys grabbed by
`hid_capture.py`): DevHub login typed user, Tab, password, Enter exactly; Northwind user, password and
TOTP (the code matched the host's RFC 6238); look-alike `northwind-bank.example` → 4/2; risk high on
the bound domain → 4/2; no entry → 4/3; `login.devhub.localhost` without a wildcard entry → 4/3 (not
BLOCKED); a 2-character looks_like ignored → 4/3; upper-case domain → 5; identity form without
profiles → 4/3; FILL_FIELD on an `other` field 5, wrong fill id 16, index out of range 5, the same
field twice 5, after FILL_END 16; FILL_END twice 0; B1 → 4/1; no answer → 4/4 after 60 s.

Tested on the board: identity profiles added over the link (confirmed); identity form
typed full name (derived), street, city, postal code, phone with Tab; two profiles and `profile` null →
the owner picked the second with B3; STOP (B1) during a fill → FILL_FIELD 16; USB reset during an
allowed fill → the fill ends, after re-opening the port FILL_FIELD 16.

## Payment card (v4)

Entry type 6 CARD. Tags: 44 holder (≤ 64 B, public), 45 number (ASCII digits 12..19, Luhn-checked on PUT, secret: never
in GET, never removable), 46 expiry ASCII "MM/YY" (public), 47 last4 (GET only, computed; PUT refuses it). A new card
needs title + number + expiry; a card holds only title / notes / card tags; no entry changes to or from type 6. No CVV tag.
Fill kind 5 card_form; field types 26 cc_name, 27 cc_number (secret, guarded chunks), 28 cc_exp "MM/YY", 29
cc_exp_month "MM", 30 cc_exp_year "YY", 31 cc_exp_year4 "YYYY". Cards are not bound to a site: every card fill is
confirmed ("card request": shop host in full — wrapped 2 × 15 / 4 × 20, else refused with reason 7 — card title,
•••• last 4, what will be typed, "you type the CVV"); several cards → pick with B2/B3. Never a flow grant (flow bytes
with kind 5 → 5). Look-alike / risk high → BLOCKED as for logins. Audit records hold the card's title, never digits.
Python: wire.KINDS["card_form"], CARD_TAGS, card_fields(holder, number, expiry), card_number_ok, card_expiry_ok,
wrap_domain / card_screen_fits, REASON_SHOP_TOO_LONG; MockDevice the same (vault JSON type "card": holder, number,
expiry). No GET_INFO caps bit (all 16 used): firmware ≥ 0.13.
