# InkVault encrypted backup — format 1

A backup holds every entry of the vault (titles, user names, URLs, passwords, TOTP secrets, notes),
encrypted on the device. The computer that stores the file never sees the key. With the six backup
words the file can be restored on any InkVault, and decrypted on a computer in an emergency.

Firmware: `firmware/inkvault_cmake/app/backup/`. Host: `firmware/tools/inkvault_link.py`
(`backup`, `restore`, `backup-info`, `decrypt`), `host/inkvault_agent/link/backupfile.py` and `export.py`, the
desktop app (Backup). Transport: [LINK_PROTOCOL.md](LINK_PROTOCOL.md) v3.

## 1. Backup words and key

- Device menu → **backup words**. The device draws six words from the
  [EFF large wordlist](tools/data/README.md) (7776 words) with its hardware random number generator,
  each word uniformly (rejection sampling): 6 × log2(7776) ≈ **77.5 bits**.
- The words are shown once, on the e-paper only. The owner writes them on paper. The device checks
  two of them ("which is word 4?", four choices on the four buttons); a wrong answer shows the words
  again. The screen is then cleared with a full refresh.
- The backup key:

  ```
  passphrase = the six words, lower case, joined by single spaces (ASCII)
  BK = PBKDF2-HMAC-SHA256(passphrase, salt, iterations, 32 bytes)
  ```

  `salt` is 16 random bytes made with the words, `iterations` = 100 000 (about 2.5 s on the
  STM32C5 HASH peripheral, run in slices so the screen and USB keep working).
- The device stores `iterations`, `salt` and `BK` in the vault's system record (id 511), encrypted
  with the vault key like every entry. The words themselves are not stored. New words replace the
  key; backups made before still need the old words.
- After a restore with words, the device keeps the backup's key, so the same words keep working.

## 2. File layout

A file is a 60-byte header followed by records. Integers are little endian unless noted.

**Header**

| Offset | Size | Field |
|---|---|---|
| 0 | 4 | magic `IVB1` |
| 4 | 1 | format version = 1 |
| 5 | 1 | KDF = 1 (PBKDF2-HMAC-SHA256) |
| 6 | 2 | reserved, 0 |
| 8 | 4 | iterations |
| 12 | 16 | salt |
| 28 | 8 | nonce prefix (random per backup) |
| 36 | 4 | created, Unix seconds UTC (0 = clock not set) |
| 40 | 2 | number of entries |
| 42 | 2 | firmware version major, minor |
| 44 | 16 | key check: AES-256-GCM tag of an empty message, key BK, nonce = prefix ‖ FF FF FF FF, AAD = header bytes 0–43 |

**Record** (one per link frame)

| Size | Field |
|---|---|
| 1 | flags: bit 0 = last record |
| 1 | n = plaintext length, 0–192 |
| n | ciphertext |
| 16 | GCM tag |

Record *i* (from 0) is AES-256-GCM with key BK, nonce = prefix ‖ *i* (u32 **big** endian) and
AAD = header bytes 0–43 ‖ *i* (u32 LE) ‖ flags ‖ n.

This is the STREAM construction: every record is bound to this backup (the header, which holds a
fresh random prefix), to its position and to whether it is the last one. Records cannot be
reordered, dropped, truncated or mixed between backups without failing a tag. The header itself is
authenticated by the key check and by every record.

**Plaintext stream**: the records' plaintexts joined give the entries one after another:

| Size | Field |
|---|---|
| 2 | entry id (1–446) |
| 1 | type: 1 password, 2 TOTP, 3 note, 5 identity profile, 6 payment card |
| 2 | length L |
| L | fields: `[tag u8][len u16][value]` … (tags as in LINK_PROTOCOL.md "Entry types and field tags") |

An entry may span records. The stream ends with the record flagged last, at an entry boundary.

Smart-card keys (type 4) never leave the device, not even encrypted: they are not exported, a type 4
entry in a file is skipped on restore, and a restore deletes the device's own key (the RESTORE screen says so).
The fill history is not part of a backup.

## 3. Restoring

On the device (`inkvault_link.py restore FILE`):

1. The host sends the header. The device shows the date and the number of entries; the owner
   allows it (hold B4).
2. If the header's salt and key check match the key stored on this device, no words are needed.
   Otherwise the device asks for the six words on its own screen with the **word picker**: the
   range of the list is cut into four alphabetical parts, one per button, each shown as its first
   and last word ("abacus .. doorway"); the owner presses the part that holds the word, about seven
   presses per word. Hold B1 goes back a step, hold B2 cancels. The key is then derived and checked
   with the key check; wrong words are asked again.
3. The host sends all records for checking (pass 0): every tag, the record order, the end flag and
   the entry stream (ids unique and in range, sizes, field lists). Nothing changes yet.
4. The host sends all records again (pass 1): the device writes the backup's entries with their ids
   as staged records next to the old ones. With the last record it writes one commit record, which
   replaces all entries at once.

A power loss, a lock, a cancel or an error during pass 1 leaves the old vault exactly as it was (the
staged records are ignored and collected later); run the restore again. The flash needs room for the
old and the new entries at the same time; if it is too full, the restore fails and changes nothing.

On a computer (`python3 -m inkvault_agent.link export FILE --format browser|bitwarden|keepassxc|txt|json -o OUT`,
`export-ssh FILE -o DIR`, the desktop app's Backup → Export, or `inkvault_link.py decrypt FILE -o OUT`;
`host/inkvault_agent/link/backupfile.py`): the words are typed on that computer and the output holds every
secret in clear text. Use it to move to another password manager or back into a browser, on a computer you
trust, and delete the output afterwards. Entries come out in the vault JSON format, which `load-vault` reads
back into a device.

## 4. Security notes

- An attacker with the file but without the words faces 77.5 bits of entropy behind 100 000
  PBKDF2 iterations (about 2^94 HMAC operations).
- The words never pass through the computer when backing up or restoring on an InkVault. They are
  shown only during setup, on the device's own screen.
- The file reveals the number of entries, the creation time and the firmware version (header), and
  roughly the total size of the entries.
- The backup is as strong as the paper with the words: keep it apart from the device and the files.
- The key stays inside the vault (encrypted with the vault key, which is bound to this chip by
  SAES/DHUK); a wiped vault loses it, the words bring it back.
