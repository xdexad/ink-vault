# InkVault companion link protocol — version 1

Binary request/response protocol between the host tool (companion app) and the device.
Firmware: `firmware/inkvault_cmake/app/link/`. Reference host client: `firmware/tools/inkvault_link.py`.
Status: **v1, development** (2026-11-23). No vault commands yet.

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
| 6 | busy |

The host sends one request and waits for its response (timeout 1 s) before the next one.

## Commands

| Cmd | Name | Request payload | Response data (after status) |
|---|---|---|---|
| 0x01 | PING | any bytes (≤ 256) | the same bytes |
| 0x02 | GET_INFO | — | `proto u8`, `fw_major u8`, `fw_minor u8`, `fw_patch u8`, `flags u16`, `uid 3×u32`, `name` ASCII (rest) |
| 0x03 | GET_TIME | — | `valid u8`, `unix u32` (UTC seconds), `ms u16` |
| 0x04 | SET_TIME | `unix u32` (2000-01-01 … 2099-12-31) | — |
| 0x05 | ENTER_DFU | — | — (then the device reboots into the ROM USB DFU bootloader after ~200 ms; status 4 if not compiled in or not possible) |

`GET_INFO.flags`: bit 0 RTC set, bit 1 vault present, bit 2 unlocked, bit 3 USB drive medium
present, bit 4 USB drive writable.

A response payload is at most 257 bytes (status + 256 data bytes).

## Security notes (to be extended with the vault)

- v1 exposes no secrets. Vault commands will require the device to be unlocked and, for anything
  that reveals or changes secrets, a physical confirmation on the device.
- `SET_TIME` is open in v1. TOTP depends on the clock, so later large changes will need unlock or
  on-device confirmation (TODO in `link.c`).
- The link is plain over USB; the threat model (malicious host) is documented with the vault design.

## Measured (2026-11-23, Linux)

200 PINGs with 0–256-byte payloads: 3.35 ms per round trip. Garbage, oversize frames (> 263 bytes
decoded) and CRC errors are answered with status 3 / 2 and do not disturb the following requests.
