"""Link framing: COBS + CRC-16/CCITT-FALSE.

The one place for the frame format on the host: the companion CLI
(firmware/tools/inkvault_link.py) and the Device class import it from here.
"""
import struct

MAX_PAYLOAD = 256
RSP_BAD_FRAME = 0xFF


def crc16_ccitt(data):
    """CRC-16/CCITT-FALSE: poly 0x1021, init 0xFFFF, no reflection ("123456789" -> 0x29B1)."""
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if crc & 0x8000 else (crc << 1) & 0xFFFF
    return crc


def cobs_encode(data):
    out, block = bytearray(), bytearray()
    for b in data:
        if b == 0:
            out += bytes([len(block) + 1]) + block
            block = bytearray()
        else:
            block.append(b)
            if len(block) == 254:
                out += bytes([255]) + block
                block = bytearray()
    out += bytes([len(block) + 1]) + block
    return bytes(out)


def cobs_decode(data):
    out, i = bytearray(), 0
    while i < len(data):
        code = data[i]
        i += 1
        if code == 0 or i + code - 1 > len(data):
            raise ValueError("bad COBS")
        out += data[i:i + code - 1]
        i += code - 1
        if code != 255 and i < len(data):
            out.append(0)
    return bytes(out)


def encode_frame(cmd, seq, payload=b""):
    """Request bytes on the wire, including the 0x00 terminator."""
    if len(payload) > MAX_PAYLOAD:
        raise ValueError("payload too long (%d bytes, max %d)" % (len(payload), MAX_PAYLOAD))
    frame = struct.pack("<BBH", cmd, seq & 0xFF, len(payload)) + bytes(payload)
    frame += struct.pack("<H", crc16_ccitt(frame))
    return cobs_encode(frame) + b"\x00"


def decode_frame(raw):
    """One received frame (without the 0x00) -> (cmd, seq, status, data).

    Raises ValueError for a damaged frame."""
    f = cobs_decode(raw)
    if len(f) < 7:
        raise ValueError("short frame")
    cmd, seq, plen = struct.unpack("<BBH", f[:4])
    if len(f) != 4 + plen + 2 or crc16_ccitt(f[:-2]) != struct.unpack("<H", f[-2:])[0]:
        raise ValueError("bad CRC or length")
    payload = f[4:4 + plen]
    if not payload:
        raise ValueError("response without status")
    return cmd, seq, payload[0], bytes(payload[1:])
