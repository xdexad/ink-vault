#!/usr/bin/env python3
"""InkVault companion link: host side of firmware/LINK_PROTOCOL.md.

Prototype of the companion tool and a test client for the protocol.

  inkvault_link.py info               device information
  inkvault_link.py ping [--count N]   round trips with random payloads, timing
  inkvault_link.py time               device clock vs host clock
  inkvault_link.py time sync          set the device clock from the host (UTC)
  inkvault_link.py dfu                reboot into the ROM USB DFU bootloader (dev builds)
  inkvault_link.py --port /dev/ttyACM1 ...   use an explicit port

The port is found by VID:PID 1209:0001 and USB interface 1 ("InkVault Companion").
"""
import argparse
import os
import struct
import sys
import time

import serial
from serial.tools import list_ports

VID, PID = 0x1209, 0x0001
LINK_INTERFACE = 1

CMD_PING, CMD_GET_INFO, CMD_GET_TIME, CMD_SET_TIME, CMD_ENTER_DFU = 0x01, 0x02, 0x03, 0x04, 0x05
STATUS = {0: "OK", 1: "unknown command", 2: "bad length", 3: "bad frame", 4: "denied",
          5: "bad value", 6: "busy"}


def crc16_ccitt(data):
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


class LinkError(Exception):
    pass


class Link:
    def __init__(self, port=None, timeout=1.0):
        self.port = port or find_port()
        self.ser = serial.Serial(self.port, 115200, timeout=timeout)
        self.ser.reset_input_buffer()
        self.seq = 0

    def close(self):
        self.ser.close()

    def request(self, cmd, payload=b""):
        self.seq = (self.seq + 1) & 0xFF
        frame = struct.pack("<BBH", cmd, self.seq, len(payload)) + payload
        frame += struct.pack("<H", crc16_ccitt(frame))
        self.ser.write(cobs_encode(frame) + b"\x00")
        raw = self.ser.read_until(b"\x00")
        if not raw.endswith(b"\x00"):
            raise LinkError("timeout")
        f = cobs_decode(raw[:-1])
        if len(f) < 7:
            raise LinkError("short response")
        rcmd, rseq, plen = struct.unpack("<BBH", f[:4])
        if len(f) != 4 + plen + 2 or crc16_ccitt(f[:-2]) != struct.unpack("<H", f[-2:])[0]:
            raise LinkError("bad response frame")
        status, data = f[4], f[5:4 + plen]
        if rcmd == 0xFF:
            raise LinkError("device rejected the frame: %s" % STATUS.get(status, status))
        if rcmd != cmd | 0x80 or rseq != self.seq:
            raise LinkError("unexpected response %02X/%d" % (rcmd, rseq))
        if status != 0:
            raise LinkError(STATUS.get(status, "status %d" % status))
        return data

    def info(self):
        d = self.request(CMD_GET_INFO)
        proto, major, minor, patch, flags = struct.unpack("<BBBBH", d[:6])
        uid = struct.unpack("<III", d[6:18])
        return {
            "protocol": proto,
            "firmware": "%d.%d.%d" % (major, minor, patch),
            "name": d[18:].decode("ascii", "replace"),
            "uid": "%08X-%08X-%08X" % (uid[2], uid[1], uid[0]),
            "rtc_set": bool(flags & 1),
            "vault": bool(flags & 2),
            "unlocked": bool(flags & 4),
            "drive_present": bool(flags & 8),
            "drive_writable": bool(flags & 16),
        }

    def get_time(self):
        valid, t, ms = struct.unpack("<BIH", self.request(CMD_GET_TIME))
        return (t + ms / 1000.0) if valid else None

    def set_time(self, unix_s):
        self.request(CMD_SET_TIME, struct.pack("<I", unix_s))


def find_port():
    for p in list_ports.comports():
        if p.vid == VID and p.pid == PID:
            loc = p.location or ""
            if loc.endswith(":1.%d" % LINK_INTERFACE) or (p.interface or "").startswith("InkVault Companion"):
                return p.device
    raise SystemExit("InkVault companion port not found (VID:PID 1209:0001, interface 1)")


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--port")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("info")
    p_ping = sub.add_parser("ping")
    p_ping.add_argument("--count", type=int, default=20)
    p_time = sub.add_parser("time")
    p_time.add_argument("action", nargs="?", choices=["sync"])
    sub.add_parser("dfu")
    a = ap.parse_args()

    link = Link(a.port)
    try:
        if a.cmd == "info":
            print("port      %s" % link.port)
            for k, v in link.info().items():
                print("%-9s %s" % (k, v))
        elif a.cmd == "ping":
            sizes = [0, 1, 63, 64, 128, 200, 255, 256]
            t0 = time.time()
            for i in range(a.count):
                payload = os.urandom(sizes[i % len(sizes)])
                if link.request(CMD_PING, payload) != payload:
                    raise LinkError("ping payload mismatch")
            dt = time.time() - t0
            print("%d pings OK, %.2f ms per round trip" % (a.count, 1000.0 * dt / a.count))
        elif a.cmd == "dfu":
            link.request(CMD_ENTER_DFU)
            print("device reboots into the ROM DFU bootloader (USB 0483:df11)")
        elif a.cmd == "time":
            if a.action == "sync":
                # Set at a whole second: the RTC restarts its sub-second counter.
                now = time.time()
                time.sleep(1.0 - (now % 1.0))
                link.set_time(int(round(time.time())))
            dev = link.get_time()
            host = time.time()
            if dev is None:
                print("device clock not set (use: time sync)")
            else:
                print("device %s UTC, host - device = %+.3f s" %
                      (time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(dev)), host - dev))
    except LinkError as e:
        print("error: %s" % e)
        return 1
    finally:
        link.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
