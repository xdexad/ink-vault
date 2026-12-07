"""InkVault device link library (protocol v4).

    from inkvault_agent.link import Device, MockDevice, Refused

    dev = Device.open()            # the board, or MockDevice() without it
    try:
        with dev.fill_begin(plan) as fs:     # the owner allows it on the device
            for i in range(fs.n):
                focus(plan["fields"][i])      # the host agent focuses the field first
                fs.type_field(i)              # the device types the value itself
    except Refused as e:
        print(e, e.reason)
"""
from . import framing, policy, wire
from .device import Device, FillSession, LinkError, Refused, find_port
from .mock import MockDevice, MockFillSession

__all__ = ["Device", "FillSession", "LinkError", "MockDevice", "MockFillSession", "Refused",
           "find_port", "framing", "policy", "wire", "open_device"]


def open_device(mock=False, **kw):
    """Device.open() or, with mock=True, MockDevice(**kw)."""
    return MockDevice(**kw) if mock else Device.open(**kw)
