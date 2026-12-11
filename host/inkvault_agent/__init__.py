"""InkVault host agent: reads the screen, plans a fill, lets the device type it.

The agent never handles a secret: perception reads labels and structure only, the plan
contains field types, and the device types the values itself.
"""
__version__ = "0.15.0"
