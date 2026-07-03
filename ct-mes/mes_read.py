#!/usr/bin/env python3
"""MES - legitimate Modbus client: reads PLC registers (baseline traffic)."""
from pymodbus.client import ModbusTcpClient

PLC = "192.168.40.10"
c = ModbusTcpClient(PLC, port=502, timeout=3)

if not c.connect():
    print(f"[!] Could not connect to PLC {PLC}:502")
    raise SystemExit(1)

print(f"[+] Connected to PLC {PLC}:502\n")

# Holding registers (setpoints) - addresses 0..4
hr = c.read_holding_registers(address=0, count=5, slave=1)
print("Holding registers [0-4]:", hr.registers if not hr.isError() else f"ERROR: {hr}")

# Input registers (sensors) - addresses 0..2
ir = c.read_input_registers(address=0, count=3, slave=1)
print("Input registers  [0-2]:", ir.registers if not ir.isError() else f"ERROR: {ir}")

c.close()
print("\n[+] Read complete (legitimate traffic: read-only)")