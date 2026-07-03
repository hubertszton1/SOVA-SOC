#!/usr/bin/env python3
"""PLC simulation - Modbus TCP server (pymodbus 3.6)."""
from pymodbus.server import StartTcpServer
from pymodbus.datastore import (
    ModbusSequentialDataBlock,
    ModbusSlaveContext,
    ModbusServerContext,
)
import logging

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("plc")

# Simulated PLC memory map
store = ModbusSlaveContext(
    di=ModbusSequentialDataBlock(0, [0] * 100),                          # discrete inputs
    co=ModbusSequentialDataBlock(0, [0] * 100),                          # coils (e.g. valves, relays)
    hr=ModbusSequentialDataBlock(0, [100, 250, 50, 1, 0] + [0] * 95),    # holding registers (setpoints)
    ir=ModbusSequentialDataBlock(0, [220, 47, 1013] + [0] * 97),         # input registers (sensor values)
    zero_mode=True,
)
context = ModbusServerContext(slaves=store, single=True)

if __name__ == "__main__":
    log.info("PLC simulator starting on 0.0.0.0:502")
    StartTcpServer(context=context, address=("0.0.0.0", 502))