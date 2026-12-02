"""Project-owned, reproducible ELF64 machine-code fixture. Never executed.

int entry(int x) { return x > 0 ? x + 1 : 42; }
Hand-encoded AMD64 System V instructions and ELF headers avoid compiler dependencies.
"""
import struct


def elf_fixture():
    code = bytes.fromhex('85ff7e048d4701c3b82a000000c3')
    ident = b'\x7fELF\x02\x01\x01' + bytes(9)
    header = ident + struct.pack('<HHIQQQIHHHHHH',2,62,1,0x401000,64,0,0,64,56,1,0,0,0)
    program = struct.pack('<IIQQQQQQ',1,5,0x1000,0x401000,0x401000,len(code),len(code),0x1000)
    return (header+program).ljust(0x1000,b'\0') + code
