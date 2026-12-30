import sys

if len(sys.argv) < 2:
    print("usage: python str_to_stack.py [string]")
    sys.exit(1)

raw_bytes = sys.argv[1].encode('ascii') + b'\x00'
hex_values = []

for i in range(0, len(raw_bytes), 8):
    chunk = raw_bytes[i:i + 8].ljust(8, b'\x00')
    val = int.from_bytes(chunk, byteorder='little')
    hex_values.append(f"0x{val:016x}")

print("=" * 32)
print(f"Length: {len(raw_bytes)}".center(32))
print("=" * 32)
for h in reversed(hex_values):
    print(f"mov ${h}, %rax")
    print(f"push %rax")

