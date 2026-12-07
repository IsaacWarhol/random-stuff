
from pathlib import Path
import lz4.block

WORK = Path(r"C:\SWBF_EBX_Work")

FILES = [
    "splitscreen_primary.bin",
    "vertical_primary.bin",
]

EXPECTED_EBX_MAGIC = bytes.fromhex("CE D1 B2 0F")


def decompress_cas_block(source: Path) -> Path:
    raw = source.read_bytes()

    if len(raw) < 8:
        raise ValueError(f"{source.name}: file is too short")

    # Frostbite CAS block header uses big-endian fields.
    first_word = int.from_bytes(raw[0:4], "big")
    second_word = int.from_bytes(raw[4:8], "big")

    uncompressed_size = first_word & 0x00FFFFFF
    compression_type = (second_word >> 24) & 0xFF
    compressed_size = second_word & 0x000FFFFF

    if compression_type != 0x09:
        raise ValueError(
            f"{source.name}: expected LZ4 (0x09), "
            f"got 0x{compression_type:02X}"
        )

    if len(raw) != 8 + compressed_size:
        raise ValueError(
            f"{source.name}: header says {compressed_size} "
            f"compressed bytes, but file size does not match"
        )

    compressed_data = raw[8:8 + compressed_size]

    decoded = lz4.block.decompress(
        compressed_data,
        uncompressed_size=uncompressed_size
    )

    if len(decoded) != uncompressed_size:
        raise ValueError(f"{source.name}: decompressed size mismatch")

    if decoded[:4] != EXPECTED_EBX_MAGIC:
        raise ValueError(
            f"{source.name}: output does not have the expected EBX signature"
        )

    output = source.with_suffix(".ebx")
    output.write_bytes(decoded)

    print(
        f"{source.name} -> {output.name} "
        f"({len(decoded)} bytes, valid EBX signature)"
    )

    return output


if __name__ == "__main__":
    for filename in FILES:
        decompress_cas_block(WORK / filename)
