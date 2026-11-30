#!/usr/bin/env python3
"""Generate original Windows assets and deterministic Go COFF resources.

Requires Python 3.10+ standard library only. No downloaded art, resource
compiler, graphics package or runtime dependency. The single .rsrc section
uses normal image-relative relocations for native amd64 and arm64 targets.

Format references:
https://learn.microsoft.com/en-us/windows/win32/debug/pe-format
https://learn.microsoft.com/en-us/windows/win32/menurc/versioninfo-resource

The icon artwork and resource writer are original project code under MIT.
"""

import argparse
import binascii
import hashlib
import json
import math
from pathlib import Path
import struct
import zlib

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ROOT / "assets"
SIZES = (16, 24, 32, 48, 64, 128, 256)
LANGUAGE = 0x0409
TEAL = (0, 115, 110)
WHITE = (255, 255, 255)
MINT = (151, 223, 212)


def align(data, boundary=4):
    data.extend(b"\0" * ((-len(data)) % boundary))


def distance_segment(x, y, start, end):
    ax, ay = start
    bx, by = end
    dx, dy = bx - ax, by - ay
    t = max(0, min(1, ((x - ax) * dx + (y - ay) * dy) / (dx * dx + dy * dy)))
    return math.hypot(x - (ax + t * dx), y - (ay + t * dy))


def icon_pixel(x, y):
    # Original connected-path m on a rounded teal tile; normalized geometry.
    nearest_x = min(0.75, max(0.25, x))
    nearest_y = min(0.75, max(0.25, y))
    if math.hypot(x - nearest_x, y - nearest_y) > 0.19:
        return (0, 0, 0, 0)
    path = ((0.23, 0.68), (0.23, 0.34), (0.50, 0.53), (0.77, 0.34), (0.77, 0.68))
    color = TEAL
    if min(distance_segment(x, y, a, b) for a, b in zip(path, path[1:])) <= 0.0275:
        color = WHITE
    if any(math.hypot(x - cx, y - cy) <= 0.048 for cx, cy in (path[0], path[-1])):
        color = MINT
    if math.hypot(x - 0.50, y - 0.53) <= 0.041:
        color = WHITE
    return (*color, 255)


def render_icon(size):
    # Supersampling produces small icons with real alpha, not a matte border.
    sample_count = 4
    pixels = bytearray()
    for y in range(size):
        for x in range(size):
            sums = [0, 0, 0, 0]
            for sy in range(sample_count):
                for sx in range(sample_count):
                    p = icon_pixel((x + (sx + 0.5) / sample_count) / size,
                                   (y + (sy + 0.5) / sample_count) / size)
                    for i in range(3):
                        sums[i] += p[i] * p[3]
                    sums[3] += p[3]
            alpha_sum = sums[3]
            rgb = [round(s / alpha_sum) if alpha_sum else 0 for s in sums[:3]]
            pixels.extend((*rgb, round(alpha_sum / sample_count**2)))
    return bytes(pixels)


def png(size, rgba):
    def chunk(kind, value):
        return struct.pack(">I", len(value)) + kind + value + struct.pack(">I", binascii.crc32(kind + value) & 0xFFFFFFFF)
    rows = b"".join(b"\0" + rgba[y * size * 4:(y + 1) * size * 4] for y in range(size))
    return (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", size, size, 8, 6, 0, 0, 0))
            + chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b""))


def dib(size, rgba):
    # ICO DIB includes bottom-up BGRA XOR pixels and a DWORD-aligned AND mask.
    xor = bytearray()
    mask_stride = ((size + 31) // 32) * 4
    mask = bytearray()
    for y in range(size - 1, -1, -1):
        mask_row = bytearray(mask_stride)
        for x in range(size):
            r, g, b, a = rgba[(y * size + x) * 4:(y * size + x + 1) * 4]
            xor.extend((b, g, r, a))
            if a == 0:
                mask_row[x // 8] |= 0x80 >> (x % 8)
        mask.extend(mask_row)
    header = struct.pack("<IiiHHIIiiII", 40, size, size * 2, 1, 32, 0, len(xor), 0, 0, 0, 0)
    return header + xor + mask


def icon_files():
    images = []
    for size in SIZES:
        rgba = render_icon(size)
        image = png(size, rgba) if size == 256 else dib(size, rgba)
        images.append((size, image))
        if size == 256:
            (ASSETS / "app.png").write_bytes(image)
    entries, payloads = bytearray(), bytearray()
    offset = 6 + 16 * len(images)
    for size, image in images:
        entries.extend(struct.pack("<BBBBHHII", size % 256, size % 256, 0, 0, 1, 32, len(image), offset))
        payloads.extend(image)
        offset += len(image)
    (ASSETS / "app.ico").write_bytes(struct.pack("<HHH", 0, 1, len(images)) + entries + payloads)
    (ASSETS / "app.svg").write_text('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 256 256">
  <title>mtr4win network path mark</title>
  <rect x="15.36" y="15.36" width="225.28" height="225.28" rx="48.64" fill="#00736e"/>
  <path d="M58.88 174.08V87.04L128 135.68L197.12 87.04V174.08" fill="none" stroke="#fff" stroke-width="14.08" stroke-linejoin="round" stroke-linecap="round"/>
  <g fill="#97dfd4"><circle cx="58.88" cy="174.08" r="12.288"/><circle cx="197.12" cy="174.08" r="12.288"/></g>
  <circle cx="128" cy="135.68" r="10.496" fill="#fff"/>
</svg>
''', encoding="utf-8", newline="\n")
    group = bytearray(struct.pack("<HHH", 0, 1, len(images)))
    icon_resources = {}
    for resource_id, (size, image) in enumerate(images, 1):
        group.extend(struct.pack("<BBBBHHIH", size % 256, size % 256, 0, 0, 1, 32, len(image), resource_id))
        icon_resources[resource_id] = {LANGUAGE: image}
    return icon_resources, bytes(group)


def version_block(key, value=b"", value_type=1, children=(), text_value=False):
    # VS_VERSIONINFO lengths count bytes except textual wValueLength (UTF-16 units).
    value_length = len(value) // 2 if text_value else len(value)
    block = bytearray(struct.pack("<HHH", 0, value_length, value_type))
    block.extend((key + "\0").encode("utf-16-le"))
    align(block)
    block.extend(value)
    for child in children:
        align(block)
        block.extend(child)
    if len(block) > 65535:
        raise ValueError("Version block exceeds 16-bit resource length")
    struct.pack_into("<H", block, 0, len(block))
    return bytes(block)


def version_resource(metadata):
    numbers = metadata["numeric_version"]
    if len(numbers) != 4 or any(not isinstance(n, int) or not 0 <= n <= 65535 for n in numbers):
        raise ValueError("numeric_version must contain four uint16 values")
    high, low = numbers[0] << 16 | numbers[1], numbers[2] << 16 | numbers[3]
    fixed = struct.pack("<13I", 0xFEEF04BD, 0x00010000, high, low, high, low,
                        0x3F, 2 if metadata.get("prerelease") else 0, 0x00040004, 1, 0, 0, 0)
    strings = [version_block(k, (v + "\0").encode("utf-16-le"), text_value=True)
               for k, v in sorted(metadata["strings"].items())]
    table = version_block("040904B0", children=strings)
    string_info = version_block("StringFileInfo", children=[table])
    translation = version_block("Translation", struct.pack("<HH", LANGUAGE, 1200), value_type=0)
    variable_info = version_block("VarFileInfo", children=[translation])
    return version_block("VS_VERSION_INFO", fixed, value_type=0, children=[string_info, variable_info])


def resource_section(resources):
    data, leaves, relocations = bytearray(), [], []

    def directory(entries):
        align(data)
        start = len(data)
        data.extend(struct.pack("<IIHHHH", 0, 0, 0, 0, 0, len(entries)))
        pairs = []
        for key, value in sorted(entries.items()):
            position = len(data)
            data.extend(struct.pack("<II", key, 0))
            pairs.append((position, value))
        for position, value in pairs:
            if isinstance(value, dict):
                child = directory(value)
                struct.pack_into("<I", data, position + 4, child | 0x80000000)
            else:
                align(data)
                leaf = len(data)
                data.extend(b"\0" * 16)
                leaves.append((leaf, value))
                struct.pack_into("<I", data, position + 4, leaf)
        return start

    assert directory(resources) == 0
    for entry, payload in leaves:
        align(data)
        offset = len(data)
        data.extend(payload)
        struct.pack_into("<IIII", data, entry, offset, len(payload), 0, 0)
        relocations.append(entry)
    align(data)
    return bytes(data), relocations


def coff_object(section, relocations, machine, relocation_type):
    # Standard one-section COFF object with one static section symbol and aux.
    raw_offset = 20 + 40
    reloc_offset = raw_offset + len(section)
    symbol_offset = reloc_offset + 10 * len(relocations)
    header = struct.pack("<HHIIIHH", machine, 1, 0, symbol_offset, 2, 0, 0)
    section_header = struct.pack("<8sIIIIIIHHI", b".rsrc\0\0\0", 0, 0, len(section), raw_offset,
                                 reloc_offset, 0, len(relocations), 0, 0x40300040)
    relocs = b"".join(struct.pack("<IIH", offset, 0, relocation_type) for offset in relocations)
    symbol = struct.pack("<8sIhHBB", b".rsrc\0\0\0", 0, 1, 0, 3, 1)
    auxiliary = struct.pack("<IHHIhBBh", len(section), len(relocations), 0, 0, 0, 0, 0, 0)
    return header + section_header + section + relocs + symbol + auxiliary + struct.pack("<I", 4)


def write_rc(metadata):
    # Optional, include-free source for standard Windows SDK rc.exe / windres.
    n = ",".join(map(str, metadata["numeric_version"]))
    lines = ['// Generated by scripts/generate-resources.py; artwork and metadata are MIT.',
             'LANGUAGE 9, 1', '1 ICON "app.ico"', '1 24 "app.manifest"',
             '1 VERSIONINFO', f' FILEVERSION {n}', f' PRODUCTVERSION {n}',
             ' FILEFLAGSMASK 0x3f', f' FILEFLAGS {2 if metadata.get("prerelease") else 0}',
             ' FILEOS 0x40004', ' FILETYPE 1', ' FILESUBTYPE 0', 'BEGIN',
             ' BLOCK "StringFileInfo"', ' BEGIN', '  BLOCK "040904B0"', '  BEGIN']
    for k, v in sorted(metadata["strings"].items()):
        value = v.replace('\\', '\\\\').replace('"', '\\"')
        lines.append(f'   VALUE "{k}", "{value}\\0"')
    lines += ['  END', ' END', ' BLOCK "VarFileInfo"', ' BEGIN',
              '  VALUE "Translation", 0x0409, 1200', ' END', 'END', '']
    (ASSETS / "app.rc").write_text("\n".join(lines), encoding="utf-8", newline="\n")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Fail if regeneration changes any tracked generated output")
    args = parser.parse_args()
    paths = [ASSETS / n for n in ("app.ico", "app.png", "app.svg", "app.rc")]
    paths += [ROOT / "cmd/mtr4win" / f"resource_windows_{a}.syso" for a in ("amd64", "arm64")]
    before = {p: p.read_bytes() if p.exists() else None for p in paths} if args.check else {}
    metadata = json.loads((ASSETS / "version.json").read_text(encoding="utf-8"))
    manifest = (ASSETS / "app.manifest").read_bytes()
    # Fail early if a release updates the numeric version in only one source.
    import xml.etree.ElementTree as ET
    assembly = ET.fromstring(manifest)
    identity = assembly.find("{urn:schemas-microsoft-com:asm.v1}assemblyIdentity")
    if identity is None or identity.get("version") != ".".join(map(str, metadata["numeric_version"])):
        raise ValueError("app.manifest and version.json numeric versions must match")
    icons, group = icon_files()
    resources = {3: icons, 14: {1: {LANGUAGE: group}}, 16: {1: {LANGUAGE: version_resource(metadata)}},
                 24: {1: {LANGUAGE: manifest}}}
    section, relocations = resource_section(resources)
    for arch, machine, reloc in (("amd64", 0x8664, 0x0003), ("arm64", 0xAA64, 0x0002)):
        path = ROOT / "cmd/mtr4win" / f"resource_windows_{arch}.syso"
        path.write_bytes(coff_object(section, relocations, machine, reloc))
    write_rc(metadata)
    if args.check:
        changed = [str(p.relative_to(ROOT)) for p in paths if before[p] != p.read_bytes()]
        if changed:
            raise SystemExit("Generated files were stale: " + ", ".join(changed))
    for path in paths:
        print(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
