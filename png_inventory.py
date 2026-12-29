#!/usr/bin/env python3
"""Inventory PNG image headers without pixel decoding or third-party packages."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import struct
import sys
import zlib

SIGNATURE = b"\x89PNG\r\n\x1a\n"
COLOR_TYPES = {0: ("grayscale", {1, 2, 4, 8, 16}),
               2: ("rgb", {8, 16}),
               3: ("indexed", {1, 2, 4, 8}),
               4: ("grayscale_alpha", {8, 16}),
               6: ("rgba", {8, 16})}


def linklike(info):
    """Recognize POSIX symlinks and Windows reparse points, including junctions."""
    return (stat.S_ISLNK(info.st_mode) or bool(
        getattr(info, "st_file_attributes", 0)
        & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)))


def physical_directory(directory):
    path = Path(os.path.abspath(directory))
    for item in (*reversed(path.parents), path):
        info = item.lstat()
        if linklike(info) or not stat.S_ISDIR(info.st_mode):
            raise ValueError(f"not a physical directory: {item!s}")
    return path.resolve(strict=True)


def checked_child(root, path, directory=False):
    relative = path.relative_to(root)
    current = root
    info = root.lstat()
    if linklike(info) or not stat.S_ISDIR(info.st_mode):
        raise ValueError("root is not a physical directory")
    for part in relative.parts:
        current = current / part
        info = current.lstat()
        if linklike(info):
            raise ValueError(f"link or reparse point: {relative!s}")
        mode_ok = (stat.S_ISDIR(info.st_mode)
                   if current != path or directory else stat.S_ISREG(info.st_mode))
        if not mode_ok:
            raise ValueError(f"unexpected file type: {relative!s}")
    current.resolve(strict=True).relative_to(root)
    return current


def regular_files(root):
    pending = [root]
    while pending:
        base = checked_child(root, pending.pop(), directory=True)
        for child in sorted(base.iterdir(), key=lambda p: p.name):
            info = child.lstat()
            if linklike(info):
                continue
            if stat.S_ISDIR(info.st_mode):
                pending.append(child)
            elif stat.S_ISREG(info.st_mode):
                yield checked_child(root, child)


def inspect(path):
    with path.open("rb") as f:
        header = f.read(33)
    if len(header) != 33 or header[:8] != SIGNATURE:
        raise ValueError("invalid or truncated PNG signature/header")
    length, tag = struct.unpack(">I4s", header[8:16])
    if length != 13 or tag != b"IHDR":
        raise ValueError("first chunk is not a 13-byte IHDR")
    payload = header[16:29]
    crc, = struct.unpack(">I", header[29:33])
    if zlib.crc32(tag + payload) != crc:
        raise ValueError("IHDR CRC mismatch")
    width, height, depth, color, compression, filter_method, interlace = (
        struct.unpack(">IIBBBBB", payload))
    if not 1 <= width <= 2**31 - 1 or not 1 <= height <= 2**31 - 1:
        raise ValueError("invalid PNG dimensions")
    if color not in COLOR_TYPES or depth not in COLOR_TYPES[color][1]:
        raise ValueError("invalid PNG color type or bit depth")
    if compression != 0 or filter_method != 0 or interlace not in (0, 1):
        raise ValueError("unsupported PNG header methods")
    return {"width": width, "height": height, "bit_depth": depth,
            "color_type": COLOR_TYPES[color][0],
            "explicit_alpha_channel": color in (4, 6),
            "interlaced": bool(interlace)}


def parse_size(value):
    match = re.fullmatch(r"([1-9][0-9]{0,9})[xX]([1-9][0-9]{0,9})", value)
    if not match or any(int(part) > 2**31 - 1 for part in match.groups()):
        raise argparse.ArgumentTypeError("size must be WIDTHxHEIGHT with positive PNG dimensions")
    return tuple(map(int, match.groups()))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--require-alpha", action="store_true",
                        help="fail any PNG lacking an explicit alpha channel")
    parser.add_argument("--size", type=parse_size, metavar="WIDTHxHEIGHT",
                        help="fail any PNG whose header dimensions differ")
    args = parser.parse_args()
    root = physical_directory(args.directory)
    rows = []
    failures = 0
    for path in regular_files(root):
        if path.suffix.lower() != ".png":
            continue
        row = {"path": path.relative_to(root).as_posix()}
        try:
            row.update(inspect(path))
            issues = []
            if args.require_alpha and not row["explicit_alpha_channel"]:
                issues.append("explicit alpha channel required")
            if args.size and (row["width"], row["height"]) != args.size:
                issues.append(f"expected size {args.size[0]}x{args.size[1]}")
            if issues:
                raise ValueError("; ".join(issues))
        except (OSError, ValueError) as exc:
            row["error"] = str(exc)
            failures += 1
        rows.append(row)
    print(json.dumps(sorted(rows, key=lambda r: r["path"]),
                     ensure_ascii=False, indent=2))
    if not rows and (args.require_alpha or args.size):
        print("Error: no regular PNG files to check", file=sys.stderr)
        return 1
    return int(bool(failures))


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        raise SystemExit(1)
