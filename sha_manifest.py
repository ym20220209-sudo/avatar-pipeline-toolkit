#!/usr/bin/env python3
"""Create or verify a deterministic SHA-256 inventory of regular files."""
import argparse
import hashlib
import json
import os
from pathlib import Path, PureWindowsPath
import stat
import sys
import tempfile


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


def digest(path):
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def safe_path(root, name):
    # Require portable slash-separated names, rejecting device aliases,
    # alternate streams, drive paths, dot/space-normalized Windows names.
    if not isinstance(name, str) or not name or chr(92) in name:
        raise ValueError(f"unsafe relative path: {name!r}")
    parts = name.split("/")
    if any(part in ("", ".", "..") or part.endswith((".", " "))
           or PureWindowsPath(part).is_reserved()
           or any(c in '<>:"|?*' or ord(c) < 32 for c in part)
           for part in parts):
        raise ValueError(f"unsafe or nonportable relative path: {name!r}")
    return checked_child(root, root.joinpath(*parts))


def manifest_path(path, *, must_exist):
    target = Path(os.path.abspath(path))
    parent = physical_directory(target.parent)
    target = parent / target.name
    try:
        info = target.lstat()
    except FileNotFoundError:
        if must_exist:
            raise
    else:
        if linklike(info) or not stat.S_ISREG(info.st_mode):
            raise ValueError("manifest must be a regular, non-link file")
    return target


def write_atomic(output, data):
    temp = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8",
                                         dir=output.parent, delete=False,
                                         newline="\n") as f:
            temp = Path(f.name)
            f.write(json.dumps(data, sort_keys=True, indent=2) + "\n")
        os.replace(temp, output)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def create(root, output):
    files = {}
    for path in regular_files(root):
        if path == output:
            continue
        relative = path.relative_to(root).as_posix()
        files[relative] = digest(safe_path(root, relative))
    data = {"version": 1, "algorithm": "sha256", "files": files}
    write_atomic(output, data)
    return len(files)


def reject_duplicate_keys(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate manifest key: {key!r}")
        result[key] = value
    return result


def verify(root, manifest):
    data = json.loads(manifest.read_text(encoding="utf-8"),
                      object_pairs_hook=reject_duplicate_keys)
    if (not isinstance(data, dict) or type(data.get("version")) is not int
            or data["version"] != 1
            or data.get("algorithm") != "sha256"
            or not isinstance(data.get("files"), dict)):
        raise ValueError("unsupported manifest format")
    failures = 0
    for name, expected in sorted(data["files"].items()):
        try:
            if (not isinstance(expected, str) or len(expected) != 64
                    or any(c not in "0123456789abcdef" for c in expected)):
                raise ValueError("invalid SHA-256 digest")
            if digest(safe_path(root, name)) != expected:
                raise ValueError("digest mismatch")
        except (OSError, ValueError, RuntimeError) as exc:
            print(f"FAIL {name!r}: {exc}", file=sys.stderr)
            failures += 1
    return len(data["files"]), failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["create", "verify"])
    parser.add_argument("directory", type=Path)
    parser.add_argument("manifest", type=Path)
    args = parser.parse_args()
    try:
        root = physical_directory(args.directory)
        output = manifest_path(args.manifest, must_exist=args.action == "verify")
        if args.action == "create":
            print(f"Recorded {create(root, output)} files.")
            return 0
        count, failures = verify(root, output)
        print(f"Verified {count - failures}/{count} files.")
        return int(bool(failures))
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
