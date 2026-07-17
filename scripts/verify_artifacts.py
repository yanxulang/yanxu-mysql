#!/usr/bin/env python3

import hashlib
import json
import re
import struct
import subprocess
import sys
from pathlib import Path


ABI_SYMBOL = b"yanxu_native_module_v2"

ARTIFACTS = {
    "aarch64-apple-darwin": (
        "dist/aarch64-apple-darwin/libyanxu_mysql_native.dylib",
        "macho",
        0x0100000C,
    ),
    "x86_64-apple-darwin": (
        "dist/x86_64-apple-darwin/libyanxu_mysql_native.dylib",
        "macho",
        0x01000007,
    ),
    "aarch64-unknown-linux-gnu": (
        "dist/aarch64-unknown-linux-gnu/libyanxu_mysql_native.so",
        "elf",
        183,
    ),
    "x86_64-unknown-linux-gnu": (
        "dist/x86_64-unknown-linux-gnu/libyanxu_mysql_native.so",
        "elf",
        62,
    ),
    "aarch64-pc-windows-msvc": (
        "dist/aarch64-pc-windows-msvc/yanxu_mysql_native.dll",
        "pe",
        0xAA64,
    ),
    "x86_64-pc-windows-msvc": (
        "dist/x86_64-pc-windows-msvc/yanxu_mysql_native.dll",
        "pe",
        0x8664,
    ),
}


def require(condition: bool, message: str) -> None:
    if not condition:
        raise ValueError(message)


def verify_elf(data: bytes, machine: int, label: str) -> None:
    require(data[:4] == b"\x7fELF", f"{label}: expected ELF magic")
    require(data[4] == 2 and data[5] == 1, f"{label}: expected little-endian ELF64")
    require(struct.unpack_from("<H", data, 16)[0] == 3, f"{label}: expected shared object")
    require(struct.unpack_from("<H", data, 18)[0] == machine, f"{label}: wrong ELF machine")

    glibc_versions = {
        (int(major), int(minor))
        for major, minor in re.findall(rb"GLIBC_(\d+)\.(\d+)", data)
    }
    require(glibc_versions, f"{label}: missing glibc version requirements")
    require(max(glibc_versions) <= (2, 17), f"{label}: requires glibc newer than 2.17")


def verify_macho(data: bytes, cpu_type: int, label: str) -> None:
    require(data[:4] == b"\xcf\xfa\xed\xfe", f"{label}: expected little-endian Mach-O 64")
    require(struct.unpack_from("<I", data, 4)[0] == cpu_type, f"{label}: wrong Mach-O CPU")
    require(struct.unpack_from("<I", data, 12)[0] == 6, f"{label}: expected Mach-O dylib")
    require(
        b"@rpath/libyanxu_mysql_native.dylib" in data,
        f"{label}: missing stable @rpath install name",
    )


def verify_pe(data: bytes, machine: int, label: str) -> None:
    require(data[:2] == b"MZ", f"{label}: expected DOS header")
    pe_offset = struct.unpack_from("<I", data, 0x3C)[0]
    require(data[pe_offset : pe_offset + 4] == b"PE\0\0", f"{label}: expected PE header")
    require(struct.unpack_from("<H", data, pe_offset + 4)[0] == machine, f"{label}: wrong PE machine")
    require(struct.unpack_from("<H", data, pe_offset + 24)[0] == 0x20B, f"{label}: expected PE32+")
    characteristics = struct.unpack_from("<H", data, pe_offset + 22)[0]
    require(characteristics & 0x2000 != 0, f"{label}: expected DLL characteristic")

    upper = data.upper()
    for runtime in (b"VCRUNTIME", b"MSVCP", b"UCRTBASE"):
        require(runtime not in upper, f"{label}: dynamically imports {runtime.decode()}")


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    yanxu = sys.argv[2] if len(sys.argv) > 2 else "yanxu"
    request = json.dumps({"operation": "inspect", "path": str(root)})
    process = subprocess.run(
        [yanxu, "package", "protocol", request],
        check=False,
        capture_output=True,
        text=True,
    )
    require(process.returncode == 0, process.stderr.strip() or "manifest inspection failed")
    response = json.loads(process.stdout)
    require(response.get("ok") is True, "manifest inspection returned an error")
    native = response.get("result", {}).get("native")
    require(isinstance(native, dict), "manifest is missing the native artifact table")
    require(native.get("abi") == 2, "manifest native ABI must be 2")
    artifacts = native.get("artifacts")
    require(isinstance(artifacts, dict), "manifest is missing native artifacts")
    require(set(artifacts) == set(ARTIFACTS), "manifest must declare exactly six targets")

    expected_paths = {entry[0] for entry in ARTIFACTS.values()}
    actual_paths = {
        path.relative_to(root).as_posix()
        for path in (root / "dist").rglob("*")
        if path.is_file() or path.is_symlink()
    }
    require(actual_paths == expected_paths, "dist must contain exactly the six declared artifacts")

    for target, (relative, file_format, machine) in ARTIFACTS.items():
        entry = artifacts.get(target)
        require(isinstance(entry, dict), f"{target}: manifest entry is missing")
        require(entry.get("target") == target, f"{target}: target is inconsistent")
        require(entry.get("abi") == 2, f"{target}: artifact ABI must be 2")
        require(entry.get("path") == relative, f"{target}: artifact path is not canonical")

        artifact = root / relative
        require(not artifact.is_symlink(), f"{target}: artifact must not be a symbolic link")
        require(artifact.is_file(), f"{target}: artifact is not a regular file")
        require(
            artifact.stat().st_mode & 0o777 == 0o755,
            f"{target}: artifact mode must be 0755",
        )
        data = artifact.read_bytes()
        require(len(data) == entry.get("size"), f"{target}: size does not match manifest")

        digest = hashlib.sha256(data).hexdigest()
        require(digest == entry.get("checksum"), f"{target}: SHA-256 does not match manifest")
        require(ABI_SYMBOL in data, f"{target}: ABI v2 export name is missing")

        if file_format == "elf":
            verify_elf(data, machine, target)
        elif file_format == "macho":
            verify_macho(data, machine, target)
        else:
            verify_pe(data, machine, target)

        print(f"{target}: {digest} ({len(data)} bytes)")

    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (json.JSONDecodeError, OSError, TypeError, ValueError, struct.error) as error:
        print(f"artifact verification failed: {error}", file=sys.stderr)
        raise SystemExit(1)
