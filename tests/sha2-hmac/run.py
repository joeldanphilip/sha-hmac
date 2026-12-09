#!/usr/bin/env python3
"""Build and run the standalone BSV SHA-2/HMAC regression.

The vectors are generated with Python's hashlib/hmac implementation.  The
hardware under test is the existing E-island prim_sha2_32 engine reached
through the BSV adapters in the workspace-level sha/ hierarchy.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import shutil
import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path


ROOT = Path(__file__).resolve().parents[3]
SUITE = Path(__file__).resolve().parent
SHA_ROOT = ROOT / "sha"
PRIM = SHA_ROOT / "rtl"
BSC = os.environ.get("BSC", "bsc")


def hash_fn(name: str):
    if name in {"sha512_224", "sha512_256"}:
        return lambda data=b"": hashlib.new(name, data)
    return getattr(hashlib, name)


def run(cmd: list[str], *, cwd: Path, log: Path | None = None) -> str:
    text = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, check=False)
    output = text.stdout + text.stderr
    if log is not None:
        log.write_text(output)
    if text.returncode:
        raise RuntimeError(f"command failed ({text.returncode}): {' '.join(cmd)}")
    return output


def digest_vectors(path: Path, smoke: bool = False) -> int:
    modes = [(name, hash_fn(name)) for name in
             ["sha1", "sha224", "sha256", "sha384", "sha512",
              "sha512_224", "sha512_256"]]
    count = 0
    with path.open("w") as out:
        for name, fn in modes:
            block = 64 if name in {"sha1", "sha224", "sha256"} else 128
            lengths = ([0, 1, 3, block - 1, block + 1] if smoke else
                       [0, 1, 3, 4, 55, 56, 57, 63, 64, 65, 111, 112,
                        113, 119, 120, 127, 128, 129, 191, 192, 193, 255,
                        256])
            for length in lengths:
                message = bytes((i * 37 + length + len(name)) & 0xff
                                for i in range(length))
                out.write(f"{name} {message.hex() or '-'} {fn(message).hexdigest()}\n")
                count += 1
    return count


def hmac_vectors(path: Path, smoke: bool = False) -> int:
    modes = [(name, hash_fn(name)) for name in
             ["sha1", "sha224", "sha256", "sha384", "sha512",
              "sha512_224", "sha512_256"]]
    count = 0
    with path.open("w") as out:
        for name, fn in modes:
            block = 64 if name in {"sha1", "sha224", "sha256"} else 128
            key_lengths = ([0, block + 1] if smoke else
                           [0, 1, 20, 63, 64, 65, 100, 129, 256])
            lengths = ([0, 3, block + 1] if smoke else
                       [0, 1, 3, 4, 55, 56, 57, 63, 64, 65, 127, 128,
                        129, 255, 256])
            for key_length in key_lengths:
                key = bytes((i * 17 + key_length + len(name)) & 0xff
                            for i in range(key_length))
                for length in lengths:
                    message = bytes((i * 29 + length + len(name)) & 0xff
                                    for i in range(length))
                    expected = hmac.new(key, message, fn).hexdigest()
                    out.write(f"{name} {key.hex() or '-'} {message.hex() or '-'} {expected}\n")
                    count += 1
    return count


def main() -> int:
    smoke = "--smoke" in sys.argv[1:]
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    evidence = SUITE / "evidence" / f"sha2-hmac-bsv-{run_id}"
    evidence.mkdir(parents=True, exist_ok=False)
    build = Path(tempfile.mkdtemp(prefix="warden-sha2-hmac-bsv-"))
    digest_build = Path(tempfile.mkdtemp(prefix="warden-sha2-digest-sim-"))
    hmac_build = Path(tempfile.mkdtemp(prefix="warden-sha2-hmac-sim-"))
    try:
        digest_count = digest_vectors(build / "sha2-digest-vectors.txt", smoke)
        hmac_count = hmac_vectors(build / "sha2-hmac-vectors.txt", smoke)

        source_files = [
            SHA_ROOT / "Sha2Bsv.bsv",
            SHA_ROOT / "Sha2Adapters.bsv",
            SUITE / "TbSha2Digest.bsv",
            SUITE / "TbSha2Hmac.bsv",
            SUITE / "tb_sha2_digest.cpp",
            SUITE / "tb_sha2_hmac.cpp",
            *sorted(PRIM.glob("*")),
        ]
        manifest = []
        for source in source_files:
            manifest.append(f"{source.relative_to(ROOT)}  "
                            f"{hashlib.sha256(source.read_bytes()).hexdigest()}")
        (evidence / "source-manifest.sha256").write_text("\n".join(manifest) + "\n")

        bsc_lib = Path(os.environ.get("BLUESPECDIR", "/home/joel/tools/bsc/lib"))
        bsc_base = [BSC, "-v95", "-verilog", "-u", "-p",
                    f"{SHA_ROOT}:{PRIM}:{bsc_lib / 'Libraries'}",
                    "-bdir", str(build), "-vdir", str(build),
                    "-info-dir", str(build)]
        commands = []
        digest_bsc = bsc_base + ["-g", "mkTbSha2Digest",
                                 str(SUITE / "TbSha2Digest.bsv")]
        commands.append(" ".join(digest_bsc))
        run(digest_bsc, cwd=ROOT,
            log=evidence / "bsc-digest.log")
        hmac_bsc = bsc_base + ["-g", "mkTbSha2Hmac",
                               str(SUITE / "TbSha2Hmac.bsv")]
        commands.append(" ".join(hmac_bsc))
        run(hmac_bsc, cwd=ROOT,
            log=evidence / "bsc-hmac.log")

        verilog_flags = ["-Wno-fatal", "-Wno-UNOPTFLAT", "-Wno-WIDTH",
                         "-Wno-PINMISSING", "-DBSV_ASYNC_RESET",
                         "-DBSV_RESET_FIFO_HEAD", "-DBSV_RESET_FIFO_ARRAY",
                         f"-I{PRIM}", "-y", str(build)]
        prim = [str(PRIM / name) for name in
                ["prim_assert.sv", "prim_sha2_pkg.sv", "prim_sha2_pad.sv",
                 "prim_sha2.sv", "prim_sha2_32.sv"]]
        digest_verilator = (["verilator", "--cc", "--exe", "--build", "-j", "4",
             "--top-module", "mkTbSha2Digest", "--Mdir", str(digest_build)]
            + verilog_flags
            + [str(build / "mkTbSha2Digest.v"), str(build / "mkSha2Digest.v")]
            + prim + [str(SUITE / "tb_sha2_digest.cpp")])
        commands.append(" ".join(digest_verilator))
        run(digest_verilator,
            cwd=ROOT, log=evidence / "verilator-digest.log")
        hmac_verilator = (["verilator", "--cc", "--exe", "--build", "-j", "4",
             "--top-module", "mkTbSha2Hmac", "--Mdir", str(hmac_build)]
            + verilog_flags
            + [str(build / "mkTbSha2Hmac.v"), str(build / "mkSha2Hmac.v")]
            + prim + [str(SUITE / "tb_sha2_hmac.cpp")])
        commands.append(" ".join(hmac_verilator))
        run(hmac_verilator,
            cwd=ROOT, log=evidence / "verilator-hmac.log")

        digest_run = [str(digest_build / "VmkTbSha2Digest"),
                      str(build / "sha2-digest-vectors.txt")]
        commands.append(" ".join(digest_run))
        digest_out = run(digest_run, cwd=ROOT,
                         log=evidence / "sha2-digest.log")
        hmac_run = [str(hmac_build / "VmkTbSha2Hmac"),
                    str(build / "sha2-hmac-vectors.txt")]
        commands.append(" ".join(hmac_run))
        hmac_out = run(hmac_run, cwd=ROOT,
                       log=evidence / "sha2-hmac.log")
        if f"vectors={digest_count}" not in digest_out:
            raise RuntimeError("digest vector count mismatch")
        if f"vectors={hmac_count}" not in hmac_out:
            raise RuntimeError("HMAC vector count mismatch")

        shutil.copy(build / "sha2-digest-vectors.txt", evidence)
        shutil.copy(build / "sha2-hmac-vectors.txt", evidence)
        versions = run([BSC, "-help"], cwd=ROOT)
        versions += run(["verilator", "--version"], cwd=ROOT)
        (evidence / "tool-versions.txt").write_text(versions)
        (evidence / "commands.txt").write_text("\n".join(commands) + "\n")
        (evidence / "PASS").write_text(
            f"SHA vectors: {digest_count}\nHMAC vectors: {hmac_count}\n")
        print(f"PASS SHA vectors={digest_count} HMAC vectors={hmac_count}")
        print(f"evidence={evidence}")
        return 0
    finally:
        shutil.rmtree(build, ignore_errors=True)
        shutil.rmtree(digest_build, ignore_errors=True)
        shutil.rmtree(hmac_build, ignore_errors=True)


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except Exception as exc:
        print(f"FAIL {exc}", file=sys.stderr)
        raise
