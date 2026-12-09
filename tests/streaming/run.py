#!/usr/bin/env python3
"""Compile and run the standalone byte-streaming SHA smoke test."""

from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SHA = ROOT / "sha"
RTL = SHA / "rtl"
SUITE = Path(__file__).resolve().parent


def run(cmd: list[str], cwd: Path) -> str:
    result = subprocess.run(cmd, cwd=cwd, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=180)
    if result.returncode:
        print(result.stdout)
        raise SystemExit(result.returncode)
    return result.stdout


def main() -> int:
    lib = Path(os.environ.get("BLUESPECDIR", "/home/joel/tools/bsc/lib"))
    build = Path(tempfile.mkdtemp(prefix="trusted-soc-sha-stream-bsc-"))
    sim = Path(tempfile.mkdtemp(prefix="trusted-soc-sha-stream-sim-"))
    vectors = build / "vectors.txt"
    try:
        modes = [
            (0, "sha1", 257), (1, "sha224", 255), (2, "sha256", 4097),
            (3, "sha384", 257), (4, "sha512", 1025),
            (5, "sha512_224", 129), (6, "sha512_256", 513),
            (1, "sha224", 0),
        ]
        with vectors.open("w") as out:
            for mode, name, length in modes:
                message = bytes((i * 73 + 19 + length) & 0xff
                                for i in range(length))
                digest = hashlib.new(name, message).hexdigest()
                out.write(f"{mode} {message.hex() or '-'} {digest}\n")

        include = f"{SHA}:{RTL}:{lib / 'Libraries'}"
        bsc = ["bsc", "-v95", "-verilog", "-u", "-g", "mkTbSha2Streaming",
               "-p", include, "-bdir", str(build), "-vdir", str(build),
               "-info-dir", str(build), str(SUITE / "TbSha2Streaming.bsv")]
        run(bsc, ROOT)

        prim = [str(RTL / name) for name in
                ["prim_assert.sv", "prim_sha2_pkg.sv", "prim_sha2_pad.sv",
                 "prim_sha2.sv", "prim_sha2_32.sv"]]
        verilator = ["verilator", "--cc", "--exe", "--build", "-j", "4",
                     "--top-module", "mkTbSha2Streaming", "--Mdir", str(sim),
                     "-Wno-fatal", "-Wno-UNOPTFLAT", "-Wno-WIDTH",
                     "-Wno-PINMISSING", "-DBSV_ASYNC_RESET",
                     "-DBSV_RESET_FIFO_HEAD", "-DBSV_RESET_FIFO_ARRAY",
                     f"-I{RTL}", "-y", str(build),
                     str(build / "mkTbSha2Streaming.v"),
                     str(build / "mkSha2Streaming.v"), *prim,
                     str(SUITE / "tb_sha2_streaming.cpp")]
        run(verilator, ROOT)
        output = run([str(sim / "VmkTbSha2Streaming"), str(vectors)], ROOT)
        print(output, end="")
        if "vectors=8" not in output:
            raise SystemExit("streaming vector count mismatch")
        return 0
    finally:
        shutil.rmtree(build, ignore_errors=True)
        shutil.rmtree(sim, ignore_errors=True)


if __name__ == "__main__":
    main()
