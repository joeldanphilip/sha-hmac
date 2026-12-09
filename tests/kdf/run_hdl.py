#!/usr/bin/env python3
"""Compile and run functional HKDF/PBKDF2/TLS-PRF BSV regressions."""

from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SHA = ROOT / "sha"
RTL = SHA / "rtl"
SUITE = Path(__file__).resolve().parent


def run(cmd: list[str]) -> str:
    result = subprocess.run(cmd, cwd=ROOT, text=True,
                            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            timeout=240)
    if result.returncode:
        print(result.stdout)
        raise SystemExit(result.returncode)
    return result.stdout


def main() -> int:
    lib = Path(os.environ.get("BLUESPECDIR", "/home/joel/tools/bsc/lib"))
    build = Path(tempfile.mkdtemp(prefix="trusted-soc-sha-kdf-bsc-"))
    sim = Path(tempfile.mkdtemp(prefix="trusted-soc-sha-kdf-sim-"))
    try:
        run(["bsc", "-v95", "-verilog", "-u", "-g", "mkTbSha2Kdf",
             "-p", f"{SHA}:{RTL}:{lib / 'Libraries'}",
             "-bdir", str(build), "-vdir", str(build), "-info-dir", str(build),
             str(SUITE / "TbSha2Kdf.bsv")])
        prim = [str(RTL / name) for name in
                ["prim_assert.sv", "prim_sha2_pkg.sv", "prim_sha2_pad.sv",
                 "prim_sha2.sv", "prim_sha2_32.sv"]]
        run(["verilator", "--cc", "--exe", "--build", "-j", "4",
             "--top-module", "mkTbSha2Kdf", "--Mdir", str(sim),
             "-Wno-fatal", "-Wno-UNOPTFLAT", "-Wno-WIDTH",
             "-Wno-PINMISSING", "-DBSV_ASYNC_RESET",
             "-DBSV_RESET_FIFO_HEAD", "-DBSV_RESET_FIFO_ARRAY",
             f"-I{RTL}", "-y", str(build),
             str(build / "mkTbSha2Kdf.v"), str(build / "mkSha2Kdf.v"),
             *prim, str(SUITE / "tb_sha2_kdf.cpp")])
        for operation in ("hkdf", "pbkdf2", "tls"):
            output = run([str(sim / "VmkTbSha2Kdf"), operation])
            print(output, end="")
            if f"PASS SHA KDF {operation}" not in output:
                raise SystemExit(f"KDF vector failed: {operation}")
        return 0
    finally:
        shutil.rmtree(build, ignore_errors=True)
        shutil.rmtree(sim, ignore_errors=True)


if __name__ == "__main__":
    main()
