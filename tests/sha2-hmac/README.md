Run the complete local regression with:

```sh
bash sha/tests/sha2-hmac/run.sh
```

For a bounded smoke run that exercises all seven digest/HMAC modes, including
zero-length, partial-block, block-crossing, and long-key cases:

```sh
bash sha/tests/sha2-hmac/run.sh --smoke
```

The runner builds only the standalone `sha/` sources and does not instantiate
the SoC or connect to DASH.

The companion `sha/tests/streaming/run.py` and `sha/tests/kdf/run_hdl.py`
exercise the standalone streaming adapter and the HKDF/PBKDF2/TLS-PRF
sequencer in BSV/Verilator. `sha/tests/kdf/run_python.py` is the independent
FIPS/RFC reference sweep for those same algorithms.
