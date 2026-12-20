# Wasmtime source and artifact binding

The [profile](memory64-proposal.md) supplies the host AOT and enclave
settings. The compiler tools and runtime use the profile's local path to
the exact [fork and guest sources](../patches/wasm64/sources.json).

Run `python3 -B scripts/acquire-wasm64.py` to materialize published sources.
Use `--verify-only` to check their bytes offline. An unpublished candidate
requires a local export of the pinned commits. The upstream wasm-tools 1.264.0
encoder detects memory width directly. Use the unmodified parser and encoder.
The wit-bindgen 0.64.0 patch skips the wasm32 archive on wasm64 and exports
the wasm64 realloc function.

Update the source and patch digests, every affected Cargo lock and both
descriptor fixtures together. Confirm the AOT and runtime roles reject
mixed profiles, rebuild the enclave and verify its actual measurement.
A native runtime build does not establish Teaclave or hardware execution.
