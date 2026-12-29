# Memory64 execution profile

The [profile crate](../crates/honest-wasmtime-profile/src/lib.rs) owns
`honest-s2-x86_64-sgx-memory64-v3`. Schema 4 binds the source revision,
features, compiler settings, builder and fuel schedule to the descriptor.
Both roles must produce the same descriptor bytes. Require the exact
[acquisition manifest](../patches/wasm64/sources.json) and rebuild all AOT
artifacts when any of those inputs change.

`wasmtime-52.0.1-default-fuel-v3` identifies the [Wasmtime 52.0.1](https://github.com/bytecodealliance/wasmtime/releases/tag/v52.0.1) schedule.
Dynamic memory growth charges one unit per page on success. The variable
charge and checkpoint follow successful growth, so a fuel trap may leave
memory larger. Failed growth skips the deferred charge. Constant-size bulk
operations have separate lowering rules. Discard a trapped execution's state
before retrying and compare both results and committed fuel.

Use synchronous execution, explicit traps, both native Spectre guards,
canonical NaNs, fuel and epochs. Disable loop-invariant code motion, SIMD,
threads and host concurrency. Treat epoch cancellation as an external
event when comparing replays. Never reuse an older schedule's evidence.

The Wasmtime fork's closed feature rejects every memory32/shared memory in a
component and rejects unsupported async/GC canonical options. Its serialization
marker prevents old and new AOT artifacts being interchanged, even if an embedding
disables package-version checks. `new_store` installs a store-owned memory limiter
without adding runtime authority to the application context.

The SGX platform still eagerly allocates data mappings from the enclave heap.
This branch checks alignment arithmetic, corrects the remap C ABI to three
arguments, refuses code-pool fallback to non-executable heap memory, and fails
execution protection requests for such heap pages. A large linear memory is not
cheap virtual memory here, and growth past the reservation copies the whole
memory. Fuel does not measure relocation cost. Account for the enclave heap, simultaneous stores,
code-pool capacity, SQL buffers and temporary old/new allocations during growth.
The existing small SIM heaps do not prove the intended hardware memory budget.
