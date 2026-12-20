// Copyright (c) Florian Guitton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RUSTSEC-2026-0325: a component may link a core tag import only to a tag of
//! the identical type. A subtype or supertype would let a guest mis-type an
//! exception payload and corrupt the GC heap. Each `.wasm` fixture is the
//! adjacent `.wat` encoded by the pinned wasm-tools `wat` crate.
#![cfg(any(feature = "aot", feature = "runtime-sgx"))]

use honest_wasmtime_profile::{canonical_config, Engine};

/// Exercise the AOT tools' full validation and compilation path.
#[cfg(feature = "aot")]
fn validate(bytes: &[u8]) -> Result<(), String> {
    let engine = Engine::new(&canonical_config()).expect("canonical engine");
    engine
        .precompile_component(bytes)
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

/// The runtime has no compiler. Check the same fixtures with its own parser and feature set.
#[cfg(feature = "runtime-sgx")]
fn validate(bytes: &[u8]) -> Result<(), String> {
    let engine = Engine::new(&canonical_config()).expect("canonical engine");
    wasmtime::wasmparser::Validator::new_with_features(engine.get_wasm_features())
        .validate_all(bytes)
        .map(|_| ())
        .map_err(|error| format!("{error:?}"))
}

fn assert_type_mismatch(bytes: &[u8]) {
    let Err(error) = validate(bytes) else {
        panic!("a non-identical tag import must be invalid");
    };
    assert!(
        error.contains("type mismatch"),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn identical_tag_import_is_accepted() {
    validate(include_bytes!("fixtures/tag-import-identical.wasm")).expect("identical tag type");
}

#[test]
fn subtype_tag_import_is_refused() {
    assert_type_mismatch(include_bytes!("fixtures/tag-import-subtype.wasm"));
}

#[test]
fn supertype_tag_import_is_refused() {
    assert_type_mismatch(include_bytes!("fixtures/tag-import-supertype.wasm"));
}
