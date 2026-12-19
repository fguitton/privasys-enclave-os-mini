// Copyright (c) Florian Guitton. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

//! RUSTSEC-2026-0325: a component may link a core tag import only to a tag of
//! the identical type. A subtype or supertype would let a guest mis-type an
//! exception payload and corrupt the GC heap. Each `.wasm` fixture is the
//! adjacent `.wat` encoded by the pinned wasm-tools `wat` crate.
#![cfg(feature = "aot")]

use honest_wasmtime_profile::{canonical_config, Engine};

/// Validate and compile exactly as the AOT tools do, without loading.
fn compile(bytes: &[u8]) -> honest_wasmtime_profile::Result<Vec<u8>> {
    let engine = Engine::new(&canonical_config()).expect("canonical engine");
    engine.precompile_component(bytes)
}

fn assert_type_mismatch(bytes: &[u8]) {
    let Err(error) = compile(bytes) else {
        panic!("a non-identical tag import must be invalid");
    };
    assert!(
        format!("{error:?}").contains("type mismatch"),
        "unexpected refusal: {error:?}"
    );
}

#[test]
fn identical_tag_import_is_accepted() {
    compile(include_bytes!("fixtures/tag-import-identical.wasm")).expect("identical tag type");
}

#[test]
fn subtype_tag_import_is_refused() {
    assert_type_mismatch(include_bytes!("fixtures/tag-import-subtype.wasm"));
}

#[test]
fn supertype_tag_import_is_refused() {
    assert_type_mismatch(include_bytes!("fixtures/tag-import-supertype.wasm"));
}
