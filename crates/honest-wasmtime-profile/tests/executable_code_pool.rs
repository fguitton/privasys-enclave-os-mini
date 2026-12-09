// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

#[path = "../src/sgx_platform/code_pool.rs"]
mod code_pool;

use code_pool::{PagePool, CODE_POOL_PAGES};

#[test]
fn code_pool_reuses_a_released_hole_without_overlapping_live_mappings() {
    let mut pool = PagePool::<12>::new();
    assert_eq!(pool.allocate(4), Some(0));
    assert_eq!(pool.allocate(4), Some(4));
    assert!(pool.release(0, 4));
    assert_eq!(pool.allocate(3), Some(0));
    assert_eq!(pool.allocate(2), Some(8));
    assert_eq!(pool.allocate(1), Some(3));
    assert_eq!(pool.allocate(2), Some(10));
    assert_eq!(pool.allocate(1), None);
}

#[test]
fn code_pool_coalesces_adjacent_releases_and_refuses_fragmented_overcommit() {
    let mut pool = PagePool::<12>::new();
    assert_eq!(pool.allocate(4), Some(0));
    assert_eq!(pool.allocate(4), Some(4));
    assert_eq!(pool.allocate(4), Some(8));
    assert!(pool.release(0, 4));
    assert!(pool.release(8, 4));
    assert_eq!(pool.allocate(5), None);
    assert!(pool.release(4, 4));
    assert_eq!(pool.allocate(12), Some(0));
}

#[test]
fn code_pool_requires_the_exact_live_mapping_to_release() {
    let mut pool = PagePool::<8>::new();
    assert_eq!(pool.allocate(4), Some(0));
    assert_eq!(pool.allocate(4), Some(4));
    assert!(!pool.release(0, 0));
    assert!(!pool.release(0, 2));
    assert!(!pool.release(0, 8));
    assert!(!pool.release(1, 3));
    assert!(!pool.release(8, 4));
    assert_eq!(pool.allocate(1), None);
    assert!(pool.release(0, 4));
    assert!(!pool.release(0, 4));
    assert_eq!(pool.allocate(4), Some(0));
}

#[test]
fn code_pool_reuses_full_capacity_across_repeated_preparation() {
    let mut pool = PagePool::<CODE_POOL_PAGES>::new();
    assert_eq!(pool.allocate(0), None);
    assert_eq!(pool.allocate(CODE_POOL_PAGES + 1), None);
    assert_eq!(pool.allocate(usize::MAX), None);
    assert_eq!(pool.allocate(CODE_POOL_PAGES - 1), Some(0));
    assert_eq!(pool.allocate(1), Some(CODE_POOL_PAGES - 1));
    assert_eq!(pool.allocate(1), None);
    assert!(pool.release(0, CODE_POOL_PAGES - 1));
    assert!(pool.release(CODE_POOL_PAGES - 1, 1));
    for _ in 0..128 {
        assert_eq!(pool.allocate(CODE_POOL_PAGES), Some(0));
        assert_eq!(pool.allocate(1), None);
        assert!(pool.release(0, CODE_POOL_PAGES));
    }
}
