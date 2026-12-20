// Copyright (c) Privasys. All rights reserved.
// Licensed under the GNU Affero General Public License v3.0. See LICENSE file for details.

/// The signed recording roster holds eleven distinct AOT images concurrently.
/// At 4,776 individually rounded pages, this is the first whole MiB that fits.
/// The consuming preparation checks actual lengths against this fixed capacity.
pub(super) const CODE_POOL_SIZE: usize = 19 * 1024 * 1024;
pub(super) const PAGE_BYTES: usize = 4096;
pub(super) const CODE_POOL_PAGES: usize = CODE_POOL_SIZE / PAGE_BYTES;
const _: () = assert!(CODE_POOL_SIZE % PAGE_BYTES == 0 && CODE_POOL_PAGES <= u16::MAX as usize);

/// Fixed first-fit bookkeeping for the executable pool. A nonzero entry holds
/// the length at the head of one live mapping. Searches skip mapping interiors,
/// so removing a head makes its full range available with adjacent free pages.
pub(super) struct PagePool<const PAGES: usize> {
    heads: [u16; PAGES],
}

impl<const PAGES: usize> PagePool<PAGES> {
    pub(super) const fn new() -> Self {
        Self { heads: [0; PAGES] }
    }

    pub(super) fn allocate(&mut self, pages: usize) -> Option<usize> {
        let length = u16::try_from(pages).ok()?;
        if pages == 0 || pages > PAGES {
            return None;
        }
        let mut first = 0;
        let mut cursor = 0;
        while cursor < PAGES {
            let live = usize::from(self.heads[cursor]);
            if live != 0 {
                cursor += live;
                first = cursor;
                continue;
            }
            cursor += 1;
            if cursor - first == pages {
                self.heads[first] = length;
                return Some(first);
            }
        }
        None
    }

    pub(super) fn release(&mut self, first: usize, pages: usize) -> bool {
        let Some(head) = self.heads.get_mut(first) else {
            return false;
        };
        if *head == 0 || usize::from(*head) != pages {
            return false;
        }
        *head = 0;
        true
    }
}
