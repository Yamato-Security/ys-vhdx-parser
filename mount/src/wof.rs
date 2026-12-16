// Copyright (C) 2026 Shirofune Security Co., Ltd.

// SPDX-License-Identifier: RPL-1.5 OR AGPL-3.0-only
//
// You may alternatively use this file under the GNU Affero General Public License,
// version 3 only; see LICENSE-AGPL-3.0. The following notice applies to the RPL option.
//
// Unless explicitly acquired and licensed from Licensor under another license, the contents of this
// file are subject to the Reciprocal Public License ("RPL") Version 1.5, or subsequent versions as
// allowed by the RPL, and You may not copy or use this file in either source code or executable
// form, except in compliance with the terms and conditions of the RPL.
//
// All software distributed under the RPL is provided strictly on an "AS IS" basis, WITHOUT WARRANTY
// OF ANY KIND, EITHER EXPRESS OR IMPLIED, AND LICENSOR HEREBY DISCLAIMS ALL SUCH WARRANTIES,
// INCLUDING WITHOUT LIMITATION, ANY WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR
// PURPOSE, QUIET ENJOYMENT, OR NON-INFRINGEMENT. See the RPL for specific language governing rights
// and limitations under the RPL.

//! WOF file-provider chunks. XPRESS Huffman uses the MS-XCA bit/byte interleave.
//! LZX uses WIM framing (32 KiB window, no CAB header), with the MS-PATCH code
//! length and repeated-offset conventions. Each chunk starts a fresh dictionary.

use std::io;

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Compression selected by a Windows Overlay Filter file-provider reparse point.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WofCompression {
    Xpress4K,
    Lzx,
    Xpress8K,
    Xpress16K,
}

impl WofCompression {
    pub(crate) fn chunk_size(self) -> usize {
        match self {
            Self::Xpress4K => 4096,
            Self::Lzx => 32768,
            Self::Xpress8K => 8192,
            Self::Xpress16K => 16384,
        }
    }

    fn decode(self, input: &[u8], size: usize) -> io::Result<Vec<u8>> {
        if input.is_empty() || input.len() > size || size > self.chunk_size() {
            return Err(invalid("invalid WOF chunk size"));
        }
        if input.len() == size {
            return Ok(input.to_vec());
        }
        if self == Self::Lzx {
            lzx(input, size)
        } else {
            xpress(input, size)
        }
    }
}

// Both codecs consume little-endian 16-bit words from the high bit down.
// XPRESS also reads literal length bytes at the cursor, outside the bit queue.
#[derive(Default)]
struct Bits<'a> {
    tail: &'a [u8],
    queue: u32,
    left: u32,
}

impl<'a> Bits<'a> {
    fn new(tail: &'a [u8]) -> Self {
        Self {
            tail,
            ..Self::default()
        }
    }

    fn raw<const N: usize>(&mut self) -> io::Result<[u8; N]> {
        let Some((bytes, tail)) = self.tail.split_first_chunk::<N>() else {
            return Err(invalid("truncated WOF bitstream"));
        };
        self.tail = tail;
        Ok(*bytes)
    }

    fn fill(&mut self, width: u32) -> io::Result<()> {
        debug_assert!(width <= 16);
        if self.left < width {
            self.queue = (self.queue << 16) | u32::from(u16::from_le_bytes(self.raw()?));
            self.left += 16;
        }
        Ok(())
    }

    fn read(&mut self, width: u32) -> io::Result<usize> {
        self.fill(width)?;
        self.left -= width;
        Ok(((self.queue >> self.left) & ((1 << width) - 1)) as usize)
    }
}

// Canonical Huffman codes. The nth code of a given width maps to the nth
// symbol of that width. Empty trees are legal when a secondary tree is unused.
struct Tree {
    shortest: usize,
    first: [u32; 17],
    base: [usize; 18],
    symbols: [u16; 512],
}

impl Tree {
    fn new(lengths: &[u8]) -> io::Result<Self> {
        let mut tree = Self {
            shortest: 17,
            first: [0; 17],
            base: [0; 18],
            symbols: [0; 512],
        };
        let mut count = [0; 17];
        for &len in lengths {
            if len > 16 {
                return Err(invalid("invalid WOF Huffman code width"));
            }
            if len != 0 {
                tree.shortest = tree.shortest.min(len as usize);
                count[len as usize] += 1;
            }
        }
        for n in 1..=16 {
            let code = (tree.first[n - 1] + count[n - 1]) << 1;
            if code + count[n] > 1 << n {
                return Err(invalid("oversubscribed WOF Huffman tree"));
            }
            tree.first[n] = code;
            tree.base[n + 1] = tree.base[n] + count[n] as usize;
        }
        if tree.base[17] != 0 && tree.first[16] + count[16] != 1 << 16 {
            return Err(invalid("incomplete WOF Huffman tree"));
        }
        let mut next = tree.base;
        for (sym, &len) in lengths.iter().enumerate() {
            if len != 0 {
                let slot = &mut next[len as usize];
                tree.symbols[*slot] = sym as u16;
                *slot += 1;
            }
        }
        Ok(tree)
    }

    fn symbol(&self, bits: &mut Bits<'_>) -> io::Result<usize> {
        // Peeking must never consume a word containing an inline XPRESS length.
        let mut available = bits.left;
        let mut queue = bits.queue;
        if available < 16
            && let Some(word) = bits.tail.first_chunk::<2>()
        {
            available += 16;
            queue = (queue << 16) | u32::from(u16::from_le_bytes(*word));
        }
        let prefix = queue.wrapping_shl(32 - available);
        let available = available.min(16);
        for width in self.shortest..=available as usize {
            let code = prefix >> (32 - width);
            let index = code.wrapping_sub(self.first[width]) as usize;
            if index < self.base[width + 1] - self.base[width] {
                bits.read(width as u32)?;
                return Ok(self.symbols[self.base[width] + index] as usize);
            }
        }
        Err(invalid("invalid or truncated WOF Huffman code"))
    }
}

fn copy_match(out: &mut Vec<u8>, end: usize, offset: usize, len: usize) -> io::Result<()> {
    if offset == 0 || offset > out.len() || len > end - out.len() {
        return Err(invalid("WOF match outside chunk or block"));
    }
    let start = out.len() - offset;
    // Matches may overlap, e.g. offset 1 repeats the previous byte.
    for i in start..start + len {
        out.push(out[i]);
    }
    Ok(())
}

fn xpress(input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let Some((header, stream)) = input.split_first_chunk::<256>() else {
        return Err(invalid("truncated WOF XPRESS header"));
    };
    let mut lengths = [0u8; 512];
    for (pair, byte) in lengths.as_chunks_mut::<2>().0.iter_mut().zip(header) {
        pair[0] = byte & 15;
        pair[1] = byte >> 4;
    }
    let tree = Tree::new(&lengths)?;
    let mut bits = Bits::new(stream);
    let mut out = Vec::with_capacity(size);
    while out.len() < size {
        let symbol = tree.symbol(&mut bits)?;
        if symbol < 256 {
            out.push(symbol as u8);
            continue;
        }
        let extra = ((symbol - 256) >> 4) as u32;
        let mut len = symbol & 15;
        if len == 15 {
            // The writer reserves a word of lookahead before each length byte.
            bits.fill(16)?;
            len += usize::from(bits.raw::<1>()?[0]);
            if len == 270 {
                len = usize::from(u16::from_le_bytes(bits.raw()?));
                if len < 270 {
                    return Err(invalid("invalid extended WOF XPRESS length"));
                }
            }
        }
        let offset = (1 << extra) + bits.read(extra)?;
        copy_match(&mut out, size, offset, len + 3)?;
    }
    Ok(out)
}

fn read_lengths(bits: &mut Bits<'_>, lengths: &mut [u8]) -> io::Result<()> {
    let mut widths = [0; 20];
    for width in &mut widths {
        *width = bits.read(4)? as u8;
    }
    let pre = Tree::new(&widths)?;
    let mut at = 0;
    while at < lengths.len() {
        let (run, delta) = match pre.symbol(bits)? {
            17 => (4 + bits.read(4)?, None),
            18 => (20 + bits.read(5)?, None),
            19 => (4 + bits.read(1)?, Some(pre.symbol(bits)?)),
            delta => (1, Some(delta)),
        };
        let width = match delta {
            Some(n) if n <= 16 => (17 + lengths[at] - n as u8) % 17,
            Some(_) => return Err(invalid("invalid WOF LZX length delta")),
            None => 0,
        };
        lengths
            .get_mut(at..at + run)
            .ok_or_else(|| invalid("WOF LZX length run exceeds tree"))?
            .fill(width);
        at += run;
    }
    Ok(())
}

fn lzx(input: &[u8], size: usize) -> io::Result<Vec<u8>> {
    let mut bits = Bits::new(input);
    let mut out = Vec::with_capacity(size);
    let mut recent = [1; 3];
    let mut main_lengths = [0; 256 + 30 * 8];
    let mut extra_lengths = [0; 249];
    while out.len() < size {
        let kind = bits.read(3)?;
        let block = if bits.read(1)? == 1 {
            32768
        } else {
            bits.read(16)?
        };
        if block == 0 || block > size - out.len() {
            return Err(invalid("invalid WOF LZX block size"));
        }
        let end = out.len() + block;
        let aligned = match kind {
            1 => None,
            2 => {
                let mut lengths = [0; 8];
                for len in &mut lengths {
                    *len = bits.read(3)? as u8;
                }
                Some(Tree::new(&lengths)?)
            }
            3 => {
                // Align to the next word, including a whole padding word
                // if the header happened to finish at a word boundary.
                bits.fill(1)?;
                bits.left = 0;
                for offset in &mut recent {
                    *offset = u32::from_le_bytes(bits.raw()?) as usize;
                    if *offset == 0 {
                        return Err(invalid("WOF LZX zero repeated offset"));
                    }
                }
                let Some((data, tail)) = bits.tail.split_at_checked(block + (block & 1)) else {
                    return Err(invalid("truncated WOF LZX stored block"));
                };
                out.extend_from_slice(&data[..block]);
                bits.tail = tail;
                continue;
            }
            _ => return Err(invalid("invalid WOF LZX block type")),
        };
        read_lengths(&mut bits, &mut main_lengths[..256])?;
        read_lengths(&mut bits, &mut main_lengths[256..])?;
        read_lengths(&mut bits, &mut extra_lengths)?;
        let main = Tree::new(&main_lengths)?;
        let lengths = Tree::new(&extra_lengths)?;
        while out.len() < end {
            let symbol = main.symbol(&mut bits)?;
            if symbol < 256 {
                out.push(symbol as u8);
                continue;
            }
            let slot = (symbol - 256) >> 3;
            let mut len = 2 + (symbol & 7);
            if len == 9 {
                len += lengths.symbol(&mut bits)?;
            }
            if slot < 3 {
                recent.swap(0, slot);
            } else {
                let width = (slot / 2 - 1) as u32;
                let suffix = match &aligned {
                    Some(low) if width >= 3 => {
                        (bits.read(width - 3)? << 3) + low.symbol(&mut bits)?
                    }
                    _ => bits.read(width)?,
                };
                let offset = ((2 + (slot & 1)) << width) - 2 + suffix;
                recent = [offset, recent[0], recent[1]];
            }
            copy_match(&mut out, end, recent[0], len)?;
        }
    }
    // Undo WIM's per-chunk x86 CALL transform (the final ten bytes are
    // excluded as possible opcode positions). Stored chunks are never filtered.
    let mut i = 0;
    while i < out.len().saturating_sub(10) {
        if out[i] != 0xe8 {
            i += 1;
            continue;
        }
        let p = i as i32;
        let bytes = &mut out[i + 1..i + 5];
        let address = i32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        if (-p..12_000_000).contains(&address) {
            let relative = if address < 0 {
                address + 12_000_000
            } else {
                address - p
            };
            bytes.copy_from_slice(&relative.to_le_bytes());
        }
        i += 5;
    }
    Ok(out)
}

/// Offsets in WofCompressedData exclude the table itself. The first (zero)
/// and final (end of payload) boundaries are implicit. A disk may advertise
/// an enormous logical file, so only read the relevant slice of the table.
pub(crate) struct Wof {
    pub compression: WofCompression,
    pub size: u64,
    width: u64,
    chunks: u64,
    table: u64,
    payload: u64,
}

impl Wof {
    pub fn new(compression: WofCompression, size: u64, packed: u64) -> io::Result<Self> {
        let chunks = size.div_ceil(compression.chunk_size() as u64);
        let width = if size > u64::from(u32::MAX) { 8 } else { 4 };
        let table = chunks.saturating_sub(1) * width;
        let payload = packed.saturating_sub(table);
        if chunks == 0 || payload < chunks || payload > size {
            return Err(invalid("invalid WOF backing stream size"));
        }
        Ok(Self {
            compression,
            size,
            width,
            chunks,
            table,
            payload,
        })
    }

    /// Decode only overlapping chunks, coalescing adjacent reads into bounded batches.
    pub fn read(
        &self,
        start: u64,
        end: u64,
        mut read: impl FnMut(u64, usize) -> io::Result<Vec<u8>>,
    ) -> io::Result<Vec<u8>> {
        debug_assert!(start < end && end <= self.size);
        let unit = self.compression.chunk_size() as u64;
        let mut first = start / unit;
        let limit = end.div_ceil(unit);
        let mut out = Vec::new();
        while first < limit {
            let last = (first + 64).min(limit);
            let lo = first.saturating_sub(1);
            let hi = last.min(self.chunks - 1);
            let offsets = read(lo * self.width, ((hi - lo) * self.width) as usize)?;
            let mut boundaries = Vec::with_capacity((last - first + 1) as usize);
            if first == 0 {
                boundaries.push(0);
            }
            for entry in offsets.chunks_exact(self.width as usize) {
                let mut bytes = [0; 8];
                bytes[..entry.len()].copy_from_slice(entry);
                let off = u64::from_le_bytes(bytes);
                // A random read must still leave enough space for every
                // preceding and following chunk (one byte to one unit each).
                let index = first + boundaries.len() as u64;
                if off < index
                    || off > index * unit
                    || off > self.payload - (self.chunks - index)
                    || self.payload - off > self.size - index * unit
                {
                    return Err(invalid("WOF offset outside payload"));
                }
                boundaries.push(off);
            }
            if last == self.chunks {
                boundaries.push(self.payload);
            }
            if boundaries.len() != (last - first + 1) as usize {
                return Err(invalid("short WOF offset table"));
            }
            for pair in boundaries.windows(2) {
                if pair[1] <= pair[0] || pair[1] - pair[0] > unit {
                    return Err(invalid("invalid WOF chunk boundaries"));
                }
            }
            let base = boundaries[0];
            let length = (boundaries[boundaries.len() - 1] - base) as usize;
            let packed = read(self.table + base, length)?;
            if packed.len() != length {
                return Err(invalid("truncated WOF payload"));
            }
            for (i, pair) in boundaries.windows(2).enumerate() {
                let at = (first + i as u64) * unit;
                let logical = unit.min(self.size - at) as usize;
                let span = &packed[(pair[0] - base) as usize..(pair[1] - base) as usize];
                let chunk = self.compression.decode(span, logical)?;
                let from = start.saturating_sub(at) as usize;
                let to = (end - at).min(unit) as usize;
                out.extend_from_slice(&chunk[from..to]);
            }
            first = last;
        }
        Ok(out)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    // Two literal As, an offset-one overlapping match with an extended length,
    // and a terminator. The same chunk works with every XPRESS block size.
    pub(crate) fn repeat_a(size: usize) -> Vec<u8> {
        let mut packed = vec![0; 256];
        packed[32] = 0x10;
        packed[128] = 2;
        packed[135] = 0x20;
        packed.extend([0, 0x38, 0, 0, 255]);
        packed.extend(((size - 5) as u16).to_le_bytes());
        packed
    }

    #[test]
    fn xpress_all_unit_sizes_and_invalid_matches() {
        use WofCompression::*;
        for alg in [Xpress4K, Xpress8K, Xpress16K] {
            let size = alg.chunk_size();
            let mut packed = repeat_a(size);
            assert_eq!(alg.decode(&packed, size).unwrap(), vec![b'A'; size]);
            assert!(alg.decode(&packed, size - 1).is_err());
            assert!(alg.decode(&packed[..262], size).is_err());
            packed[257] = 0xe0; // match before the first literal
            assert!(alg.decode(&packed, size).is_err());
        }
        assert!(Tree::new(&[1, 1, 1]).is_err());
        assert!(Tree::new(&[2, 2]).is_err());
    }

    #[test]
    fn wim_lzx_call_filter_and_truncation() {
        // Synthetic data compressed independently with wimlib (LZX, window 32768).
        let packed = [
            0x00, 0x21, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x23, 0x03, 0x22, 0x00, 0x43, 0x0f,
            0xb6, 0x2f, 0x5c, 0x64, 0xbf, 0x60, 0x99, 0x7e, 0x00, 0x0c, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x88, 0x00, 0x39, 0x43, 0xdf, 0xf7, 0x80, 0x7c, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x02, 0x00, 0x07, 0x21, 0x7d, 0xdf, 0x61, 0xff, 0xce, 0xab, 0xfb, 0xfb,
            0x25, 0xc9, 0xaa, 0x2a, 0xaa, 0xaa, 0x00, 0x00,
        ];
        let mut expected = b"MZ123\xe8\x20\x00\x00\x00".to_vec();
        expected.resize(4096, b'A');
        assert_eq!(WofCompression::Lzx.decode(&packed, 4096).unwrap(), expected);
        assert!(WofCompression::Lzx.decode(&packed[..54], 4096).is_err());
        assert!(WofCompression::Lzx.decode(&packed, 4095).is_err());
        assert_eq!(
            WofCompression::Lzx.decode(&expected, 4096).unwrap(),
            expected
        );
    }

    #[test]
    fn read_across_batches_and_short_stored_tail() {
        let packed = repeat_a(4096);
        let mut backing: Vec<_> = (1..=65)
            .flat_map(|i| (i * packed.len() as u32).to_le_bytes())
            .collect();
        backing.extend(packed.repeat(65));
        backing.extend(b"last");
        let file = Wof::new(
            WofCompression::Xpress4K,
            65 * 4096 + 4,
            backing.len() as u64,
        )
        .unwrap();
        let read = |p: u64, n| Ok(backing[p as usize..p as usize + n].to_vec());
        let mut expected = vec![b'A'; 65 * 4096 - 17];
        expected.extend(b"las");
        assert_eq!(file.read(17, file.size - 1, read).unwrap(), expected);
        assert_eq!(file.read(file.size - 5, file.size, read).unwrap(), b"Alast");
    }

    #[test]
    fn bad_offsets_and_untrusted_sizes_do_not_allocate_a_whole_table() {
        use WofCompression::Xpress4K;
        assert!(Wof::new(Xpress4K, 0, 3).is_err());
        assert!(Wof::new(Xpress4K, u64::MAX, 99).is_err());
        let file = Wof::new(Xpress4K, 4096 * 3, 1200).unwrap();
        for end in [0, 400, 1200, u32::MAX] {
            assert!(
                file.read(4096, 5000, |pos, len| {
                    assert_eq!((pos, len), (0, 8));
                    Ok([400u32.to_le_bytes(), end.to_le_bytes()].concat())
                })
                .is_err()
            );
        }
        let size = (1u64 << 33) + 1;
        let table = ((size - 1) / 4096) * 8;
        let file = Wof::new(Xpress4K, size, table + size).unwrap();
        assert_eq!(
            file.read(size - 1, size, |p, n| {
                if p == table - 8 {
                    assert_eq!(n, 8);
                    Ok((size - 1).to_le_bytes().to_vec())
                } else {
                    assert_eq!((p, n), (table + size - 1, 1));
                    Ok(vec![79])
                }
            })
            .unwrap(),
            b"O"
        );
    }
}
