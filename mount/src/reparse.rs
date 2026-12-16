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

//! Parse NTFS reparse metadata without resolving a target path or invoking a provider.

use super::*;
use crate::wof::Wof;

const WOF: u32 = 0x8000_0017;
const APP_EXEC_LINK: u32 = 0x8000_001b;
/// Tags with this bit (junctions, symbolic links, mount points) stand for another path.
const NAME_SURROGATE: u32 = 0x2000_0000;
const MAX_REPARSE: u64 = 16 * 1024;
const BACKING: &str = "WofCompressedData";

/// A reparse point as stored in an image. File-provider WOF and [`ReparsePoint::LocalData`]
/// have logical content that can be opened through the ordinary unnamed stream.
#[derive(Debug, Clone, Eq, PartialEq)]
#[non_exhaustive]
pub enum ReparsePoint {
    /// NTFS sparse data backed by a local compressed stream.
    Wof(WofCompression),
    /// Inert Windows application execution alias (complete reparse buffer).
    AppExecLink(Vec<u8>),
    /// Another provider's tag on a record whose unnamed stream is completely stored on the
    /// volume, for example a downloaded OneDrive file or a OneDrive folder. Reads return that
    /// stream, and a directory's own index lists its children. The provider is never called.
    LocalData(u32),
    /// A link, junction or mount point, a tag whose data is not all on the volume (such as an
    /// online-only OneDrive file, deduplicated or WIM-backed data), or a reparse flag with no
    /// attribute.
    Other(Option<u32>),
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

/// Only accept a single resident value or a complete set of initialized
/// non-resident extents. Neither metadata nor packed bytes may be synthesized.
pub(super) enum Source {
    Inline(Vec<u8>),
    Clusters(Vec<Run>, u64),
}

impl Source {
    fn new(records: &[Vec<u8>], pieces: Vec<(usize, &Attribute)>) -> io::Result<Self> {
        if pieces.is_empty()
            || pieces
                .iter()
                .any(|(_, a)| a.is_compressed() || a.flags & ATTR_ENCRYPTED != 0 || a.is_sparse())
        {
            return Err(invalid(
                "missing or unsupported reparse attribute or WOF stream",
            ));
        }
        if let [(at, a)] = pieces.as_slice()
            && !a.non_resident
        {
            let data = a
                .resident_content(&records[*at])
                .ok_or_else(|| invalid("invalid resident reparse attribute or WOF stream"))?;
            return Ok(Self::Inline(data.to_vec()));
        }
        let (runs, first) = assemble(records, pieces, "reparse attribute or WOF stream")?;
        if let AttributeBody::NonResident {
            real_size,
            initialized_size,
            ..
        } = first.body
            && real_size == initialized_size
            && runs.iter().all(|r| r.lcn.is_some())
        {
            return Ok(Self::Clusters(runs, real_size));
        }
        Err(invalid("incomplete reparse attribute or WOF stream"))
    }

    fn size(&self) -> u64 {
        match self {
            Self::Inline(bytes) => bytes.len() as u64,
            Self::Clusters(_, size) => *size,
        }
    }

    pub(super) fn read(&self, vol: &Volume, pos: u64, len: usize) -> io::Result<Vec<u8>> {
        if pos > self.size() || len as u64 > self.size() - pos {
            return Err(invalid("read exceeds reparse attribute or WOF stream"));
        }
        if len == 0 {
            return Ok(Vec::new());
        }
        match self {
            Self::Inline(bytes) => Ok(bytes[pos as usize..pos as usize + len].to_vec()),
            Self::Clusters(runs, _) => {
                let mut bytes = vec![0; len];
                read_runs(
                    &mut *lock(&vol.data)?,
                    runs,
                    vol.cluster_size,
                    pos,
                    &mut bytes,
                )?;
                Ok(bytes)
            }
        }
    }
}

impl Volume {
    /// Inspect a file's reparse data. The returned alias bytes are metadata only.
    /// No path, alias or remote backing store is ever followed.
    ///
    /// # Errors
    /// When the record is unreadable or has malformed reparse metadata.
    pub fn reparse_point(&self, record: u64) -> io::Result<Option<ReparsePoint>> {
        Ok(match &*self.layout(record, None)? {
            Layout::Wof(wof, _) => Some(ReparsePoint::Wof(wof.compression)),
            Layout::Local(tag, _) => Some(ReparsePoint::LocalData(*tag)),
            Layout::Reparse(_, point) => Some(point.clone()),
            _ => None,
        })
    }

    pub(super) fn reparse_layout(&self, record: u64, records: &[Vec<u8>]) -> io::Result<Layout> {
        let base = MftRecordHeader::parse(&records[0]).map_err(other)?;
        let reference = record | (u64::from(base.sequence_number) << 48);
        let mut all = Vec::new();
        for (at, bytes) in records.iter().enumerate() {
            let h = MftRecordHeader::parse(bytes).map_err(other)?;
            if at != 0 && (h.flags & RECORD_IN_USE == 0 || h.base_record != reference) {
                return Err(invalid("unrelated reparse extension record"));
            }
            let attrs = ntfs_core::parse_attributes(bytes, usize::from(h.first_attribute_offset))
                .map_err(other)?;
            all.extend(attrs.into_iter().map(|a| (at, a)));
        }
        let mut points = Vec::new();
        let mut packed = Vec::new();
        let mut first_data = Vec::new();
        for (at, a) in &all {
            match (a.type_code, a.name.as_deref()) {
                (ATTR_REPARSE_POINT, None) => points.push((*at, a)),
                (ATTR_DATA, Some(name)) if name.eq_ignore_ascii_case(BACKING) => {
                    packed.push((*at, a))
                }
                (ATTR_DATA, None) if !matches!(a.body, AttributeBody::NonResident {start_vcn, ..} if start_vcn != 0) =>
                {
                    first_data.push((*at, a));
                }
                _ => {}
            }
        }
        if first_data.len() > 1 {
            return Err(invalid("duplicate unnamed data on reparse point"));
        }
        let unnamed = first_data.first().copied();
        let size = match unnamed {
            None => 0,
            Some((at, a)) => match a.body {
                AttributeBody::NonResident { real_size, .. } => real_size,
                _ => a
                    .resident_content(&records[at])
                    .ok_or_else(|| invalid("invalid resident data on reparse point"))?
                    .len() as u64,
            },
        };
        if points.is_empty() {
            return Ok(Layout::Reparse(size, ReparsePoint::Other(None)));
        }
        let point = Source::new(records, points)?;
        if !(8..=MAX_REPARSE).contains(&point.size()) {
            return Err(invalid("invalid NTFS reparse buffer size"));
        }
        let bytes = point.read(self, 0, point.size() as usize)?;
        let tag = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
        let length = usize::from(u16::from_le_bytes([bytes[4], bytes[5]]));
        if !matches!(tag, APP_EXEC_LINK | WOF) {
            return self.other_layout(record, records, size, tag);
        }
        if length + 8 != bytes.len() {
            return Err(invalid("invalid NTFS reparse payload length"));
        }
        if tag == APP_EXEC_LINK {
            if length < 4 || size != 0 {
                return Err(invalid("invalid app execution alias"));
            }
            return Ok(Layout::Reparse(0, ReparsePoint::AppExecLink(bytes)));
        }
        if length < 8 || bytes[8..12] != 1u32.to_le_bytes() {
            return Err(invalid("invalid WOF external information"));
        }
        if bytes[12..16] != 2u32.to_le_bytes() {
            return Ok(Layout::Reparse(size, ReparsePoint::Other(Some(tag))));
        }
        if !matches!(length, 16 | 20) || bytes[16..20] != 1u32.to_le_bytes() {
            return Err(invalid("invalid WOF file-provider information"));
        }
        let compression = match u32::from_le_bytes([bytes[20], bytes[21], bytes[22], bytes[23]]) {
            0 => WofCompression::Xpress4K,
            1 => WofCompression::Lzx,
            2 => WofCompression::Xpress8K,
            3 => WofCompression::Xpress16K,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unknown WOF compression",
                ));
            }
        };
        if !unnamed.is_some_and(|(_, a)| {
            a.is_sparse()
                && !a.is_compressed()
                && a.flags & ATTR_ENCRYPTED == 0
                && matches!(a.body,
                AttributeBody::NonResident { initialized_size, .. } if initialized_size == size)
        }) {
            return Err(invalid("missing or invalid sparse WOF data"));
        }
        let packed = Source::new(records, packed)?;
        Ok(Layout::Wof(
            Wof::new(compression, size, packed.size())?,
            packed,
        ))
    }

    /// Read another provider's file through its unnamed stream only when every byte of that
    /// stream is on the volume. A sparse range may be data the provider never downloaded.
    fn other_layout(
        &self,
        record: u64,
        records: &[Vec<u8>],
        size: u64,
        tag: u32,
    ) -> io::Result<Layout> {
        if tag & NAME_SURROGATE == 0 {
            let data = self.data_layout(record, None, records)?;
            if is_local(&data, self.cluster_size) {
                return Ok(Layout::Local(tag, Box::new(data)));
            }
        }
        Ok(Layout::Reparse(size, ReparsePoint::Other(Some(tag))))
    }
}

/// Whether a plain stream layout holds all of its bytes. Compressed data is refused: a sparse
/// compression unit can't be told apart from a range that was never stored.
fn is_local(data: &Layout, cluster_size: u64) -> bool {
    match data {
        Layout::Empty | Layout::Resident(_) => true,
        Layout::Runs {
            runs,
            size,
            initialized,
        } => {
            let mut covered = 0u64;
            for run in runs {
                if covered >= *size {
                    break;
                }
                if run.lcn.is_none() {
                    return false;
                }
                covered = covered.saturating_add(run.length.saturating_mul(cluster_size));
            }
            initialized == size && covered >= *size
        }
        _ => false,
    }
}
