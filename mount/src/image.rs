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

//! Read-only access to the NTFS volumes of a disk image: a VHDX (a triage collection's or a Hyper-V
//! disk), read with this repository's VHDX reader (dynamic, fixed and differencing disks, a
//! pending log replayed in memory), or the disk of any other container a caller reads
//! ([`Image::from_disk`]), such as an E01 image. The volumes are found from the MBR or GPT (or the
//! whole disk is one volume), and each NTFS volume's directories and files are read with
//! ntfs-core, which also accepts the boot sectors that DiscUtils writes (jump instruction and
//! `55 AA` signature zeroed). Juntei reads these files directly and can also expose them
//! through a read-only FUSE mount on Linux.

#[path = "reparse.rs"]
mod reparse;
pub use crate::wof::WofCompression;
use ntfs_core::{
    Attribute, AttributeBody, Filetime, IndexEntry, IndexRoot, MftRecordHeader, NtfsFs, Run,
    StandardInformation,
};
pub use reparse::ReparsePoint;
use std::collections::{HashMap, HashSet};
use std::io::{self, Read, Seek, SeekFrom};
use std::path::Path;
use std::sync::{Arc, Mutex};

/// The record of a volume's root directory.
pub const ROOT_RECORD: u64 = 5;

const ATTR_STANDARD_INFORMATION: u32 = 0x10;
const ATTR_ATTRIBUTE_LIST: u32 = 0x20;
const ATTR_DATA: u32 = 0x80;
const ATTR_INDEX_ROOT: u32 = 0x90;
const ATTR_INDEX_ALLOCATION: u32 = 0xA0;
const ATTR_BITMAP: u32 = 0xB0;
const ATTR_REPARSE_POINT: u32 = 0xC0;
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x400;
/// The name of a directory's file-name index.
const DIRECTORY_INDEX: &str = "$I30";
const RECORD_IN_USE: u16 = 0x0001;
const RECORD_DIRECTORY: u16 = 0x0002;
/// `$FILE_NAME` flag of a directory (an index is present).
const NAME_DIRECTORY: u32 = 0x1000_0000;
/// `$FILE_NAME` namespace of a DOS 8.3 alias, listed beside the long name.
const NAMESPACE_DOS: u8 = 2;
/// Attribute flag of an EFS-encrypted value.
const ATTR_ENCRYPTED: u16 = 0x4000;
/// An initialized LZNT1 stream is decompressed whole. WOF reads are chunked.
const MAX_DECOMPRESSED: u64 = 1 << 30;
/// A directory's index is read whole: a larger `$INDEX_ALLOCATION` is refused.
const MAX_INDEX_ALLOCATION: u64 = 1 << 30;
/// File layouts kept for repeated reads of the same files.
const LAYOUT_CACHE: usize = 4096;
/// Keep ordinary compressed reads warm without retaining thousands of decompressed files.
/// A single larger file may occupy the cache alone, up to MAX_DECOMPRESSED.
const COMPRESSED_CACHE_BYTES: u64 = 64 << 20;

/// The bytes of a disk, from whatever container holds them: what [`Image::from_disk`] takes.
pub trait DiskReader: Read + Seek + Send {}

impl<T: Read + Seek + Send> DiskReader for T {}

/// The disk of an image, shared by its volumes.
type Disk = Arc<Mutex<Box<dyn DiskReader>>>;

/// `len` bytes of the disk from `start`: one volume.
struct Window {
    disk: Disk,
    start: u64,
    len: u64,
    pos: u64,
}

impl Window {
    fn new(disk: Disk, start: u64, len: u64) -> Self {
        Window {
            disk,
            start,
            len,
            pos: 0,
        }
    }
}

impl Read for Window {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let n = usize::try_from(self.len.saturating_sub(self.pos))
            .unwrap_or(usize::MAX)
            .min(buf.len());
        if n == 0 {
            return Ok(0);
        }
        let mut disk = self
            .disk
            .lock()
            .map_err(|_| io::Error::other("disk lock poisoned"))?;
        disk.seek(SeekFrom::Start(self.start + self.pos))?;
        let read = disk.read(&mut buf[..n])?;
        self.pos += read as u64;
        Ok(read)
    }
}

impl Seek for Window {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let pos = match to {
            SeekFrom::Start(n) => Some(n),
            SeekFrom::End(d) => self.len.checked_add_signed(d),
            SeekFrom::Current(d) => self.pos.checked_add_signed(d),
        };
        self.pos = pos.ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "bad seek"))?;
        Ok(self.pos)
    }
}

/// A disk image and the NTFS volumes found in it.
pub struct Image {
    /// The virtual disk's size in bytes.
    pub size: u64,
    pub volumes: Vec<Volume>,
    /// Partitions whose volume can't be read stay visible even when another volume opens:
    /// unreadable boot sectors, damaged NTFS volumes, BitLocker (including To Go), and ReFS.
    pub problems: Vec<String>,
}

impl Image {
    /// Open a VHDX file and every NTFS volume in it.
    ///
    /// # Errors
    /// When the file isn't a readable VHDX, or holds no NTFS volume.
    pub fn open(path: &Path) -> io::Result<Image> {
        let reader = vhdx::VhdxReader::open(path)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))?;
        let size = reader.virtual_disk_size();
        let sector = u64::from(reader.logical_sector_size());
        Image::from_disk(Box::new(reader), size, sector)
    }

    /// Every NTFS volume of a disk of `size` bytes with sectors of `sector_size` bytes (512 if
    /// smaller), whatever container holds it: its bytes are read from `disk`, which is never
    /// written to. The effective sector size must be a power of two from 512 through 4096.
    ///
    /// # Errors
    /// When the sector size is invalid, the disk can't be read, or it holds no readable NTFS
    /// volume. The error then names any BitLocker or ReFS volume found instead.
    pub fn from_disk(disk: Box<dyn DiskReader>, size: u64, sector_size: u64) -> io::Result<Image> {
        let sector = sector_size.max(512);
        if sector > 4096 || !sector.is_power_of_two() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "sector size must be 512, 1024, 2048, or 4096 bytes (values below 512 use 512)",
            ));
        }
        let disk: Disk = Arc::new(Mutex::new(disk));
        let mut volumes = Vec::new();
        let mut problems = Vec::new();
        let mut ntfs = 0;
        for partition in partitions(&disk, size, sector)? {
            match partition {
                Partition::Ntfs {
                    start,
                    len,
                    identity,
                } => {
                    ntfs += 1;
                    match Volume::open(disk.clone(), start, len, identity) {
                        Ok(volume) => {
                            // A raw NTFS volume can have no partition table to check.
                            if start == 0 && len == size {
                                let boot = volume.fs.boot();
                                if boot.total_sectors > size / u64::from(boot.bytes_per_sector) {
                                    problems.push(format!("volume {ntfs} at byte 0: NTFS declares {} sectors of {} bytes, but the image contains only {size} bytes",
                                        boot.total_sectors, boot.bytes_per_sector));
                                }
                            }
                            volumes.push(volume);
                        }
                        Err(e) => problems.push(format!("volume {ntfs} at byte {start}: {e}")),
                    }
                }
                Partition::Problem { start, why } => {
                    problems.push(format!("partition at byte {start}: {why}"));
                }
            }
        }
        if volumes.is_empty() {
            let why = if problems.is_empty() {
                "no NTFS volume found".to_string()
            } else {
                problems.join("; ")
            };
            return Err(io::Error::new(io::ErrorKind::InvalidData, why));
        }
        Ok(Image {
            size,
            volumes,
            problems,
        })
    }
}

/// A seekable, read-only NTFS file. Reads only the requested ranges; opening a file does
/// not extract it or allocate a buffer proportional to its size.
pub struct FileReader {
    image: Arc<Image>,
    volume: usize,
    record: u64,
    /// `None` for the unnamed `$DATA` stream.
    stream: Option<Stream>,
    size: u64,
    position: u64,
}

/// A named attribute stream of a record, read with [`Image::stream_reader`]. A file's content
/// is its unnamed `$DATA` stream, read with [`Image::file_reader`].
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Stream {
    /// A named `$DATA` stream, such as `$J` of `$Extend\$UsnJrnl` or `$SDS` of `$Secure`.
    Data(String),
    /// A named `$INDEX_ALLOCATION`, such as a directory's `$I30`: its INDX records as they are
    /// on disk, without the update sequence fixups applied. A small index that fits in the
    /// record's `$INDEX_ROOT` has none.
    IndexAllocation(String),
    /// Resident index root, including the on-disk index block size.
    IndexRoot(String),
    /// Allocation bitmap for a named NTFS index, one bit per index block.
    Bitmap(String),
}

impl Stream {
    /// The attribute type and name.
    fn attribute(&self) -> (u32, &str) {
        match self {
            Stream::Data(name) => (ATTR_DATA, name),
            Stream::IndexAllocation(name) => (ATTR_INDEX_ALLOCATION, name),
            Stream::IndexRoot(name) => (ATTR_INDEX_ROOT, name),
            Stream::Bitmap(name) => (ATTR_BITMAP, name),
        }
    }
}

/// As NTFS names it: `$DATA:$J`, `$INDEX_ALLOCATION:$I30`.
impl std::fmt::Display for Stream {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Stream::Data(name) => write!(f, "$DATA:{name}"),
            Stream::IndexAllocation(name) => write!(f, "$INDEX_ALLOCATION:{name}"),
            Stream::IndexRoot(name) => write!(f, "$INDEX_ROOT:{name}"),
            Stream::Bitmap(name) => write!(f, "$BITMAP:{name}"),
        }
    }
}

impl Image {
    /// Open a file in a volume for streaming reads, keeping the image alive for the reader.
    ///
    /// # Errors
    /// When the volume index or record is invalid, the record is a directory, or a
    /// reparse point cannot supply local file data.
    pub fn file_reader(self: &Arc<Self>, volume: usize, record: u64) -> io::Result<FileReader> {
        let selected = self.volumes.get(volume).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "volume index out of range")
        })?;
        let stat = selected.stat(record)?;
        if stat.directory {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "cannot read a directory as a file",
            ));
        }
        if stat.reparse_point {
            selected.check_reparse_data(record)?;
        }
        Ok(FileReader {
            image: self.clone(),
            volume,
            record,
            stream: None,
            size: stat.size,
            position: 0,
        })
    }

    /// Open a named stream of a record (a file's or a directory's) for streaming reads, keeping
    /// the image alive for the reader. `None` when the record has no such stream. The stream's
    /// name is matched case-insensitively, as NTFS does. The stream is put together from every
    /// record its `$ATTRIBUTE_LIST` names; sparse runs and the part past its initialized size
    /// read as zeros, and sparse runs without reading the disk.
    ///
    /// # Errors
    /// When the stream name is empty (`InvalidInput`), the volume index or record is invalid,
    /// the record isn't in use, or the stream's attributes can't be read or are incomplete.
    pub fn stream_reader(
        self: &Arc<Self>,
        volume: usize,
        record: u64,
        stream: &Stream,
    ) -> io::Result<Option<FileReader>> {
        if stream.attribute().1.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "a named stream needs a name",
            ));
        }
        let selected = self.volumes.get(volume).ok_or_else(|| {
            io::Error::new(io::ErrorKind::InvalidInput, "volume index out of range")
        })?;
        let bytes = selected.fs.read_record(record).map_err(other)?;
        if MftRecordHeader::parse(&bytes).map_err(other)?.flags & RECORD_IN_USE == 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "record not in use"));
        }
        let layout = selected.layout(record, Some(stream))?;
        if matches!(*layout, Layout::Empty) {
            return Ok(None);
        }
        Ok(Some(FileReader {
            image: self.clone(),
            volume,
            record,
            stream: Some(stream.clone()),
            size: layout.size(),
            position: 0,
        }))
    }
}

impl FileReader {
    /// The stream's length in bytes: a file's unnamed data stream, or the named stream opened.
    pub fn len(&self) -> u64 {
        self.size
    }
    pub fn is_empty(&self) -> bool {
        self.size == 0
    }
}

impl Read for FileReader {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let remaining = self.size.saturating_sub(self.position);
        let count = usize::try_from(remaining)
            .unwrap_or(usize::MAX)
            .min(buf.len());
        if count == 0 {
            return Ok(0);
        }
        let data = self.image.volumes[self.volume].read_stream(
            self.record,
            self.stream.as_ref(),
            self.position,
            count,
        )?;
        if data.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "NTFS stream ended before its declared length",
            ));
        }
        buf[..data.len()].copy_from_slice(&data);
        self.position += data.len() as u64;
        Ok(data.len())
    }
}

impl Seek for FileReader {
    fn seek(&mut self, to: SeekFrom) -> io::Result<u64> {
        let position = match to {
            SeekFrom::Start(pos) => Some(pos),
            SeekFrom::Current(delta) => self.position.checked_add_signed(delta),
            SeekFrom::End(delta) => self.size.checked_add_signed(delta),
        }
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid NTFS file seek"))?;
        self.position = position;
        Ok(position)
    }
}

/// A directory entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub name: String,
    pub record: u64,
    pub directory: bool,
}

/// What a file or directory's record says about it.
#[derive(Clone, Copy, Debug)]
pub struct Stat {
    pub directory: bool,
    /// The record has a reparse attribute or the standard-information reparse flag.
    pub reparse_point: bool,
    /// The size of a file's unnamed `$DATA` stream; 0 for a directory.
    pub size: u64,
    /// `$STANDARD_INFORMATION` times.
    pub created: Filetime,
    pub modified: Filetime,
    pub changed: Filetime,
    pub accessed: Filetime,
}

/// Where a stream's content is.
enum Layout {
    /// No such stream.
    Empty,
    /// In the record.
    Resident(Vec<u8>),
    /// In clusters: the runs in order (`None` for a sparse run), the stream's size, and how much
    /// of it is initialized (the rest reads as zeros).
    Runs {
        runs: Vec<Run>,
        size: u64,
        initialized: u64,
    },
    /// Compressed data is materialized only when read, never for getattr/stat. `name` is the
    /// stream's name as on disk (`None` for the unnamed stream).
    Compressed {
        name: Option<String>,
        size: u64,
        initialized: u64,
    },
    /// A file-provider WOF file and its local backing stream.
    Wof(crate::wof::Wof, reparse::Source),
    /// A reparse point without readable file data. Never follow it.
    Reparse(u64, ReparsePoint),
    /// A reparse point of another provider whose unnamed stream is completely stored on the
    /// volume, such as a downloaded OneDrive file. Reads return that stream as it is.
    Local(u32, Box<Layout>),
    /// Content that can't be read (EFS-encrypted, or compressed and too large), and its size.
    Unreadable(u64, &'static str),
}

impl Layout {
    fn size(&self) -> u64 {
        match self {
            Layout::Empty => 0,
            Layout::Resident(bytes) => bytes.len() as u64,
            Layout::Wof(wof, _) => wof.size,
            Layout::Local(_, data) => data.size(),
            Layout::Reparse(size, _)
            | Layout::Runs { size, .. }
            | Layout::Compressed { size, .. }
            | Layout::Unreadable(size, _) => *size,
        }
    }
}

/// A stream of a record: `None` for its unnamed `$DATA` stream. Caches are keyed by it, so a named
/// stream never stands in for the unnamed stream of the same record.
type StreamKey = (u64, Option<Stream>);

#[derive(Default)]
struct CompressedCache {
    files: HashMap<StreamKey, Arc<Vec<u8>>>,
    bytes: u64,
}

/// One NTFS volume of an image.
pub struct Volume {
    /// Identity for matching Windows MountedDevices. Unknown for an unpartitioned volume
    /// or if the table does not supply a unique, trustworthy identifier.
    pub partition_id: Option<PartitionId>,
    /// Where it starts on the disk, in bytes.
    pub start: u64,
    /// Its length in bytes.
    pub len: u64,
    fs: NtfsFs<Window>,
    /// For reading file content (the file system keeps its own reader for records).
    data: Mutex<Window>,
    cluster_size: u64,
    layouts: Mutex<HashMap<StreamKey, Arc<Layout>>>,
    directories: Mutex<HashMap<u64, Arc<Vec<Entry>>>>,
    compressed: Mutex<CompressedCache>,
}

impl Volume {
    /// Logical sector size recorded in the NTFS boot sector.
    pub fn bytes_per_sector(&self) -> u16 {
        self.fs.boot().bytes_per_sector
    }

    fn open(
        disk: Disk,
        start: u64,
        len: u64,
        partition_id: Option<PartitionId>,
    ) -> io::Result<Volume> {
        let fs = NtfsFs::open(Window::new(disk.clone(), start, len)).map_err(other)?;
        let cluster_size = fs.boot().cluster_size();
        Ok(Volume {
            partition_id,
            start,
            len,
            fs,
            data: Mutex::new(Window::new(disk, start, len)),
            cluster_size,
            layouts: Mutex::new(HashMap::new()),
            directories: Mutex::new(HashMap::new()),
            compressed: Mutex::new(CompressedCache::default()),
        })
    }

    /// The entries of directory `record`: long names only (not the DOS 8.3 aliases), without `.`.
    ///
    /// # Errors
    /// When the record can't be read, isn't a directory, or its index can't be read whole.
    pub fn list(&self, record: u64) -> io::Result<Arc<Vec<Entry>>> {
        if let Some(entries) = lock(&self.directories)?.get(&record) {
            return Ok(entries.clone());
        }
        let mut entries: Vec<Entry> = self
            .index_entries(record)?
            .into_iter()
            .filter_map(|entry| {
                let name = entry.file_name?;
                (name.namespace != NAMESPACE_DOS && name.name != "." && !name.name.is_empty())
                    .then_some(Entry {
                        directory: name.flags & NAME_DIRECTORY != 0,
                        record: entry.file_reference.record_number,
                        name: name.name,
                    })
            })
            .collect();
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        entries.dedup_by(|a, b| a.name == b.name);
        let entries = Arc::new(entries);
        lock(&self.directories)?.insert(record, entries.clone());
        Ok(entries)
    }

    /// The entries of directory `record`'s file-name index: those of its `$INDEX_ROOT` and, when
    /// the root says the index is larger, those of the INDX blocks marked allocated in its matching `$BITMAP`.
    ///
    /// The `$INDEX_ALLOCATION` of a large or often changed directory can be in other MFT records
    /// than its base record (extension records its `$ATTRIBUTE_LIST` names), in one or more pieces:
    /// they are put together in VCN order. ntfs-core's `NtfsFs::directory_entries` reads only the
    /// base record, so such a directory listed only its root's few entries (Juntei #160). An index
    /// that can't be read whole is an error, not a shorter listing.
    fn index_entries(&self, record: u64) -> io::Result<Vec<IndexEntry>> {
        let records = self.records(record)?;
        let mut roots = Vec::new();
        let mut pieces = Vec::new();
        for (at, bytes) in records.iter().enumerate() {
            let header = MftRecordHeader::parse(bytes).map_err(other)?;
            let attributes =
                ntfs_core::parse_attributes(bytes, usize::from(header.first_attribute_offset))
                    .map_err(other)?;
            for attribute in attributes {
                match attribute.type_code {
                    ATTR_INDEX_ROOT => roots.push((at, attribute)),
                    ATTR_INDEX_ALLOCATION => pieces.push((at, attribute)),
                    _ => {}
                }
            }
        }
        // the file-name index ($I30), or a metadata file's index when the record has no other
        let Some((at, root)) = roots
            .iter()
            .find(|(_, a)| a.name.as_deref() == Some(DIRECTORY_INDEX))
            .or_else(|| roots.first())
        else {
            return Err(io::Error::other(format!(
                "record {record} is not a directory: it has no $INDEX_ROOT"
            )));
        };
        let content = root
            .resident_content(&records[*at])
            .ok_or_else(|| io::Error::other("$INDEX_ROOT content out of bounds"))?;
        let index = IndexRoot::parse(content).map_err(other)?;
        let mut entries: Vec<IndexEntry> = index
            .entries
            .into_iter()
            .filter(|e| e.file_name.is_some())
            .collect();
        if !index.is_large {
            return Ok(entries);
        }
        let pieces: Vec<(usize, &Attribute)> = pieces
            .iter()
            .filter(|(_, a)| a.name == root.name)
            .map(|(at, a)| (*at, a))
            .collect();
        if pieces.is_empty() {
            return Err(io::Error::other(format!(
                "the index of directory record {record} has no $INDEX_ALLOCATION"
            )));
        }
        let (runs, first) = assemble(
            &records,
            pieces,
            &format!("the $INDEX_ALLOCATION of directory record {record}"),
        )?;
        let size = match first.body {
            AttributeBody::NonResident { real_size, .. } => real_size,
            AttributeBody::Resident { .. } => 0,
        };
        if size > MAX_INDEX_ALLOCATION {
            return Err(io::Error::other(format!(
                "the $INDEX_ALLOCATION of directory record {record} is too large to read ({size} bytes)"
            )));
        }
        let mut data = vec![0; usize::try_from(size).map_err(other)?];
        read_runs(
            &mut *lock(&self.data)?,
            &runs,
            self.cluster_size,
            0,
            &mut data,
        )?;
        let name = root
            .name
            .as_deref()
            .ok_or_else(|| io::Error::other("unnamed directory index"))?;
        let (block_size, bitmap) = self.index_bitmap(record, name, size, content)?;
        let block = block_size as usize;
        for (number, buffer) in data.chunks_exact_mut(block).enumerate() {
            if bitmap[number / 8] & (1 << (number % 8)) != 0 {
                if !buffer.starts_with(b"INDX") {
                    return Err(io::Error::other(format!(
                        "allocated index block {number} of record {record} has no INDX signature"
                    )));
                }
                let found = ntfs_core::parse_index_buffer(buffer, block, ntfs_core::FIXUP_STRIDE)
                    .map_err(other)?;
                entries.extend(found.into_iter().filter(|e| e.file_name.is_some()));
            }
        }
        Ok(entries)
    }

    /// Read the index block size and allocation bits for a named index allocation.
    /// Bit zero (least significant) describes the first physical block in the stream.
    ///
    /// # Errors
    /// If its root or bitmap is missing, truncated, or inconsistent with the stream length.
    pub fn index_allocation_bitmap(
        &self,
        record: u64,
        name: &str,
        size: u64,
    ) -> io::Result<(u32, Vec<u8>)> {
        let root = self.read_stream(record, Some(&Stream::IndexRoot(name.into())), 0, 12)?;
        self.index_bitmap(record, name, size, &root)
    }

    fn index_bitmap(
        &self,
        record: u64,
        name: &str,
        size: u64,
        root: &[u8],
    ) -> io::Result<(u32, Vec<u8>)> {
        let bytes = root
            .get(8..12)
            .ok_or_else(|| io::Error::other("missing index block size"))?;
        let block = u32::from_le_bytes(bytes.try_into().map_err(other)?);
        if block < 512 || !block.is_power_of_two() || !size.is_multiple_of(u64::from(block)) {
            return Err(io::Error::other(format!(
                "invalid block size {block} for index of {size} bytes"
            )));
        }
        let needed = (size / u64::from(block)).div_ceil(8);
        // Bound allocations even if a damaged index advertises an enormous logical length.
        if needed > 8 * 1024 * 1024 {
            return Err(io::Error::other("index bitmap exceeds the supported size"));
        }
        let bitmap = self.read_stream(
            record,
            Some(&Stream::Bitmap(name.into())),
            0,
            needed as usize,
        )?;
        if bitmap.len() as u64 != needed {
            return Err(io::Error::other(format!(
                "missing or incomplete $BITMAP:{name} for record {record}"
            )));
        }
        Ok((block, bitmap))
    }

    /// The entry of directory `record` named `name` exactly.
    ///
    /// # Errors
    /// As [`Volume::list`].
    pub fn lookup(&self, record: u64, name: &str) -> io::Result<Option<Entry>> {
        let entries = self.list(record)?;
        Ok(entries
            .binary_search_by(|e| e.name.as_str().cmp(name))
            .ok()
            .map(|at| entries[at].clone()))
    }

    /// What record `record` says about its file or directory.
    ///
    /// # Errors
    /// When the record can't be read or isn't in use.
    pub fn stat(&self, record: u64) -> io::Result<Stat> {
        let bytes = self.fs.read_record(record).map_err(other)?;
        let header = MftRecordHeader::parse(&bytes).map_err(other)?;
        if header.flags & RECORD_IN_USE == 0 {
            return Err(io::Error::new(io::ErrorKind::NotFound, "record not in use"));
        }
        let directory = header.flags & RECORD_DIRECTORY != 0;
        let attributes =
            ntfs_core::parse_attributes(&bytes, usize::from(header.first_attribute_offset))
                .map_err(other)?;
        let times = attributes
            .iter()
            .find(|a| a.type_code == ATTR_STANDARD_INFORMATION)
            .and_then(|a| a.resident_content(&bytes))
            .and_then(|content| StandardInformation::parse(content).ok());
        let zero = Filetime(0);
        let layout = if directory {
            None
        } else {
            Some(self.layout(record, None)?)
        };
        Ok(Stat {
            directory,
            reparse_point: matches!(
                layout.as_deref(),
                Some(Layout::Wof(..) | Layout::Reparse(..) | Layout::Local(..))
            ) || attributes.iter().any(|a| a.type_code == ATTR_REPARSE_POINT)
                || times
                    .as_ref()
                    .is_some_and(|info| info.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0),
            size: layout.map_or(0, |l| l.size()),
            created: times.as_ref().map_or(zero, |t| t.created),
            modified: times.as_ref().map_or(zero, |t| t.modified),
            changed: times.as_ref().map_or(zero, |t| t.mft_modified),
            accessed: times.as_ref().map_or(zero, |t| t.accessed),
        })
    }

    // Reject metadata-only entries even when callers never read a zero-size file.
    pub(crate) fn check_reparse_data(&self, record: u64) -> io::Result<()> {
        match &*self.layout(record, None)? {
            Layout::Wof(..) | Layout::Local(..) => Ok(()),
            _ => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "reparse point has no readable file data",
            )),
        }
    }

    /// Up to `len` bytes of file `record`'s content from `offset`; fewer at its end.
    ///
    /// # Errors
    /// When the content can't be read.
    pub fn read(&self, record: u64, offset: u64, len: usize) -> io::Result<Vec<u8>> {
        self.read_stream(record, None, offset, len)
    }

    /// [`Volume::read`] of a record's `stream`, or of its unnamed `$DATA` stream for `None`.
    fn read_stream(
        &self,
        record: u64,
        stream: Option<&Stream>,
        offset: u64,
        len: usize,
    ) -> io::Result<Vec<u8>> {
        let cached = self.layout(record, stream)?;
        let layout = match &*cached {
            Layout::Local(_, data) => data.as_ref(),
            layout => layout,
        };
        let size = layout.size();
        let end = offset.saturating_add(len as u64).min(size);
        if offset >= end && !matches!(layout, Layout::Reparse(..)) {
            return Ok(Vec::new());
        }
        let (from, to) = (offset as usize, end as usize);
        match layout {
            Layout::Empty => Ok(Vec::new()),
            Layout::Resident(bytes) => Ok(bytes[from..to].to_vec()),
            Layout::Wof(wof, data) => wof.read(offset, end, |at, len| data.read(self, at, len)),
            Layout::Reparse(..) | Layout::Local(..) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "reparse point has no readable file data",
            )),
            Layout::Compressed {
                name,
                size,
                initialized,
            } => {
                // Allocated, uninitialized LZNT1 units may contain no valid
                // compressed stream. NTFS defines these bytes as logical zeroes.
                if offset >= *initialized {
                    return Ok(vec![0; (end - offset) as usize]);
                }
                let bytes =
                    self.compressed_content(record, stream, name.as_deref(), *size, *initialized)?;
                Ok(bytes[from..to].to_vec())
            }
            Layout::Unreadable(_, why) => Err(io::Error::other(*why)),
            Layout::Runs {
                runs, initialized, ..
            } => {
                let mut out = vec![0u8; (end - offset) as usize];
                let mut data = lock(&self.data)?;
                read_runs(&mut *data, runs, self.cluster_size, offset, &mut out)?;
                // past the initialized size the stream reads as zeros, whatever its clusters hold
                if *initialized < end {
                    let zero_from = (initialized.saturating_sub(offset) as usize).min(out.len());
                    out[zero_from..].fill(0);
                }
                Ok(out)
            }
        }
    }

    fn compressed_content(
        &self,
        record: u64,
        stream: Option<&Stream>,
        name: Option<&str>,
        size: u64,
        initialized: u64,
    ) -> io::Result<Arc<Vec<u8>>> {
        let key = (record, stream.cloned());
        let mut cache = lock(&self.compressed)?;
        if let Some(bytes) = cache.files.get(&key) {
            return Ok(bytes.clone());
        }
        if cache.files.len() >= LAYOUT_CACHE
            || cache.bytes.saturating_add(size) > COMPRESSED_CACHE_BYTES
        {
            cache.files.clear();
            cache.bytes = 0;
        }
        // Serialize materialization: concurrent reads of one large file must not each
        // allocate a separate decompressed copy.
        let mut bytes = self
            .fs
            .read_data_by_record(record, name, size)
            .map_err(other)?;
        if bytes.len() as u64 != size {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "compressed stream is shorter than its size",
            ));
        }
        bytes[initialized.min(size) as usize..].fill(0);
        let bytes = Arc::new(bytes);
        cache.bytes += size;
        cache.files.insert(key, bytes.clone());
        Ok(bytes)
    }

    /// Where `stream` of record `record` (its unnamed `$DATA` stream for `None`) is, from its
    /// records (an attribute list's included).
    fn layout(&self, record: u64, stream: Option<&Stream>) -> io::Result<Arc<Layout>> {
        let key = (record, stream.cloned());
        if let Some(layout) = lock(&self.layouts)?.get(&key) {
            return Ok(layout.clone());
        }
        let layout = Arc::new(self.read_layout(record, stream)?);
        let mut layouts = lock(&self.layouts)?;
        if layouts.len() >= LAYOUT_CACHE {
            layouts.clear();
        }
        layouts.insert(key, layout.clone());
        Ok(layout)
    }

    fn read_layout(&self, record: u64, stream: Option<&Stream>) -> io::Result<Layout> {
        let (records, has_reparse) = self.records_with_reparse_hint(record)?;
        if stream.is_none() && has_reparse {
            return self.reparse_layout(record, &records);
        }
        self.data_layout(record, stream, &records)
    }

    /// Where a stream's content is, without looking at the record's reparse point.
    fn data_layout(
        &self,
        record: u64,
        stream: Option<&Stream>,
        records: &[Vec<u8>],
    ) -> io::Result<Layout> {
        let (type_code, name) = stream.map_or((ATTR_DATA, None), |s| {
            let (type_code, name) = s.attribute();
            (type_code, Some(name))
        });
        // the first piece: resident, or non-resident from VCN 0
        let starts = |a: &Attribute| match a.body {
            AttributeBody::Resident { .. } => true,
            AttributeBody::NonResident { start_vcn, .. } => start_vcn == 0,
        };
        // the pieces of the stream, in record order: every piece of a named stream; the unnamed
        // stream's runs are read by ntfs_core, so its records are parsed only up to the one
        // holding its first piece
        let mut pieces = Vec::new();
        for (at, bytes) in records.iter().enumerate() {
            let header = MftRecordHeader::parse(bytes).map_err(other)?;
            let attributes =
                ntfs_core::parse_attributes(bytes, usize::from(header.first_attribute_offset))
                    .map_err(other)?;
            pieces.extend(
                attributes
                    .into_iter()
                    .filter(|a| {
                        a.type_code == type_code
                            && match (a.name.as_deref(), name) {
                                (None, None) => true,
                                (Some(a), Some(b)) => same_name(a, b),
                                _ => false,
                            }
                    })
                    .map(|a| (at, a)),
            );
            if stream.is_none() && pieces.iter().any(|(_, a)| starts(a)) {
                break;
            }
        }
        // A folder may legitimately have no $DATA stream at all.
        // A continuation cannot tell us the file size without its first extent.
        if pieces.is_empty() {
            return Ok(Layout::Empty);
        }
        let Some((at, attribute)) = pieces.iter().find(|(_, a)| starts(a)) else {
            let name = stream.map_or_else(|| "$DATA".to_owned(), ToString::to_string);
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("the {name} of record {record} is incomplete: it has no piece from VCN 0"),
            ));
        };
        let bytes = &records[*at];
        Ok(match attribute.body {
            AttributeBody::Resident { .. } => Layout::Resident(
                attribute
                    .resident_content(bytes)
                    .ok_or_else(|| io::Error::other("resident content out of bounds"))?
                    .to_vec(),
            ),
            AttributeBody::NonResident {
                real_size,
                initialized_size,
                ..
            } => {
                if attribute.flags & ATTR_ENCRYPTED != 0 {
                    Layout::Unreadable(real_size, "EFS-encrypted content")
                } else if attribute.is_compressed() {
                    if matches!(stream, Some(s) if !matches!(s, Stream::Data(_))) {
                        Layout::Unreadable(real_size, "compressed index attribute")
                    } else if initialized_size != 0 && real_size > MAX_DECOMPRESSED {
                        Layout::Unreadable(real_size, "compressed content too large to read")
                    } else {
                        Layout::Compressed {
                            name: attribute.name.clone(),
                            size: real_size,
                            initialized: initialized_size.min(real_size),
                        }
                    }
                } else {
                    let runs = match stream {
                        None => self.fs.runs_by_record(record, None).map_err(other)?,
                        Some(stream) => {
                            let pieces = pieces.iter().map(|(at, a)| (*at, a)).collect();
                            let what = format!("the {stream} of record {record}");
                            assemble(records, pieces, &what)?.0
                        }
                    };
                    Layout::Runs {
                        runs,
                        size: real_size,
                        initialized: initialized_size.min(real_size),
                    }
                }
            }
        })
    }

    /// Record `record` and, when it has an attribute list, the other records it names.
    fn records(&self, record: u64) -> io::Result<Vec<Vec<u8>>> {
        Ok(self.records_with_reparse_hint(record)?.0)
    }

    fn records_with_reparse_hint(&self, record: u64) -> io::Result<(Vec<Vec<u8>>, bool)> {
        let base = self.fs.read_record(record).map_err(other)?;
        let header = MftRecordHeader::parse(&base).map_err(other)?;
        let attributes =
            ntfs_core::parse_attributes(&base, usize::from(header.first_attribute_offset))
                .map_err(other)?;
        let mut reparse = attributes.iter().any(|a| {
            a.type_code == ATTR_REPARSE_POINT
                || (a.type_code == ATTR_STANDARD_INFORMATION
                    && a.resident_content(&base)
                        .and_then(|b| StandardInformation::parse(b).ok())
                        .is_some_and(|si| si.file_attributes & FILE_ATTRIBUTE_REPARSE_POINT != 0))
        });
        let mut records = Vec::new();
        if let Some(list) = attributes
            .iter()
            .find(|a| a.type_code == ATTR_ATTRIBUTE_LIST)
        {
            let content = {
                let mut data = lock(&self.data)?;
                ntfs_core::read_attribute_value(&mut *data, &base, list, self.cluster_size)
                    .map_err(other)?
            };
            let mut seen = std::collections::BTreeSet::from([record]);
            for entry in ntfs_core::parse_attribute_list(&content).map_err(other)? {
                reparse |= entry.type_code == ATTR_REPARSE_POINT;
                let number = entry.base_reference.record_number;
                if seen.insert(number) {
                    records.push(self.fs.read_record(number).map_err(other)?);
                }
            }
        }
        records.insert(0, base);
        Ok((records, reparse))
    }
}

/// Whether two attribute names are the same name: NTFS compares them case-insensitively.
fn same_name(a: &str, b: &str) -> bool {
    a.chars()
        .flat_map(char::to_uppercase)
        .eq(b.chars().flat_map(char::to_uppercase))
}

/// The runs of a non-resident attribute stored in `pieces` (each in `records[at]`: the base
/// record, or an extension record its `$ATTRIBUTE_LIST` names), put together in VCN order, and
/// its first piece, which holds its sizes. `what` names the attribute in errors. A resident
/// piece, or VCNs the pieces leave out, are errors.
fn assemble<'a>(
    records: &[Vec<u8>],
    pieces: Vec<(usize, &'a Attribute)>,
    what: &str,
) -> io::Result<(Vec<Run>, &'a Attribute)> {
    let mut pieces: Vec<(u64, u64, usize, &Attribute)> = pieces
        .into_iter()
        .map(|(at, a)| match a.body {
            AttributeBody::NonResident {
                start_vcn,
                last_vcn,
                ..
            } => Ok((start_vcn, last_vcn, at, a)),
            AttributeBody::Resident { .. } => Err(io::Error::other(format!("{what} is resident"))),
        })
        .collect::<io::Result<_>>()?;
    pieces.sort_by_key(|(start, ..)| *start);
    let Some(&(_, _, _, first)) = pieces.first() else {
        return Err(io::Error::other(format!("{what} has no pieces")));
    };
    // an attribute without clusters is one piece whose last VCN is -1
    if let [(0, u64::MAX, ..)] = pieces[..] {
        return Ok((Vec::new(), first));
    }
    let mut runs = Vec::new();
    let mut next = 0u64;
    for &(start, last, at, attribute) in &pieces {
        if start != next || last < start {
            return Err(io::Error::other(format!(
                "{what} is incomplete: a piece covers VCNs {start}-{last}, the next should start at {next}"
            )));
        }
        runs.extend(ntfs_core::data::attribute_runlist(&records[at], attribute).map_err(other)?);
        next = last
            .checked_add(1)
            .ok_or_else(|| io::Error::other("VCN overflows"))?;
    }
    Ok((runs, first))
}

/// Fill `out` with the stream bytes from `offset`, mapped through `runs`; sparse runs are zeros.
fn read_runs<R: Read + Seek>(
    volume: &mut R,
    runs: &[Run],
    cluster_size: u64,
    offset: u64,
    out: &mut [u8],
) -> io::Result<()> {
    let end = offset + out.len() as u64;
    let mut run_start = 0u64;
    for run in runs {
        let run_len = run
            .length
            .checked_mul(cluster_size)
            .ok_or_else(|| io::Error::other("run length overflows"))?;
        let run_end = run_start.saturating_add(run_len);
        let from = offset.max(run_start);
        let to = end.min(run_end);
        if from < to {
            let target = &mut out[(from - offset) as usize..(to - offset) as usize];
            match run.lcn {
                Some(lcn) => {
                    let at = lcn
                        .checked_mul(cluster_size)
                        .and_then(|b| b.checked_add(from - run_start))
                        .ok_or_else(|| io::Error::other("cluster offset overflows"))?;
                    volume.seek(SeekFrom::Start(at))?;
                    volume.read_exact(target)?;
                }
                None => target.fill(0),
            }
        }
        if run_end >= end {
            return Ok(());
        }
        run_start = run_end;
    }
    // the runs end before the stream does: the rest is missing
    Err(io::Error::new(
        io::ErrorKind::UnexpectedEof,
        "the stream's runs end before its size",
    ))
}

/// A Windows partition identifier in disk byte order. A GPT ID is the unique partition
/// GUID (bytes 16..32 of the entry), distinct from the type GUID and volume name.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum PartitionId {
    /// Disk signature and absolute starting byte offset, including for logical partitions.
    Mbr { signature: u32, offset: u64 },
    /// The raw 16 bytes of the unique partition GUID.
    Gpt([u8; 16]),
}

#[derive(Debug, PartialEq, Eq)]
struct Candidate {
    start: u64,
    len: u64,
    identity: Option<PartitionId>,
}

impl Candidate {
    fn mbr(signature: u32, start: u64, len: u64) -> Self {
        Self {
            start,
            len,
            identity: (signature != 0 && start != 0).then_some(PartitionId::Mbr {
                signature,
                offset: start,
            }),
        }
    }
}

/// A partition that holds a Windows volume, by the file system its boot sector names.
#[derive(Debug, PartialEq, Eq)]
enum Partition {
    /// An NTFS volume of `len` bytes from byte `start`.
    Ntfs {
        start: u64,
        len: u64,
        identity: Option<PartitionId>,
    },
    /// A partition that could not be identified or opened.
    Problem { start: u64, why: String },
}

/// Read only the first 512 bytes, even on disks with larger logical sectors.
fn read_boot_sector<R: Read + Seek>(reader: &mut R, start: u64) -> io::Result<[u8; 512]> {
    let mut boot = [0; 512];
    reader.seek(SeekFrom::Start(start))?;
    reader.read_exact(&mut boot)?;
    Ok(boot)
}

fn classify(
    boot: &[u8; 512],
    start: u64,
    len: u64,
    identity: Option<PartitionId>,
) -> Option<Partition> {
    // BitLocker To Go uses a FAT discovery volume. The identifier at byte 424 is
    // 4967d63b-2e29-4ad8-8399-f6a339e3d001 in Windows GUID byte order.
    const TO_GO_ID: [u8; 16] = [
        0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0,
        0x01,
    ];
    let why = match &boot[3..11] {
        b"NTFS    " => {
            return Some(Partition::Ntfs {
                start,
                len,
                identity,
            });
        }
        b"-FVE-FS-" => "BitLocker-encrypted volume, which can't be read without decrypting it",
        b"MSWIN4.1" if boot[424..440] == TO_GO_ID => {
            "BitLocker To Go volume, which can't be read without decrypting it"
        }
        b"ReFS\0\0\0\0" => "ReFS volume, which this reader doesn't support",
        _ => return None,
    };
    Some(Partition::Problem {
        start,
        why: why.into(),
    })
}

/// The Windows volumes of a disk, in disk order: the partitions of its MBR (extended partitions
/// included) or GPT whose boot sector names NTFS, BitLocker or ReFS, or the whole disk when it
/// is one volume.
fn partitions(disk: &Disk, size: u64, sector: u64) -> io::Result<Vec<Partition>> {
    let mut reader = Window::new(disk.clone(), 0, size);
    let first = read_boot_sector(&mut reader, 0).map_err(|e| {
        io::Error::new(
            e.kind(),
            format!("could not read boot sector at byte 0: {e}"),
        )
    })?;
    // A volume without a partition table. Its boot sector also ends in 55 AA, so it must not
    // be read as an MBR.
    if let Some(volume) = classify(&first, 0, size, None) {
        return Ok(vec![volume]);
    }
    let mut found = Vec::new();
    let mut candidates = Vec::new();
    if first.get(510..512) == Some(&[0x55, 0xAA]) {
        let signature = u32::from_le_bytes([first[440], first[441], first[442], first[443]]);
        let entries = mbr_entries(&first);
        if entries.iter().any(|e| e.0 == 0xEE) {
            candidates.extend(gpt_partitions(&mut reader, sector, &mut found)?);
        } else {
            for &(kind, lba, sectors) in &entries {
                if matches!(kind, 0x05 | 0x0F | 0x85) {
                    candidates.extend(
                        extended_partitions(&mut reader, lba, sector, &mut found)?
                            .into_iter()
                            .map(|(start, len)| Candidate::mbr(signature, start, len)),
                    );
                } else if kind != 0 {
                    let start = sector_bytes(lba, sector)?;
                    let len = sector_bytes(sectors, sector)?;
                    candidates.push(Candidate::mbr(signature, start, len));
                }
            }
        }
    }
    // A duplicate ID or offset is ambiguous even if one of those entries is unreadable,
    // encrypted or non-NTFS. Count them before filtering by filesystem.
    let mut counts = HashMap::new();
    let mut offsets = HashMap::new();
    for candidate in &candidates {
        *counts.entry(candidate.identity).or_insert(0usize) += 1;
        *offsets.entry(candidate.start).or_insert(0usize) += 1;
    }
    for Candidate {
        start,
        len: declared,
        identity,
    } in candidates
    {
        let identity = identity.filter(|_| counts[&identity] == 1 && offsets[&start] == 1);
        if declared == 0 {
            continue;
        }
        let available = declared.min(size.saturating_sub(start));
        if available < declared {
            found.push(Partition::Problem {
                start,
                why: format!("partition table declares {declared} bytes, but only {available} bytes are present in the image"),
            });
            if available < 512 {
                continue;
            }
        }
        match read_boot_sector(&mut reader, start) {
            Ok(boot) => found.extend(classify(&boot, start, available, identity)),
            Err(e) => found.push(Partition::Problem {
                start,
                why: format!("could not read boot sector: {e}"),
            }),
        }
    }
    Ok(found)
}

/// The four primary entries of an MBR: (type, first LBA, sectors).
fn mbr_entries(mbr: &[u8]) -> Vec<(u8, u64, u64)> {
    (0..4)
        .map(|i| {
            let e = &mbr[446 + 16 * i..446 + 16 * (i + 1)];
            (
                e[4],
                u64::from(u32::from_le_bytes([e[8], e[9], e[10], e[11]])),
                u64::from(u32::from_le_bytes([e[12], e[13], e[14], e[15]])),
            )
        })
        .collect()
}

fn sector_bytes(sectors: u64, sector: u64) -> io::Result<u64> {
    sectors
        .checked_mul(sector)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "partition byte range overflows"))
}

/// The logical partitions of the extended partition at LBA `base`, following its chain of EBRs
/// (at most 128).
fn extended_partitions<R: Read + Seek>(
    reader: &mut R,
    base: u64,
    sector: u64,
    problems: &mut Vec<Partition>,
) -> io::Result<Vec<(u64, u64)>> {
    let mut out = Vec::new();
    let mut ebr = base;
    let mut visited = HashSet::new();
    for _ in 0..128 {
        if !visited.insert(ebr) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "cyclic extended partition chain",
            ));
        }
        let offset = sector_bytes(ebr, sector)?;
        let bytes = match read_at(reader, offset, 512) {
            Ok(bytes) => bytes,
            Err(e) => {
                problems.push(Partition::Problem {
                    start: offset,
                    why: format!("cannot read extended partition table: {e}"),
                });
                return Ok(out);
            }
        };
        if bytes.get(510..512) != Some(&[0x55, 0xAA]) {
            return Ok(out);
        }
        let entries = mbr_entries(&bytes);
        let (kind, lba, sectors) = entries[0];
        if kind != 0 {
            let start = ebr.checked_add(lba).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "partition LBA overflows")
            })?;
            out.push((sector_bytes(start, sector)?, sector_bytes(sectors, sector)?));
        }
        let (next_kind, next_lba, _) = entries[1];
        if next_kind == 0 || next_lba == 0 {
            return Ok(out);
        }
        ebr = base.checked_add(next_lba).ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "extended partition LBA overflows",
            )
        })?;
    }
    Err(io::Error::new(
        io::ErrorKind::InvalidData,
        "extended partition chain exceeds 128 entries",
    ))
}

/// Keep readable evidence even if the GPT is damaged. Trust the partition GUIDs only
/// if both the primary header and the complete entry array pass their CRCs.
fn gpt_partitions<R: Read + Seek>(
    reader: &mut R,
    sector: u64,
    problems: &mut Vec<Partition>,
) -> io::Result<Vec<Candidate>> {
    let mut header = read_at(reader, sector, 92)?;
    if header.get(..8) != Some(b"EFI PART") {
        return Ok(Vec::new());
    }
    let u64_at = |at: usize| u64::from_le_bytes(header[at..at + 8].try_into().unwrap_or_default());
    let u32_at = |at: usize| u32::from_le_bytes(header[at..at + 4].try_into().unwrap_or_default());
    let (table, count, entry_size) = (u64_at(72), u32_at(80).min(1024), u64::from(u32_at(84)));
    if !(128..=4096).contains(&entry_size) {
        return Ok(Vec::new());
    }
    let expected_crc = u32_at(88);
    let expected_header = u32_at(16);
    let mut trusted = u32_at(12) == 92 && u64_at(24) == 1 && table >= 2 && count == u32_at(80);
    header[16..20].fill(0);
    trusted &= crc32fast::hash(&header) == expected_header;
    let mut crc = crc32fast::Hasher::new();
    let table_offset = table
        .checked_mul(sector)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "GPT table offset overflows"))?;
    let mut out = Vec::new();
    for i in 0..u64::from(count) {
        let offset = i
            .checked_mul(entry_size)
            .and_then(|n| table_offset.checked_add(n))
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "GPT entry offset overflows")
            })?;
        let entry = match read_at(reader, offset, entry_size as usize) {
            Ok(entry) => entry,
            Err(e) => {
                problems.push(Partition::Problem {
                    start: offset,
                    why: format!("cannot read GPT entry {i}: {e}"),
                });
                trusted = false;
                break;
            }
        };
        crc.update(&entry);
        if entry[..16].iter().all(|&b| b == 0) {
            continue;
        }
        let first = u64::from_le_bytes(entry[32..40].try_into().unwrap_or_default());
        let last = u64::from_le_bytes(entry[40..48].try_into().unwrap_or_default());
        if last >= first {
            let start = first.checked_mul(sector).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "GPT partition offset overflows")
            })?;
            let len = (last - first)
                .checked_add(1)
                .and_then(|n| n.checked_mul(sector))
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, "GPT partition length overflows")
                })?;
            let mut guid = [0u8; 16];
            guid.copy_from_slice(&entry[16..32]);
            let identity = (guid != [0; 16] && first != 0).then_some(PartitionId::Gpt(guid));
            out.push(Candidate {
                start,
                len,
                identity,
            });
        } else {
            trusted = false;
        }
    }
    if !trusted || crc.finalize() != expected_crc {
        for candidate in &mut out {
            candidate.identity = None;
        }
    }
    Ok(out)
}

fn read_at<R: Read + Seek>(reader: &mut R, at: u64, len: usize) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    reader.seek(SeekFrom::Start(at))?;
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

fn other(e: impl std::fmt::Display) -> io::Error {
    io::Error::other(e.to_string())
}

fn lock<T>(mutex: &Mutex<T>) -> io::Result<std::sync::MutexGuard<'_, T>> {
    mutex.lock().map_err(|_| io::Error::other("lock poisoned"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runs_map_offsets_to_clusters_and_sparse_runs_to_zeros() {
        // a 4-cluster volume of 4-byte clusters: cluster n holds bytes n*4 .. n*4+4
        let volume: Vec<u8> = (0u8..16).collect();
        let runs = [
            Run {
                length: 1,
                lcn: Some(2),
            },
            Run {
                length: 1,
                lcn: None,
            },
            Run {
                length: 2,
                lcn: Some(0),
            },
        ];
        let mut out = vec![0xFFu8; 16];
        read_runs(&mut io::Cursor::new(&volume), &runs, 4, 0, &mut out).unwrap();
        assert_eq!(out, [8, 9, 10, 11, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7]);
        let mut out = vec![0u8; 6];
        read_runs(&mut io::Cursor::new(&volume), &runs, 4, 2, &mut out).unwrap();
        assert_eq!(out, [10, 11, 0, 0, 0, 0]);
        // past the last run
        let mut out = vec![0u8; 4];
        assert!(read_runs(&mut io::Cursor::new(&volume), &runs, 4, 14, &mut out).is_err());
    }

    /// The sample VHDX, decompressed into a new directory.
    fn sample() -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.vhdx");
        let gz = std::fs::File::open(
            Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/sample.vhdx.gz"),
        )
        .unwrap();
        let mut out = std::fs::File::create(&path).unwrap();
        io::copy(&mut flate2::read::GzDecoder::new(gz), &mut out).unwrap();
        (dir, path)
    }

    /// Change logical bytes in a private copy of the bundled fixture. Its BAT is at 3 MiB
    /// and its fully present payload blocks are 1 MiB (see make_sample.py).
    fn patch_sample(path: &Path, offset: u64, replacement: &[u8]) {
        use std::io::Write;
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(path)
            .unwrap();
        let block = offset / (1 << 20);
        file.seek(SeekFrom::Start((3 << 20) + block * 8)).unwrap();
        let mut entry = [0; 8];
        file.read_exact(&mut entry).unwrap();
        let entry = u64::from_le_bytes(entry);
        assert_eq!(entry & 7, 6);
        let physical = (entry & !((1 << 20) - 1)) + offset % (1 << 20);
        assert!(offset % (1 << 20) + replacement.len() as u64 <= 1 << 20);
        file.seek(SeekFrom::Start(physical)).unwrap();
        file.write_all(replacement).unwrap();
    }

    #[test]
    fn uninitialized_compressed_data_is_zero_without_reading_old_clusters() {
        let (_dir, path) = sample();
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data/compressed/text.log");
        let mut bytes = volume.fs.read_record(record).unwrap();
        let header = MftRecordHeader::parse(&bytes).unwrap();
        let attrs =
            ntfs_core::parse_attributes(&bytes, header.first_attribute_offset.into()).unwrap();
        let attr = attrs
            .iter()
            .find(|a| a.type_code == ATTR_DATA && a.is_compressed())
            .unwrap();
        bytes[attr.offset + 56..attr.offset + 64].fill(0); // initialized size
        let cluster = volume
            .fs
            .runs_by_record(record, None)
            .unwrap()
            .iter()
            .find_map(|r| r.lcn)
            .unwrap();
        let data_at = volume.start + volume.cluster_size * cluster;
        let at = record_offset(volume, record);
        let sector = volume.fs.boot().bytes_per_sector;
        drop(image);
        patch_sample(&path, at, &with_fixups(bytes, sector.into()));
        patch_sample(&path, data_at, &[0xff, 0xff]);
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        assert_eq!(volume.read(record, 0, 4096).unwrap(), vec![0; 4096]);
        assert_eq!(volume.read(record, 679_997, 20).unwrap(), [0; 3]);
        assert!(volume.compressed.lock().unwrap().files.is_empty());
    }

    fn resident(ty: u32, name: &str, id: u16, bytes: &[u8]) -> Vec<u8> {
        let name: Vec<_> = name.encode_utf16().flat_map(u16::to_le_bytes).collect();
        let offset = (24 + name.len()).next_multiple_of(8);
        let length = (offset + bytes.len()).next_multiple_of(8);
        let mut attr = vec![0; length];
        attr[0..4].copy_from_slice(&ty.to_le_bytes());
        attr[4..8].copy_from_slice(&(length as u32).to_le_bytes());
        attr[9] = (name.len() / 2) as u8;
        attr[10] = 24;
        attr[14..16].copy_from_slice(&id.to_le_bytes());
        attr[16..20].copy_from_slice(&(bytes.len() as u32).to_le_bytes());
        attr[20..22].copy_from_slice(&(offset as u16).to_le_bytes());
        attr[24..24 + name.len()].copy_from_slice(&name);
        attr[offset..offset + bytes.len()].copy_from_slice(bytes);
        attr
    }

    const SMALL: &str = "C/Users/sample/Data/small.txt";

    // Replace just one record in the private copy of the sample disk. Omit
    // the SI flag to exercise both the attribute and attribute-list routes.
    // Without `wof`, the unnamed stream is resident and holds `content`.
    fn set_reparse(
        path: &Path,
        point: &[u8],
        wof: bool,
        backing: Option<&[u8]>,
        content: &[u8],
    ) -> u64 {
        let image = Image::open(path).unwrap();
        let vol = &image.volumes[0];
        let id = record_of(vol, SMALL);
        let mut bytes = vol.fs.read_record(id).unwrap();
        let header = MftRecordHeader::parse(&bytes).unwrap();
        let attrs =
            ntfs_core::parse_attributes(&bytes, header.first_attribute_offset.into()).unwrap();
        let offset = attrs
            .iter()
            .find(|a| a.type_code == ATTR_DATA)
            .unwrap()
            .offset;
        let mut body = if wof {
            let mut sparse = vec![0; 80];
            sparse[0] = 0x80;
            sparse[4] = 80;
            sparse[8] = 1;
            sparse[13] = 0x80;
            sparse[14] = 4;
            sparse[32] = 72;
            let clusters = 4099u64.div_ceil(vol.cluster_size);
            sparse[24..32].copy_from_slice(&(clusters - 1).to_le_bytes());
            sparse[40..48].copy_from_slice(&(clusters * vol.cluster_size).to_le_bytes());
            sparse[48..56].copy_from_slice(&4099u64.to_le_bytes());
            sparse[56..64].copy_from_slice(&4099u64.to_le_bytes());
            sparse[72..75].copy_from_slice(&[1, clusters as u8, 0]);
            sparse
        } else {
            resident(ATTR_DATA, "", 4, content)
        };
        if let Some(data) = backing {
            body.extend(resident(ATTR_DATA, "WofCompressedData", 5, data));
        }
        body.extend(resident(ATTR_REPARSE_POINT, "", 6, point));
        body.extend([0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
        let end = offset + body.len();
        bytes[offset..].fill(0);
        bytes[offset..end].copy_from_slice(&body);
        bytes[24..28].copy_from_slice(&(end as u32).to_le_bytes());
        bytes[40..42].copy_from_slice(&7u16.to_le_bytes());
        let patch = with_fixups(bytes, vol.fs.boot().bytes_per_sector.into());
        let at = record_offset(vol, id);
        drop(image);
        patch_sample(path, at, &patch);
        id
    }

    const WOF: [u8; 24] = [
        0x17, 0, 0, 0x80, 16, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0,
    ];

    #[test]
    fn wof_is_seekable_and_backing_stream_stays_raw() {
        let (_dir, path) = sample();
        let chunk = crate::wof::tests::repeat_a(4096);
        let mut packed = (chunk.len() as u32).to_le_bytes().to_vec();
        packed.extend(chunk);
        packed.extend(b"end");
        let id = set_reparse(&path, &WOF, true, Some(&packed), &[]);
        let image = Arc::new(Image::open(&path).unwrap());
        let vol = &image.volumes[0];
        assert!(vol.stat(id).unwrap().reparse_point);
        assert_eq!(
            vol.reparse_point(id).unwrap(),
            Some(ReparsePoint::Wof(WofCompression::Xpress4K))
        );
        let mut f = image.file_reader(0, id).unwrap();
        assert_eq!(f.len(), 4099);
        f.seek(SeekFrom::End(-5)).unwrap();
        let mut tail = Vec::new();
        f.read_to_end(&mut tail).unwrap();
        assert_eq!(tail, b"AAend");
        assert_eq!(
            read_stream(&image, id, &Stream::Data("wofcompresseddata".into())).unwrap(),
            packed
        );
        assert_eq!(vol.read(id, 4090, 100).unwrap(), b"AAAAAAend");
        assert!(vol.read(id, 4099, 5).unwrap().is_empty());
    }

    #[test]
    fn alias_outside_base_record_is_inert_and_unknown_tags_are_not_opened() {
        let (_dir, path) = sample();
        let alias = [0x1b, 0, 0, 0x80, 4, 0, 0, 0, 3, 0, 0, 0];
        let id = set_reparse(&path, &alias, false, None, &[]);
        with_extension_record(&path, SMALL, ATTR_REPARSE_POINT);
        let image = Arc::new(Image::open(&path).unwrap());
        let vol = &image.volumes[0];
        assert!(vol.stat(id).unwrap().reparse_point);
        assert_eq!(
            vol.reparse_point(id).unwrap(),
            Some(ReparsePoint::AppExecLink(alias.to_vec()))
        );
        assert!(image.file_reader(0, id).is_err());
        assert!(vol.read(id, 0, 10).is_err());
        let (_dir, path) = sample();
        let id = set_reparse(&path, &[3, 0, 0, 0xa0, 0, 0, 0, 0], false, None, &[]);
        let image = Arc::new(Image::open(&path).unwrap());
        assert_eq!(
            image.volumes[0].reparse_point(id).unwrap(),
            Some(ReparsePoint::Other(Some(0xa000_0003)))
        );
        assert!(image.file_reader(0, id).is_err());
    }

    // IO_REPARSE_TAG_CLOUD_6, as OneDrive uses, with an opaque payload.
    const CLOUD: [u8; 16] = [0x1a, 0x60, 0, 0x90, 8, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8];

    #[test]
    fn other_provider_data_is_read_only_when_all_of_it_is_local() {
        // A downloaded cloud file keeps its bytes in the unnamed stream.
        let (_dir, path) = sample();
        let id = set_reparse(&path, &CLOUD, false, None, b"downloaded bytes");
        let image = Arc::new(Image::open(&path).unwrap());
        let vol = &image.volumes[0];
        let stat = vol.stat(id).unwrap();
        assert!(stat.reparse_point);
        assert_eq!(stat.size, 16);
        assert_eq!(
            vol.reparse_point(id).unwrap(),
            Some(ReparsePoint::LocalData(0x9000_601a))
        );
        let mut content = Vec::new();
        image
            .file_reader(0, id)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content, b"downloaded bytes");
        assert_eq!(vol.read(id, 11, 100).unwrap(), b"bytes");

        // An online-only file is a sparse placeholder: never return its zeros.
        let (_dir, path) = sample();
        let id = set_reparse(&path, &CLOUD, true, None, &[]);
        let image = Arc::new(Image::open(&path).unwrap());
        let vol = &image.volumes[0];
        assert_eq!(vol.stat(id).unwrap().size, 4099);
        assert_eq!(
            vol.reparse_point(id).unwrap(),
            Some(ReparsePoint::Other(Some(0x9000_601a)))
        );
        assert!(image.file_reader(0, id).is_err());
        assert!(vol.read(id, 0, 512).is_err());

        // A symbolic link stands for another file, even when it has data of its own.
        let (_dir, path) = sample();
        let link = [0x0c, 0, 0, 0xa0, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        let id = set_reparse(&path, &link, false, None, b"not the target");
        let image = Arc::new(Image::open(&path).unwrap());
        assert_eq!(
            image.volumes[0].reparse_point(id).unwrap(),
            Some(ReparsePoint::Other(Some(0xa000_000c)))
        );
        assert!(image.file_reader(0, id).is_err());
    }

    // Append a resident reparse attribute to a record that keeps its other attributes.
    fn add_reparse(path: &Path, target: &str, point: &[u8]) -> u64 {
        let image = Image::open(path).unwrap();
        let vol = &image.volumes[0];
        let id = record_of(vol, target);
        let mut bytes = vol.fs.read_record(id).unwrap();
        let header = MftRecordHeader::parse(&bytes).unwrap();
        let mut end = usize::from(header.first_attribute_offset);
        while bytes[end..end + 4] != [0xff; 4] {
            end += u32::from_le_bytes(bytes[end + 4..end + 8].try_into().unwrap()) as usize;
        }
        let next = u16::from_le_bytes([bytes[40], bytes[41]]);
        let mut tail = resident(ATTR_REPARSE_POINT, "", next, point);
        tail.extend([0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0]);
        assert!(end + tail.len() <= bytes.len() - 8, "record has no room");
        bytes[end..end + tail.len()].copy_from_slice(&tail);
        bytes[24..28].copy_from_slice(&((end + tail.len()) as u32).to_le_bytes());
        bytes[40..42].copy_from_slice(&(next + 1).to_le_bytes());
        let patch = with_fixups(bytes, vol.fs.boot().bytes_per_sector.into());
        let at = record_offset(vol, id);
        drop(image);
        patch_sample(path, at, &patch);
        id
    }

    const FRAGMENTED: &str = "C/Users/sample/Data/fragmented.bin";

    // Change one header field of the nonresident unnamed stream in the fixture.
    fn patch_data_field(path: &Path, id: u64, field: usize, value: u64) {
        let image = Image::open(path).unwrap();
        let vol = &image.volumes[0];
        let mut bytes = vol.fs.read_record(id).unwrap();
        let header = MftRecordHeader::parse(&bytes).unwrap();
        let attrs =
            ntfs_core::parse_attributes(&bytes, header.first_attribute_offset.into()).unwrap();
        let data = attrs
            .iter()
            .find(|a| a.type_code == ATTR_DATA && a.name.is_none())
            .unwrap();
        assert!(data.non_resident);
        let offset = data.offset + field;
        bytes[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
        let patch = with_fixups(bytes, vol.fs.boot().bytes_per_sector.into());
        let at = record_offset(vol, id);
        drop(image);
        patch_sample(path, at, &patch);
    }

    #[test]
    fn missing_initial_extent_does_not_create_a_readable_empty_file() {
        for cloud in [false, true] {
            let (_dir, path) = sample();
            let id = if cloud {
                add_reparse(&path, FRAGMENTED, &CLOUD)
            } else {
                record_of(&Image::open(&path).unwrap().volumes[0], FRAGMENTED)
            };
            patch_data_field(&path, id, 16, 1); // Only a continuation from VCN 1 remains.
            let image = Arc::new(Image::open(&path).unwrap());
            let volume = &image.volumes[0];
            let err = image
                .file_reader(0, id)
                .err()
                .expect("missing first extent");
            assert_eq!(err.kind(), io::ErrorKind::InvalidData);
            assert!(err.to_string().contains("VCN 0"), "{err}");
            assert!(volume.stat(id).is_err());
            assert!(volume.read(id, 0, 1).is_err());
            if cloud {
                assert!(volume.reparse_point(id).is_err());
            }
        }
    }

    #[test]
    fn fragmented_cloud_data_must_be_fully_initialized() {
        let (_dir, path) = sample();
        let original = {
            let image = Image::open(&path).unwrap();
            let vol = &image.volumes[0];
            let id = record_of(vol, FRAGMENTED);
            let size = vol.stat(id).unwrap().size;
            assert!(size > 1024);
            vol.read(id, 0, size as usize).unwrap()
        };
        let id = add_reparse(&path, FRAGMENTED, &CLOUD);
        {
            let image = Image::open(&path).unwrap();
            let vol = &image.volumes[0];
            assert!(matches!(
                vol.reparse_point(id).unwrap(),
                Some(ReparsePoint::LocalData(_))
            ));
            assert_eq!(vol.read(id, 0, original.len()).unwrap(), original);
        }
        patch_data_field(&path, id, 56, 1024); // Only the first KiB is initialized.
        let image = Arc::new(Image::open(&path).unwrap());
        assert!(matches!(
            image.volumes[0].reparse_point(id).unwrap(),
            Some(ReparsePoint::Other(_))
        ));
        assert_eq!(
            image.file_reader(0, id).err().unwrap().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[test]
    fn cloud_folders_are_local_and_junctions_are_not() {
        const FOLDER: &str = "C/Users/sample/Data/compressed";
        let (_dir, path) = sample();
        let id = add_reparse(&path, FOLDER, &CLOUD);
        let image = Image::open(&path).unwrap();
        let vol = &image.volumes[0];
        assert!(vol.stat(id).unwrap().reparse_point);
        assert_eq!(
            vol.reparse_point(id).unwrap(),
            Some(ReparsePoint::LocalData(0x9000_601a))
        );
        assert!(vol.list(id).unwrap().iter().any(|e| e.name == "text.log"));

        let (_dir, path) = sample();
        let id = add_reparse(&path, FOLDER, &[3, 0, 0, 0xa0, 0, 0, 0, 0]);
        let image = Image::open(&path).unwrap();
        assert_eq!(
            image.volumes[0].reparse_point(id).unwrap(),
            Some(ReparsePoint::Other(Some(0xa000_0003)))
        );
    }

    #[test]
    fn bad_wof_never_returns_the_sparse_placeholder() {
        let mut wim = WOF;
        wim[12] = 1;
        let mut invalid = WOF;
        invalid[20] = 4;
        for point in [&WOF[..], &WOF[..22], &wim[..], &invalid[..]] {
            let (_dir, path) = sample();
            let id = set_reparse(&path, point, true, None, &[]);
            let image = Arc::new(Image::open(&path).unwrap());
            assert!(image.file_reader(0, id).is_err());
            assert!(image.volumes[0].read(id, 0, 512).is_err());
        }
    }

    #[test]
    fn compressed_file_metadata_survives_damaged_content() {
        let (_dir, path) = sample();
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data/compressed/text.log");
        let runs = volume.fs.runs_by_record(record, None).unwrap();
        let first_cluster = runs.iter().find_map(|run| run.lcn).unwrap();
        let at = volume.start + first_cluster * volume.cluster_size;
        drop(image);
        patch_sample(&path, at, &[0xFF, 0xFF]);
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        // getattr must report the readable record's attributes without decompressing content.
        let stat = volume.stat(record).unwrap();
        assert_eq!(stat.size, 680_000);
        assert!(volume.read(record, 0, 20).is_err());
    }

    #[test]
    fn a_damaged_ntfs_partition_is_reported_without_hiding_the_readable_volume() {
        let (_dir, path) = sample();
        // Add an NTFS-looking but unreadable second partition. Sector 64 is in the
        // fixture's unused boot-loader area, so the original NTFS volume stays readable.
        let mut entry = [0; 16];
        entry[4] = 0x07;
        entry[8..12].copy_from_slice(&64u32.to_le_bytes());
        entry[12..16].copy_from_slice(&1u32.to_le_bytes());
        patch_sample(&path, 446 + 16, &entry);
        let mut boot = [0; 512];
        boot[3..11].copy_from_slice(b"NTFS    ");
        patch_sample(&path, 64 * 512, &boot);
        let image = Image::open(&path).unwrap();
        assert_eq!(image.volumes.len(), 1);
        assert_eq!(image.problems.len(), 1);
        assert!(image.problems[0].starts_with("volume 2 at byte 32768:"));
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data/small.txt");
        assert_eq!(volume.read(record, 0, 100).unwrap(), b"resident content\n");
    }

    #[test]
    fn bitlocker_and_refs_partitions_are_reported_beside_the_readable_volume() {
        for (oem, why) in [
            (&b"-FVE-FS-"[..], "BitLocker-encrypted volume"),
            (&b"ReFS\0\0\0\0"[..], "ReFS volume"),
        ] {
            let (_dir, path) = sample();
            // A second partition at sector 64, in the fixture's unused boot-loader area.
            let mut entry = [0; 16];
            entry[4] = 0x07;
            entry[8..12].copy_from_slice(&64u32.to_le_bytes());
            entry[12..16].copy_from_slice(&1u32.to_le_bytes());
            patch_sample(&path, 446 + 16, &entry);
            let mut boot = [0; 512];
            boot[3..11].copy_from_slice(oem);
            boot[510..].copy_from_slice(&[0x55, 0xAA]);
            patch_sample(&path, 64 * 512, &boot);
            let image = Image::open(&path).unwrap();
            assert_eq!(image.volumes.len(), 1);
            assert_eq!(image.problems.len(), 1, "{:?}", image.problems);
            assert!(
                image.problems[0].starts_with(&format!("partition at byte 32768: {why}")),
                "{:?}",
                image.problems
            );
        }
    }

    #[test]
    fn a_partition_without_a_windows_file_system_is_not_a_problem() {
        let (_dir, path) = sample();
        let mut entry = [0; 16];
        entry[4] = 0x0C;
        entry[8..12].copy_from_slice(&64u32.to_le_bytes());
        entry[12..16].copy_from_slice(&1u32.to_le_bytes());
        patch_sample(&path, 446 + 16, &entry);
        let mut boot = [0; 512];
        boot[3..11].copy_from_slice(b"MSDOS5.0");
        boot[510..].copy_from_slice(&[0x55, 0xAA]);
        patch_sample(&path, 64 * 512, &boot);
        let image = Image::open(&path).unwrap();
        assert_eq!(image.volumes.len(), 1);
        assert!(image.problems.is_empty(), "{:?}", image.problems);
    }

    fn gpt(table: u64, first: u64, last: u64) -> io::Cursor<Vec<u8>> {
        let mut bytes = vec![0; 4 * 512];
        let header = &mut bytes[512..512 + 92];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&table.to_le_bytes());
        header[80..84].copy_from_slice(&1u32.to_le_bytes());
        header[84..88].copy_from_slice(&128u32.to_le_bytes());
        bytes[1024] = 1;
        bytes[1056..1064].copy_from_slice(&first.to_le_bytes());
        bytes[1064..1072].copy_from_slice(&last.to_le_bytes());
        io::Cursor::new(bytes)
    }

    fn partition_ids(bytes: Vec<u8>, sector: u64) -> Vec<Option<PartitionId>> {
        let size = bytes.len() as u64;
        let disk: Disk = Arc::new(Mutex::new(Box::new(io::Cursor::new(bytes))));
        partitions(&disk, size, sector)
            .unwrap()
            .into_iter()
            .filter_map(|p| match p {
                Partition::Ntfs { identity, .. } => Some(identity),
                Partition::Problem { .. } => None,
            })
            .collect()
    }

    #[test]
    fn mbr_and_logical_partitions_use_absolute_byte_offsets_on_4kn() {
        let mut disk = vec![0; 4096 * 8];
        let sig = 0x1234_abcd_u32;
        disk[440..444].copy_from_slice(&sig.to_le_bytes());
        for (base, position, kind, start) in [(0, 0, 7, 1), (0, 1, 0x0f, 2), (2 * 4096, 0, 7, 3)] {
            disk[base + 510..base + 512].copy_from_slice(&[0x55, 0xaa]);
            let row = base + 446 + 16 * position;
            disk[row + 4] = kind;
            disk[row + 8] = start;
            disk[row + 12] = 1;
        }
        for start in [1, 5] {
            disk[start * 4096 + 3..start * 4096 + 11].copy_from_slice(b"NTFS    ");
        }
        assert_eq!(
            partition_ids(disk.clone(), 4096),
            [
                Some(PartitionId::Mbr {
                    signature: sig,
                    offset: 4096
                }),
                Some(PartitionId::Mbr {
                    signature: sig,
                    offset: 20480
                })
            ]
        );
        disk[440..444].fill(0);
        assert_eq!(partition_ids(disk, 4096), [None, None]);
    }

    fn gpt_disk(duplicate: bool) -> Vec<u8> {
        let mut disk = gpt(2, 4, 4).into_inner();
        disk.resize(6 * 512, 0);
        disk[450] = 0xee;
        disk[510..512].copy_from_slice(&[0x55, 0xaa]);
        disk[512 + 12] = 92;
        disk[512 + 24] = 1;
        disk[512 + 80] = 2;
        disk[1040..1056].fill(0xa5);
        disk[4 * 512 + 3..4 * 512 + 11].copy_from_slice(b"NTFS    ");
        if duplicate {
            // The other partition can't be read as NTFS but has the same ID.
            disk.copy_within(1024..1152, 1152);
            disk[1152 + 32] = 5;
            disk[1152 + 40] = 5;
        }
        let table_crc = crc32fast::hash(&disk[1024..1280]);
        disk[512 + 88..512 + 92].copy_from_slice(&table_crc.to_le_bytes());
        let header_crc = crc32fast::hash(&disk[512..512 + 92]);
        disk[512 + 16..512 + 20].copy_from_slice(&header_crc.to_le_bytes());
        disk
    }

    #[test]
    fn only_trust_unique_gpt_ids_with_valid_header_and_table() {
        assert_eq!(
            partition_ids(gpt_disk(false), 512),
            [Some(PartitionId::Gpt([0xa5; 16]))]
        );
        assert_eq!(partition_ids(gpt_disk(true), 512), [None]);
        for at in [512 + 56, 1024 + 16, 1152 + 72] {
            let mut disk = gpt_disk(false);
            disk[at] ^= 1;
            assert_eq!(partition_ids(disk, 512), [None]);
        }
        let mut raw = vec![0; 512];
        raw[3..11].copy_from_slice(b"NTFS    ");
        raw[440..444].fill(0xf2);
        raw[510..].copy_from_slice(&[0x55, 0xaa]);
        assert_eq!(partition_ids(raw, 512), [None]);
    }

    #[test]
    fn gpt_offsets_and_lengths_do_not_wrap() {
        assert_eq!(
            gpt_partitions(&mut gpt(2, 3, 4), 512, &mut Vec::new()).unwrap(),
            [Candidate {
                start: 1536,
                len: 1024,
                identity: None
            }]
        );
        assert!(gpt_partitions(&mut gpt(u64::MAX, 3, 4), 512, &mut Vec::new()).is_err());
        assert!(gpt_partitions(&mut gpt(2, u64::MAX, u64::MAX), 512, &mut Vec::new()).is_err());
        assert!(gpt_partitions(&mut gpt(2, 0, u64::MAX), 512, &mut Vec::new()).is_err());
    }

    #[test]
    fn unreadable_partition_table_entries_preserve_earlier_candidates() {
        let mut disk = gpt(2, 8, 9).into_inner();
        // A readable first entry followed by a missing second entry.
        disk[512 + 80..512 + 84].copy_from_slice(&2u32.to_le_bytes());
        disk.truncate(1024 + 128);
        let mut problems = Vec::new();
        assert_eq!(
            gpt_partitions(&mut io::Cursor::new(disk), 512, &mut problems).unwrap(),
            [Candidate {
                start: 4096,
                len: 1024,
                identity: None
            }]
        );
        assert!(
            matches!(&problems[..], [Partition::Problem { start: 1152, why }] if why.contains("GPT entry 1"))
        );
        let mut ebr = vec![0u8; 1024];
        ebr[1022..].copy_from_slice(&[0x55, 0xaa]);
        ebr[512 + 446 + 4] = 7;
        ebr[512 + 446 + 8] = 1;
        ebr[512 + 446 + 12] = 1;
        ebr[512 + 462 + 4] = 0x0f;
        ebr[512 + 462 + 8] = 2;
        problems.clear();
        assert_eq!(
            extended_partitions(&mut io::Cursor::new(ebr), 1, 512, &mut problems).unwrap(),
            [(1024, 512)]
        );
        assert!(
            matches!(&problems[..], [Partition::Problem { start: 1536, why }] if why.contains("extended partition table"))
        );
    }

    #[test]
    fn extended_partition_cycles_are_not_duplicate_volumes() {
        let mut bytes = vec![0u8; 5 * 512];
        for lba in [1, 2] {
            let ebr = &mut bytes[lba * 512..(lba + 1) * 512];
            ebr[510..].copy_from_slice(&[0x55, 0xAA]);
            ebr[446 + 4] = 0x07;
            ebr[446 + 8..446 + 12].copy_from_slice(&1u32.to_le_bytes());
            ebr[446 + 12..446 + 16].copy_from_slice(&1u32.to_le_bytes());
            ebr[462 + 4] = 0x0F;
            ebr[462 + 8..462 + 12].copy_from_slice(&1u32.to_le_bytes());
        }
        assert!(
            extended_partitions(&mut io::Cursor::new(&bytes), 1, 512, &mut Vec::new()).is_err()
        );
        // A properly terminated chain has two distinct logical partitions.
        bytes[2 * 512 + 462 + 4] = 0;
        assert_eq!(
            extended_partitions(&mut io::Cursor::new(&bytes), 1, 512, &mut Vec::new()).unwrap(),
            [(1024, 512), (1536, 512)]
        );
    }

    /// The record of `path` (`/`-separated, from the root) on `volume`.
    fn record_of(volume: &Volume, path: &str) -> u64 {
        path.split('/').fold(ROOT_RECORD, |record, name| {
            volume
                .lookup(record, name)
                .unwrap()
                .unwrap_or_else(|| panic!("{path}"))
                .record
        })
    }

    /// Every file under `record`, with its SHA-256, read `chunk` bytes at a time.
    fn files(
        volume: &Volume,
        record: u64,
        prefix: &str,
        chunk: usize,
        out: &mut Vec<(String, u64, String)>,
    ) {
        use sha2::{Digest, Sha256};
        for entry in volume.list(record).unwrap().iter() {
            let path = format!("{prefix}{}", entry.name);
            if entry.directory {
                files(volume, entry.record, &format!("{path}/"), chunk, out);
                continue;
            }
            let size = volume.stat(entry.record).unwrap().size;
            let mut hash = Sha256::new();
            let mut offset = 0;
            loop {
                let bytes = volume.read(entry.record, offset, chunk).unwrap();
                if bytes.is_empty() {
                    break;
                }
                offset += bytes.len() as u64;
                hash.update(&bytes);
            }
            assert_eq!(offset, size, "{path}");
            let digest = hash
                .finalize()
                .iter()
                .map(|byte| format!("{byte:02x}"))
                .collect();
            out.push((path, size, digest));
        }
    }

    #[test]
    fn the_files_of_a_sample_vhdx() {
        let (_dir, path) = sample();
        // the boot sector has no jump instruction and no 55 AA signature, as DiscUtils writes it
        let raw = std::fs::read(&path).unwrap();
        assert!(raw.windows(8).any(|w| w == b"NTFS    "));
        let image = Image::open(&path).unwrap();
        assert_eq!(image.size, 32 << 20);
        assert_eq!(image.volumes.len(), 1);
        let volume = &image.volumes[0];
        assert_eq!(volume.start, 63 * 512);
        // as ntfs-3g reads them (test_files/vhdx/README.md); in odd chunks, across runs
        for chunk in [4096, 777, 1 << 20] {
            let mut got = Vec::new();
            files(volume, record_of(volume, "C"), "C/", chunk, &mut got);
            got.sort();
            let want = [
                (
                    "C/Users/sample/Data/compressed/text.log",
                    680_000,
                    "cc3c52b090233f44ecfc2dbd90adc6c787e071872ca488fa96eae24af8162f98",
                ),
                (
                    "C/Users/sample/Data/empty.bin",
                    0,
                    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
                ),
                (
                    "C/Users/sample/Data/fragmented.bin",
                    132_056,
                    "dad53fd22d62e1acbf48ababc172c8eb3ffb45486b261fb960a2990199a8e459",
                ),
                (
                    "C/Users/sample/Data/small.txt",
                    17,
                    "75be4d482645f0ca9490a06e70744a4315939324213c27ac29baa0453dcdb25b",
                ),
                (
                    "C/Users/sample/Data/spacer.bin",
                    131_072,
                    "5eb7ccaea156fe674474e30a611698f792325580924bc51200b2bfb133ff6230",
                ),
                (
                    "C/Users/sample/Data/sparse.bin",
                    2_097_152,
                    "72f63d8b7d68348852bb7cf5f735cbb3ade3a49dc1f19a5328ac6399897a4b61",
                ),
                (
                    "C/Users/sample/Data/日本語のファイル.txt",
                    32,
                    "5a22f4be6e911827cd009d96b7c484916d2141f4e98c6051ffb243dad7855f7f",
                ),
                (
                    "C/Windows/Prefetch/CMD.EXE-6D6290C5.pf",
                    2724,
                    "c53749078a97195d1c10320f4e3436026805254e489a7e8697f58cc78fe3c648",
                ),
                (
                    "C/Windows/System32/LogFiles/Sum/Current.mdb",
                    1_048_576,
                    "cb34a79a056475d8efb31ae525151a3664057a738f7a3fb7d9e7b7c212f413c3",
                ),
                (
                    "C/Windows/System32/LogFiles/Sum/SystemIdentity.mdb",
                    1_048_576,
                    "f2b146d212fed0488f18abc3f4805b4ae034f83d5cf26f5a92184ab344d33620",
                ),
                (
                    "C/Windows/System32/winevt/Logs/Microsoft-Windows-TaskScheduler%4Operational.evtx",
                    69_632,
                    "6f00c7423da4ce91c6d3aa44dd81234cef24340c74e3209f78b5ce9395f0d90a",
                ),
            ];
            assert_eq!(
                got,
                want.map(|(p, s, h)| (p.to_string(), s, h.to_string())),
                "chunk {chunk}"
            );
        }
        // each kind of content is there
        let layout = |path: &str| volume.layout(record_of(volume, path), None).unwrap();
        assert!(matches!(
            &*layout("C/Users/sample/Data/small.txt"),
            Layout::Resident(_)
        ));
        assert!(matches!(
            &*layout("C/Users/sample/Data/compressed/text.log"),
            Layout::Compressed { .. }
        ));
        assert!(
            matches!(&*layout("C/Users/sample/Data/fragmented.bin"), Layout::Runs { runs, .. } if runs.iter().filter(|r| r.lcn.is_some()).count() > 1)
        );
        assert!(
            matches!(&*layout("C/Users/sample/Data/sparse.bin"), Layout::Runs { runs, .. } if runs.iter().any(|r| r.lcn.is_none()))
        );
        // past the end, nothing; a read across the end, what is left
        let small = record_of(volume, "C/Users/sample/Data/small.txt");
        assert!(volume.read(small, 17, 10).unwrap().is_empty());
        assert_eq!(volume.read(small, 9, 100).unwrap(), b"content\n");
        // directories, names and times
        let data = record_of(volume, "C/Users/sample/Data");
        assert!(volume.stat(data).unwrap().directory);
        assert!(volume.lookup(data, "SMALL.TXT").unwrap().is_none());
        assert!(volume.lookup(ROOT_RECORD, "C").unwrap().unwrap().directory);
        assert!(volume.stat(small).unwrap().modified.0 > 0);
    }

    /// `bytes` (an MFT record read with its fixups applied) as written on disk: each sector's
    /// last two bytes saved in the update sequence array and replaced by the sequence number.
    fn with_fixups(mut bytes: Vec<u8>, sector: usize) -> Vec<u8> {
        let header = MftRecordHeader::parse(&bytes).unwrap();
        let usa = usize::from(header.usa_offset);
        let number = [bytes[usa], bytes[usa + 1]];
        for i in 1..usize::from(header.usa_count) {
            let end = i * sector;
            let saved = [bytes[end - 2], bytes[end - 1]];
            bytes[usa + 2 * i..usa + 2 * i + 2].copy_from_slice(&saved);
            bytes[end - 2..end].copy_from_slice(&number);
        }
        bytes
    }

    /// Where MFT record `record` is in the image.
    fn record_offset(volume: &Volume, record: u64) -> u64 {
        let size = volume.fs.boot().mft_record_size;
        let mut at = record * size;
        for run in volume.fs.runs_by_record(0, None).unwrap() {
            let len = run.length * volume.cluster_size;
            if at < len {
                return volume.start + run.lcn.unwrap() * volume.cluster_size + at;
            }
            at -= len;
        }
        panic!("record {record} is past the $MFT");
    }

    /// A copy of the fixture in which directory `path`'s `$INDEX_ALLOCATION` is in an extension
    /// record, as Windows stores the index of a large or often changed directory: the base record
    /// keeps its other attributes and gains an `$ATTRIBUTE_LIST` naming the extension record (the
    /// first unused record), which holds the moved attribute. Returns the directory's record,
    /// the names it lists in the original, and the extension record's number and new bytes.
    fn directory_with_extension_record(
        path: &Path,
        directory: &str,
    ) -> (u64, Vec<String>, u64, Vec<u8>) {
        let names: Vec<String> = {
            let image = Image::open(path).unwrap();
            let volume = &image.volumes[0];
            volume
                .list(record_of(volume, directory))
                .unwrap()
                .iter()
                .map(|e| e.name.clone())
                .collect()
        };
        let (record, extension, ext) =
            with_extension_record(path, directory, ATTR_INDEX_ALLOCATION);
        (record, names, extension, ext)
    }

    /// A copy of the fixture in which the first attribute of type `moved_type` of `path`'s record
    /// is in an extension record, as [`directory_with_extension_record`] describes. Returns the
    /// record, and the extension record's number and new bytes.
    fn with_extension_record(path: &Path, target: &str, moved_type: u32) -> (u64, u64, Vec<u8>) {
        let image = Image::open(path).unwrap();
        let volume = &image.volumes[0];
        let record = record_of(volume, target);
        let sector = usize::from(volume.fs.boot().bytes_per_sector);
        let base = volume.fs.read_record(record).unwrap();
        let header = MftRecordHeader::parse(&base).unwrap();
        let first = usize::from(header.first_attribute_offset);
        let attributes = ntfs_core::parse_attributes(&base, first).unwrap();
        let moved = attributes
            .iter()
            .find(|a| a.type_code == moved_type)
            .expect("the fixture record has the attribute in its base record");
        let extension = (16..64)
            .find(|&n| {
                volume.fs.read_record(n).is_ok_and(|bytes| {
                    MftRecordHeader::parse(&bytes).is_ok_and(|h| h.flags & RECORD_IN_USE == 0)
                })
            })
            .unwrap();
        let reference = |n: u64, bytes: &[u8]| {
            n | u64::from(MftRecordHeader::parse(bytes).unwrap().sequence_number) << 48
        };
        let old_extension = volume.fs.read_record(extension).unwrap();

        // the extension record: the moved attribute, its base record named
        let mut ext = old_extension.clone();
        let ext_first = usize::from(MftRecordHeader::parse(&ext).unwrap().first_attribute_offset);
        let attribute = &base[moved.offset..moved.offset + moved.length as usize];
        ext[ext_first..ext_first + attribute.len()].copy_from_slice(attribute);
        let end = ext_first + attribute.len();
        ext[end..end + 8].copy_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        ext[0x16..0x18].copy_from_slice(&RECORD_IN_USE.to_le_bytes());
        ext[0x18..0x1C].copy_from_slice(&((end + 8) as u32).to_le_bytes());
        ext[0x20..0x28].copy_from_slice(&reference(record, &base).to_le_bytes());
        ext[0x28..0x2A].copy_from_slice(&(moved.attribute_id + 1).to_le_bytes());

        // the base record's attribute list: every attribute, the moved one in the extension
        let mut list = Vec::new();
        for a in &attributes {
            let name: Vec<u8> = a
                .name
                .iter()
                .flat_map(|n| n.encode_utf16().flat_map(u16::to_le_bytes))
                .collect();
            let length = (0x1A + name.len() + 7) & !7;
            let start_vcn = match a.body {
                AttributeBody::NonResident { start_vcn, .. } => start_vcn,
                AttributeBody::Resident { .. } => 0,
            };
            let holder = if a.offset == moved.offset {
                reference(extension, &old_extension)
            } else {
                reference(record, &base)
            };
            let mut entry = vec![0u8; length];
            entry[0..4].copy_from_slice(&a.type_code.to_le_bytes());
            entry[4..6].copy_from_slice(&(length as u16).to_le_bytes());
            entry[6] = (name.len() / 2) as u8;
            entry[7] = 0x1A;
            entry[8..16].copy_from_slice(&start_vcn.to_le_bytes());
            entry[16..24].copy_from_slice(&holder.to_le_bytes());
            entry[24..26].copy_from_slice(&a.attribute_id.to_le_bytes());
            entry[0x1A..0x1A + name.len()].copy_from_slice(&name);
            list.extend(entry);
        }
        let mut list_attribute = vec![0u8; (0x18 + list.len() + 7) & !7];
        let length = list_attribute.len() as u32;
        list_attribute[0..4].copy_from_slice(&ATTR_ATTRIBUTE_LIST.to_le_bytes());
        list_attribute[4..8].copy_from_slice(&length.to_le_bytes());
        list_attribute[0x0A..0x0C].copy_from_slice(&0x18u16.to_le_bytes());
        list_attribute[0x0E..0x10].copy_from_slice(&header.next_attr_id.to_le_bytes());
        list_attribute[0x10..0x14].copy_from_slice(&(list.len() as u32).to_le_bytes());
        list_attribute[0x14..0x16].copy_from_slice(&0x18u16.to_le_bytes());
        list_attribute[0x18..0x18 + list.len()].copy_from_slice(&list);

        // the base record: its attributes in type order, the list after $STANDARD_INFORMATION
        let mut body = Vec::new();
        for a in &attributes {
            if a.offset == moved.offset {
                continue;
            }
            body.extend_from_slice(&base[a.offset..a.offset + a.length as usize]);
            if a.type_code == ATTR_STANDARD_INFORMATION {
                body.extend_from_slice(&list_attribute);
            }
        }
        body.extend([0xFF, 0xFF, 0xFF, 0xFF, 0, 0, 0, 0]);
        let mut new_base = base.clone();
        assert!(first + body.len() <= header.allocated_size as usize);
        new_base[first..].fill(0);
        new_base[first..first + body.len()].copy_from_slice(&body);
        new_base[0x18..0x1C].copy_from_slice(&((first + body.len()) as u32).to_le_bytes());
        new_base[0x28..0x2A].copy_from_slice(&(header.next_attr_id + 1).to_le_bytes());

        let (base_at, ext_at) = (
            record_offset(volume, record),
            record_offset(volume, extension),
        );
        drop(image);
        patch_sample(path, base_at, &with_fixups(new_base, sector));
        patch_sample(path, ext_at, &with_fixups(ext.clone(), sector));
        (record, extension, ext)
    }

    #[test]
    fn a_directory_index_in_an_extension_record_is_listed_whole() {
        let (_dir, path) = sample();
        let (record, want, _, _) = directory_with_extension_record(&path, "C/Users/sample/Data");
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        let records = volume.records(record).unwrap();
        assert_eq!(records.len(), 2, "the base and the extension record");
        // reading the base record alone, as ntfs-core does, leaves out the allocation's entries
        let base_only = volume
            .fs
            .directory_entries(&records[0])
            .unwrap()
            .iter()
            .filter(|e| {
                e.file_name
                    .as_ref()
                    .is_some_and(|n| n.namespace != NAMESPACE_DOS)
            })
            .count();
        assert!(base_only < want.len(), "{base_only} of {}", want.len());
        let got: Vec<String> = volume
            .list(record)
            .unwrap()
            .iter()
            .map(|e| e.name.clone())
            .collect();
        assert_eq!(got, want);
        // what the moved index names can be opened and read
        let small = record_of(volume, "C/Users/sample/Data/small.txt");
        assert_eq!(volume.read(small, 0, 100).unwrap(), b"resident content\n");
        let mut files_got = Vec::new();
        files(volume, record, "", 4096, &mut files_got);
        assert_eq!(files_got.len(), 7);
    }

    #[test]
    fn a_directory_index_that_cannot_be_read_whole_is_an_error() {
        let (_dir, path) = sample();
        let (record, _, extension, mut ext) =
            directory_with_extension_record(&path, "C/Users/sample/Data");
        let image = Image::open(&path).unwrap();
        let volume = &image.volumes[0];
        let sector = usize::from(volume.fs.boot().bytes_per_sector);
        let at = record_offset(volume, extension);
        drop(image);
        // the extension record no longer holds the $INDEX_ALLOCATION its base record names
        let first = usize::from(MftRecordHeader::parse(&ext).unwrap().first_attribute_offset);
        ext[first..first + 4].copy_from_slice(&0xA8u32.to_le_bytes());
        patch_sample(&path, at, &with_fixups(ext, sector));
        let image = Image::open(&path).unwrap();
        let error = image.volumes[0].list(record).unwrap_err();
        assert!(
            error.to_string().contains("has no $INDEX_ALLOCATION"),
            "{error}"
        );
    }

    /// Stream `stream` of record `record`, read through.
    fn read_stream(image: &Arc<Image>, record: u64, stream: &Stream) -> Option<Vec<u8>> {
        let mut reader = image.stream_reader(0, record, stream).unwrap()?;
        let mut bytes = Vec::new();
        reader.read_to_end(&mut bytes).unwrap();
        assert_eq!(bytes.len() as u64, reader.len());
        Some(bytes)
    }

    fn i30() -> Stream {
        Stream::IndexAllocation(DIRECTORY_INDEX.into())
    }

    /// The long names in the INDX records of a directory's `$I30` stream, which must be as they
    /// are on disk: each sector ends with the update sequence number, not the bytes it replaced.
    fn indx_names(volume: &Volume, stream: &[u8]) -> Vec<String> {
        let boot = volume.fs.boot();
        let (block, sector) = (
            boot.index_record_size as usize,
            usize::from(boot.bytes_per_sector),
        );
        assert!(stream.starts_with(b"INDX"));
        assert_eq!(stream.len() % block, 0);
        let mut names = Vec::new();
        for record in stream.chunks_exact(block) {
            if !record.starts_with(b"INDX") {
                continue;
            }
            let usa = usize::from(u16::from_le_bytes([record[4], record[5]]));
            for end in (sector..=block).step_by(sector) {
                assert_eq!(record[end - 2..end], record[usa..usa + 2]);
            }
            let mut copy = record.to_vec();
            let entries = ntfs_core::parse_index_buffer(&mut copy, block, sector).unwrap();
            names.extend(entries.into_iter().filter_map(|e| {
                e.file_name
                    .filter(|n| n.namespace != NAMESPACE_DOS && n.name != ".")
                    .map(|n| n.name)
            }));
        }
        names.sort();
        names.dedup();
        names
    }

    #[test]
    fn named_streams_are_read_apart_from_the_unnamed_stream() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let secure = record_of(volume, "$Secure");
        let sds = read_stream(&image, secure, &Stream::Data("$SDS".into())).unwrap();
        assert_eq!(sds.len(), 262_396);
        assert_eq!(
            sds,
            volume
                .fs
                .read_data_by_record(secure, Some("$SDS"), sds.len() as u64)
                .unwrap()
        );
        // the record's unnamed stream is still empty after its named stream was read
        assert_eq!(image.file_reader(0, secure).unwrap().len(), 0);
        assert_eq!(volume.stat(secure).unwrap().size, 0);
        // a stream the record doesn't have
        assert!(read_stream(&image, secure, &Stream::Data("$J".into())).is_none());
        assert!(read_stream(&image, secure, &i30()).is_none());
        let small = record_of(volume, "C/Users/sample/Data/small.txt");
        assert!(read_stream(&image, small, &Stream::Data("$SDS".into())).is_none());
        let mut content = Vec::new();
        image
            .file_reader(0, small)
            .unwrap()
            .read_to_end(&mut content)
            .unwrap();
        assert_eq!(content, b"resident content\n");
        // a directory whose index fits in its $INDEX_ROOT has no $INDEX_ALLOCATION
        assert!(read_stream(&image, record_of(volume, "C"), &i30()).is_none());
        assert_eq!(
            Stream::Data("$J".into()).to_string(),
            "$DATA:$J",
            "as NTFS names it"
        );
    }

    #[test]
    fn a_directory_index_allocation_is_its_indx_records_as_on_disk() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        for record in [ROOT_RECORD, record_of(volume, "C/Users/sample/Data")] {
            let stream = read_stream(&image, record, &i30()).unwrap();
            let listed: Vec<String> = volume
                .list(record)
                .unwrap()
                .iter()
                .map(|e| e.name.clone())
                .collect();
            assert_eq!(indx_names(volume, &stream), listed, "record {record}");
            // reading the index leaves the directory as it was
            assert!(volume.stat(record).unwrap().directory);
        }
    }

    #[test]
    fn freed_index_blocks_stay_readable_but_are_excluded_from_listing() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data");
        let stream = read_stream(&image, record, &i30()).unwrap();
        let size = stream.len() as u64;
        assert_eq!(
            volume
                .index_allocation_bitmap(record, "$I30", size)
                .unwrap(),
            (4096, vec![1])
        );
        let base = volume.fs.read_record(record).unwrap();
        let first = MftRecordHeader::parse(&base)
            .unwrap()
            .first_attribute_offset;
        let attrs = ntfs_core::parse_attributes(&base, first.into()).unwrap();
        let attr = attrs.iter().find(|a| a.type_code == ATTR_BITMAP).unwrap();
        let bytes = attr.resident_content(&base).unwrap();
        let offset = record_offset(volume, record)
            + (bytes.as_ptr() as usize - base.as_ptr() as usize) as u64;
        drop(image);
        patch_sample(&path, offset, &[0]);
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        assert_eq!(
            volume
                .index_allocation_bitmap(record, "$I30", size)
                .unwrap(),
            (4096, vec![0])
        );
        assert!(volume.list(record).unwrap().is_empty());
        assert_eq!(read_stream(&image, record, &i30()).unwrap(), stream);
    }

    #[test]
    fn an_allocated_index_block_without_an_indx_signature_is_an_error() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data");
        let size = read_stream(&image, record, &i30()).unwrap().len() as u64;
        // the directory's only index block is marked in use
        assert_eq!(
            volume
                .index_allocation_bitmap(record, "$I30", size)
                .unwrap(),
            (4096, vec![1])
        );
        let Layout::Runs { runs, .. } = &*volume.layout(record, Some(&i30())).unwrap() else {
            panic!("the index allocation is not in runs");
        };
        let offset = volume.start + runs[0].lcn.unwrap() * volume.cluster_size;
        drop(image);
        patch_sample(&path, offset, b"XXXX");
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let error = volume.list(record).unwrap_err();
        assert!(
            error.to_string().contains("allocated index block 0"),
            "{error}"
        );
        // the raw stream still reads, damaged signature and all
        assert!(
            read_stream(&image, record, &i30())
                .unwrap()
                .starts_with(b"XXXX")
        );
    }

    #[test]
    fn a_bitmap_shorter_than_the_index_is_an_error() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let record = record_of(volume, "C/Users/sample/Data");
        let size = read_stream(&image, record, &i30()).unwrap().len() as u64;
        // empty the resident $BITMAP:$I30 by setting its value length (offset 0x10) to 0
        let base = volume.fs.read_record(record).unwrap();
        let first = MftRecordHeader::parse(&base)
            .unwrap()
            .first_attribute_offset;
        let attrs = ntfs_core::parse_attributes(&base, first.into()).unwrap();
        let attr = attrs.iter().find(|a| a.type_code == ATTR_BITMAP).unwrap();
        let at = attr.offset + 0x10;
        let sector = usize::from(volume.fs.boot().bytes_per_sector);
        assert!(at % sector < sector - 6, "the field must not hold a fixup");
        let offset = record_offset(volume, record) + at as u64;
        drop(image);
        patch_sample(&path, offset, &0u32.to_le_bytes());
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        let error = volume
            .index_allocation_bitmap(record, "$I30", size)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("missing or incomplete $BITMAP:$I30"),
            "{error}"
        );
        assert!(volume.list(record).is_err());
    }

    #[test]
    fn a_directory_index_allocation_in_an_extension_record_reads_the_same() {
        let (_dir, path) = sample();
        let want = {
            let image = Arc::new(Image::open(&path).unwrap());
            let record = record_of(&image.volumes[0], "C/Users/sample/Data");
            read_stream(&image, record, &i30()).unwrap()
        };
        let (record, names, _, _) = directory_with_extension_record(&path, "C/Users/sample/Data");
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        assert_eq!(volume.records(record).unwrap().len(), 2);
        let got = read_stream(&image, record, &i30()).unwrap();
        assert!(got == want, "the same bytes");
        assert_eq!(indx_names(volume, &got), names);
    }

    #[test]
    fn the_unnamed_stream_in_the_base_record_reads_past_a_malformed_extension_record() {
        let (_dir, path) = sample();
        let target = "C/Users/sample/Data/small.txt";
        // its $FILE_NAME (0x30) moves to the extension record
        let (record, extension, mut ext) = with_extension_record(&path, target, 0x30);
        let (at, sector) = {
            let image = Image::open(&path).unwrap();
            let volume = &image.volumes[0];
            assert_eq!(volume.records(record).unwrap().len(), 2);
            (
                record_offset(volume, extension),
                usize::from(volume.fs.boot().bytes_per_sector),
            )
        };
        // the extension record's attribute is too short to parse
        let first = usize::from(MftRecordHeader::parse(&ext).unwrap().first_attribute_offset);
        ext[first + 4..first + 8].copy_from_slice(&1u32.to_le_bytes());
        patch_sample(&path, at, &with_fixups(ext, sector));
        let image = Arc::new(Image::open(&path).unwrap());
        let volume = &image.volumes[0];
        // the resident $DATA in the base record is found before the extension record is parsed
        assert_eq!(volume.stat(record).unwrap().size, 17);
        assert_eq!(volume.read(record, 0, 100).unwrap(), b"resident content\n");
        // a named stream is looked for in every record, so the malformed one is an error
        assert!(
            image
                .stream_reader(0, record, &Stream::Data("x".into()))
                .is_err()
        );
    }

    #[test]
    fn a_stream_name_matches_case_insensitively() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let secure = record_of(&image.volumes[0], "$Secure");
        let want = read_stream(&image, secure, &Stream::Data("$SDS".into())).unwrap();
        assert_eq!(
            read_stream(&image, secure, &Stream::Data("$sds".into())).unwrap(),
            want
        );
        let data = record_of(&image.volumes[0], "C/Users/sample/Data");
        assert_eq!(
            read_stream(&image, data, &Stream::IndexAllocation("$i30".into())),
            read_stream(&image, data, &i30())
        );
        assert!(same_name("$Sds", "$sDS"));
        assert!(!same_name("$SDS", "$SDH"));
    }

    #[test]
    fn an_empty_stream_name_is_invalid_input() {
        let (_dir, path) = sample();
        let image = Arc::new(Image::open(&path).unwrap());
        let secure = record_of(&image.volumes[0], "$Secure");
        for stream in [
            Stream::Data(String::new()),
            Stream::IndexAllocation(String::new()),
        ] {
            let error = image.stream_reader(0, secure, &stream).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput, "{stream}");
        }
    }

    #[test]
    fn stream_pieces_are_put_together_in_vcn_order() {
        let piece = |start_vcn, last_vcn| Attribute {
            type_code: ATTR_DATA,
            length: 0,
            non_resident: true,
            name: Some("$J".into()),
            flags: 0,
            attribute_id: 0,
            offset: 0,
            body: AttributeBody::NonResident {
                start_vcn,
                last_vcn,
                runs_offset: 0,
                compression_unit: 0,
                allocated_size: 0,
                real_size: 0,
                initialized_size: 0,
            },
        };
        // a stream without clusters: one piece, its last VCN -1
        let empty = piece(0, u64::MAX);
        let (runs, first) = assemble(&[], vec![(0, &empty)], "the stream").unwrap();
        assert!(runs.is_empty());
        assert_eq!(first, &empty);
        // a gap, or no piece from VCN 0
        let (a, b) = (piece(0, 3), piece(5, 9));
        let record = vec![0u8; 8];
        let error = assemble(&[record], vec![(0, &b), (0, &a)], "the stream").unwrap_err();
        assert!(error.to_string().contains("is incomplete"), "{error}");
        let error = assemble(&[], vec![(0, &b)], "the stream").unwrap_err();
        assert!(error.to_string().contains("is incomplete"), "{error}");
    }

    #[test]
    fn what_is_not_a_vhdx_or_holds_no_ntfs() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("not.vhdx");
        std::fs::write(&path, b"not a VHDX at all").unwrap();
        assert!(Image::open(&path).is_err());
        assert!(Image::open(&dir.path().join("missing.vhdx")).is_err());
    }

    #[test]
    fn primary_partition_entries() {
        let mut mbr = vec![0u8; 512];
        mbr[446 + 4] = 0x07;
        mbr[446 + 8..446 + 12].copy_from_slice(&63u32.to_le_bytes());
        mbr[446 + 12..446 + 16].copy_from_slice(&1000u32.to_le_bytes());
        mbr[446 + 16 + 4] = 0x05;
        mbr[446 + 16 + 8..446 + 16 + 12].copy_from_slice(&2048u32.to_le_bytes());
        assert_eq!(
            mbr_entries(&mbr),
            [(0x07, 63, 1000), (0x05, 2048, 0), (0, 0, 0), (0, 0, 0)]
        );
    }
}
