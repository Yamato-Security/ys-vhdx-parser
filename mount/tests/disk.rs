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

//! A disk read by the caller (`Image::from_disk`): the whole disk with its partition table, and a
//! single volume without one, read as the VHDX itself is.

use std::fs;
use std::io::{self, Cursor, Read, Seek, SeekFrom};
use std::path::{Path, PathBuf};
use ys_vhdx_mount::image::{Image, ROOT_RECORD, Volume};

/// The fixture's VHDX, decompressed into `directory`.
fn sample(directory: &Path) -> PathBuf {
    let image = directory.join("sample.vhdx");
    let fixture = fs::File::open(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("test_files/vhdx/sample.vhdx.gz"),
    )
    .unwrap();
    std::io::copy(
        &mut flate2::read::GzDecoder::new(fixture),
        &mut fs::File::create(&image).unwrap(),
    )
    .unwrap();
    image
}

/// The content of the file at `path` (names separated by `/`) in `volume`.
fn read_file(volume: &Volume, path: &str) -> Vec<u8> {
    let mut record = ROOT_RECORD;
    for name in path.split('/') {
        record = volume.lookup(record, name).unwrap().unwrap().record;
    }
    let size = volume.stat(record).unwrap().size;
    volume
        .read(record, 0, usize::try_from(size).unwrap())
        .unwrap()
}

#[test]
fn a_collection_container_does_not_take_its_inner_windows_drive_letter() {
    let directory = tempfile::tempdir().unwrap();
    let image = Image::open(&sample(directory.path())).unwrap();
    // This image contains C/Windows rather than Windows at the partition root.
    assert!(image.windows_system_hive().unwrap().is_none());
    assert_eq!(image.drive_letters([], &[]).unwrap(), [None]);
    let manual = ["D=Volume-1".parse().unwrap()];
    let drive = image.drive_letters([], &manual).unwrap()[0].unwrap();
    assert_eq!(drive.letter(), 'D');
    assert_eq!(drive.source(), "Manual");
}

#[test]
fn a_disk_from_another_reader_reads_as_the_vhdx_does() {
    let directory = tempfile::tempdir().unwrap();
    let path = sample(directory.path());
    let opened = Image::open(&path).unwrap();
    let mut disk = Vec::new();
    vhdx::VhdxReader::open(&path)
        .unwrap()
        .read_to_end(&mut disk)
        .unwrap();
    assert_eq!(disk.len() as u64, opened.size);

    let from_disk =
        Image::from_disk(Box::new(Cursor::new(disk.clone())), opened.size, 512).unwrap();
    assert_eq!(from_disk.size, opened.size);
    let layout = |image: &Image| -> Vec<(u64, u64)> {
        image.volumes.iter().map(|v| (v.start, v.len)).collect()
    };
    assert_eq!(layout(&from_disk), layout(&opened));
    let file = "C/Users/sample/Data/fragmented.bin";
    assert_eq!(
        read_file(&from_disk.volumes[0], file),
        read_file(&opened.volumes[0], file)
    );

    // An image of the volume alone, without a partition table, is one volume from byte 0.
    let volume = &opened.volumes[0];
    let start = usize::try_from(volume.start).unwrap();
    let end = start + usize::try_from(volume.len).unwrap();
    let alone = disk[start..end].to_vec();
    let from_volume = Image::from_disk(Box::new(Cursor::new(alone)), volume.len, 512).unwrap();
    assert_eq!(layout(&from_volume), [(0, volume.len)]);
    assert_eq!(
        read_file(&from_volume.volumes[0], "C/Users/sample/Data/small.txt"),
        b"resident content\n"
    );
}

#[test]
fn a_disk_without_ntfs_is_refused() {
    let zeros = vec![0_u8; 1 << 20];
    let error = Image::from_disk(Box::new(Cursor::new(zeros)), 1 << 20, 512)
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "no NTFS volume found");
}

/// A disk image with an MBR whose partitions start at the given sectors, each holding a boot
/// sector with the given OEM ID.
fn mbr_disk(partitions: &[(u32, &[u8; 8])]) -> Vec<u8> {
    let mut disk = vec![0_u8; 1 << 20];
    disk[510..512].copy_from_slice(&[0x55, 0xAA]);
    for (i, (lba, oem)) in partitions.iter().enumerate() {
        let entry = &mut disk[446 + 16 * i..446 + 16 * (i + 1)];
        entry[4] = 0x07;
        entry[8..12].copy_from_slice(&lba.to_le_bytes());
        entry[12..16].copy_from_slice(&256_u32.to_le_bytes());
        let boot = *lba as usize * 512;
        disk[boot + 3..boot + 11].copy_from_slice(*oem);
        disk[boot + 510..boot + 512].copy_from_slice(&[0x55, 0xAA]);
    }
    disk
}

#[test]
fn a_disk_with_only_bitlocker_or_refs_volumes_names_them() {
    let disk = mbr_disk(&[(128, b"-FVE-FS-"), (512, b"ReFS\0\0\0\0")]);
    let error = Image::from_disk(Box::new(Cursor::new(disk)), 1 << 20, 512)
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "partition at byte 65536: BitLocker-encrypted volume, which can't be read without \
         decrypting it; partition at byte 262144: ReFS volume, which this reader doesn't support"
    );
}

#[test]
fn a_bitlocker_volume_without_a_partition_table_is_not_read_as_an_mbr() {
    // A BitLocker boot sector also ends in 55 AA. Its boot code must not be taken for
    // partition entries.
    let mut volume = vec![0_u8; 1 << 20];
    volume[3..11].copy_from_slice(b"-FVE-FS-");
    volume[446..510].fill(0x07);
    volume[510..512].copy_from_slice(&[0x55, 0xAA]);
    let error = Image::from_disk(Box::new(Cursor::new(volume)), 1 << 20, 512)
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "partition at byte 0: BitLocker-encrypted volume, which can't be read without \
         decrypting it"
    );
}

// BitLocker To Go discovery header, from the libbde on-disk format specification.
// The same OEM ID and FAT32 marker also occur on ordinary, unencrypted media.
fn discovery_boot_sector() -> [u8; 512] {
    let mut boot = [0; 512];
    boot[3..11].copy_from_slice(b"MSWIN4.1");
    boot[82..90].copy_from_slice(b"FAT32   ");
    boot[424..440].copy_from_slice(&[
        0x3b, 0xd6, 0x67, 0x49, 0x29, 0x2e, 0xd8, 0x4a, 0x83, 0x99, 0xf6, 0xa3, 0x39, 0xe3, 0xd0,
        0x01,
    ]);
    boot[510..512].copy_from_slice(&[0x55, 0xaa]);
    boot
}

#[test]
fn bitlocker_to_go_is_recognized_with_and_without_a_partition_table() {
    let mut boot = discovery_boot_sector();
    boot[446..510].fill(0x07); // Boot code on a standalone volume is not an MBR.
    let mut disk = mbr_disk(&[(128, b"MSWIN4.1")]);
    let offset = 128 * 512;
    disk[offset..offset + 512].copy_from_slice(&boot);
    for (bytes, start) in [(boot.to_vec(), 0), (disk, offset)] {
        let len = bytes.len() as u64;
        let error = Image::from_disk(Box::new(Cursor::new(bytes)), len, 512)
            .err()
            .unwrap();
        assert!(
            error
                .to_string()
                .starts_with(&format!("partition at byte {start}: BitLocker To Go")),
            "{error}"
        );
    }
}

#[test]
fn a_fat_oem_or_a_guid_alone_is_not_bitlocker_to_go() {
    for damage_oem in [false, true] {
        let mut boot = discovery_boot_sector();
        if damage_oem {
            boot[3..11].copy_from_slice(b"MSDOS5.0");
        } else {
            boot[439] ^= 1;
        }
        let mut disk = mbr_disk(&[(128, b"MSWIN4.1")]);
        disk[65536..65536 + 512].copy_from_slice(&boot);
        let error = Image::from_disk(Box::new(Cursor::new(disk)), 1 << 20, 512)
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "no NTFS volume found");
    }
}

struct BadSector {
    disk: Cursor<Vec<u8>>,
    start: u64,
}

impl Seek for BadSector {
    fn seek(&mut self, pos: SeekFrom) -> io::Result<u64> {
        self.disk.seek(pos)
    }
}

impl Read for BadSector {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let pos = self.disk.position();
        if pos < self.start + 512 && pos.saturating_add(buf.len() as u64) > self.start {
            return Err(io::Error::other("fixture sector CRC error"));
        }
        self.disk.read(buf)
    }
}

#[test]
fn an_unreadable_partition_is_reported_and_the_next_ntfs_volume_still_opens() {
    let directory = tempfile::tempdir().unwrap();
    let mut disk = Vec::new();
    vhdx::VhdxReader::open(&sample(directory.path()))
        .unwrap()
        .read_to_end(&mut disk)
        .unwrap();
    // Move the sample's NTFS entry to slot two. Slot one describes an unreadable sector
    // in the gap before the NTFS volume.
    disk.copy_within(446..462, 462);
    disk[446 + 8..446 + 12].copy_from_slice(&16u32.to_le_bytes());
    disk[446 + 12..462].copy_from_slice(&1u32.to_le_bytes());
    let size = disk.len() as u64;
    let reader = BadSector {
        disk: Cursor::new(disk),
        start: 8192,
    };
    let image = Image::from_disk(Box::new(reader), size, 512).unwrap();
    assert_eq!(image.volumes.len(), 1);
    assert_eq!(image.problems.len(), 1);
    assert!(image.problems[0].contains("partition at byte 8192"));
    assert!(image.problems[0].contains("fixture sector CRC error"));
    assert_eq!(
        read_file(&image.volumes[0], "C/Users/sample/Data/small.txt"),
        b"resident content\n"
    );
}

#[test]
fn file_readers_stream_and_seek_each_ntfs_storage_layout() {
    use std::io::{Seek, SeekFrom};
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let path = sample(directory.path());
    let original = fs::read(&path).unwrap();
    let image = Arc::new(Image::open(&path).unwrap());
    for file in [
        "small.txt",
        "fragmented.bin",
        "sparse.bin",
        "compressed/text.log",
    ] {
        let name = format!("C/Users/sample/Data/{file}");
        let expected = read_file(&image.volumes[0], &name);
        let mut record = ROOT_RECORD;
        for part in name.split('/') {
            record = image.volumes[0]
                .lookup(record, part)
                .unwrap()
                .unwrap()
                .record;
        }
        let mut stream = image.file_reader(0, record).unwrap();
        let mut model = Cursor::new(expected.clone());
        assert_eq!(stream.len(), expected.len() as u64);
        for (seek, length) in [
            (SeekFrom::Start(0), 4096),
            (SeekFrom::Start(7), 17),
            (SeekFrom::End(-5), 16),
            (SeekFrom::Current(-2), 2),
            (SeekFrom::Start(stream.len() + 10), 100),
        ] {
            assert_eq!(stream.seek(seek).unwrap(), model.seek(seek).unwrap());
            let mut actual = vec![0; length];
            let mut wanted = vec![0; length];
            let got = stream.read(&mut actual).unwrap();
            let want = model.read(&mut wanted).unwrap();
            assert_eq!(got, want, "{file}");
            assert_eq!(&actual[..got], &wanted[..want], "{file}");
        }
        assert!(
            stream
                .seek(SeekFrom::End(-((stream.len() as i64) + 1)))
                .is_err()
        );
        stream.rewind().unwrap();
        let mut all = Vec::new();
        stream.read_to_end(&mut all).unwrap();
        assert_eq!(all, expected, "{file}");
    }
    assert!(image.file_reader(usize::MAX, ROOT_RECORD).is_err());
    assert!(image.file_reader(0, ROOT_RECORD).is_err());
    assert_eq!(original, fs::read(&path).unwrap());
}

#[test]
fn independent_readers_keep_the_image_alive_and_are_sendable() {
    use std::sync::Arc;
    let directory = tempfile::tempdir().unwrap();
    let path = sample(directory.path());
    let image = Arc::new(Image::open(&path).unwrap());
    let mut record = ROOT_RECORD;
    for part in "C/Users/sample/Data/small.txt".split('/') {
        record = image.volumes[0]
            .lookup(record, part)
            .unwrap()
            .unwrap()
            .record;
    }
    let mut first = image.file_reader(0, record).unwrap();
    let mut second = image.file_reader(0, record).unwrap();
    drop(image);
    let worker = std::thread::spawn(move || {
        let mut data = Vec::new();
        first.read_to_end(&mut data).unwrap();
        data
    });
    let mut data = Vec::new();
    second.read_to_end(&mut data).unwrap();
    assert_eq!(data, b"resident content\n");
    assert_eq!(worker.join().unwrap(), data);
}

#[test]
fn native_4kn_records_and_directory_indexes_use_the_ntfs_fixup_stride() {
    let mut bytes = Vec::new();
    flate2::read::GzDecoder::new(&include_bytes!("../test_files/vhdx/ntfs-4kn.dd.gz")[..])
        .read_to_end(&mut bytes)
        .unwrap();
    let len = bytes.len() as u64;
    let short = len - 8192;
    let truncated = Image::from_disk(Box::new(Cursor::new(bytes.clone())), short, 4096).unwrap();
    assert!(
        truncated
            .problems
            .iter()
            .any(|p| p.contains("NTFS declares"))
    );
    let image = Image::from_disk(Box::new(Cursor::new(bytes)), len, 4096).unwrap();
    assert!(image.problems.is_empty(), "{:?}", image.problems);
    let volume = &image.volumes[0];
    assert_eq!(volume.bytes_per_sector(), 4096);
    let entries = volume.list(ROOT_RECORD).unwrap();
    assert_eq!(
        entries
            .iter()
            .filter(|e| e.name.starts_with("entry-"))
            .count(),
        64
    );
    assert_eq!(read_file(volume, "entry-63.txt"), b"Kumade review marker\n");
}

#[test]
fn partitions_partly_or_entirely_beyond_the_image_are_reported() {
    let mut bytes = mbr_disk(&[(128, b"MSDOS5.0"), (512, b"MSDOS5.0")]);
    bytes.truncate(129 * 512);
    let len = bytes.len() as u64;
    let error = Image::from_disk(Box::new(Cursor::new(bytes)), len, 512)
        .err()
        .unwrap()
        .to_string();
    assert!(
        error.contains(
            "partition at byte 65536: partition table declares 131072 bytes, but only 512"
        ),
        "{error}"
    );
    assert!(
        error.contains(
            "partition at byte 262144: partition table declares 131072 bytes, but only 0"
        ),
        "{error}"
    );
}
