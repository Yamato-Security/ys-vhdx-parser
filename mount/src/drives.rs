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

//! Mapping Windows drive letters to the NTFS volumes in one disk image.
//! Registry decoding and log replay stay with the caller. The on-disk identifiers
//! match the binary data of \DosDevices\X: values in SYSTEM\MountedDevices.

use crate::image::{Image, PartitionId, ROOT_RECORD, ReparsePoint, Volume};
use std::collections::{HashMap, HashSet};
use std::io;
use std::str::FromStr;

/// One explicit drive assignment. The volume number is one-based in the same
/// order as Image::volumes, including readable NTFS partitions only.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DriveOverride {
    letter: char,
    number: usize,
}

impl FromStr for DriveOverride {
    type Err = &'static str;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        const SYNTAX: &str = "expected a drive letter and NTFS volume number, e.g. D=Volume-3";
        let Some((letter, volume)) = value.split_once('=') else {
            return Err(SYNTAX);
        };
        let [letter] = letter.as_bytes() else {
            return Err(SYNTAX);
        };
        let Some(digits) = volume.get(7..) else {
            return Err(SYNTAX);
        };
        if !letter.is_ascii_alphabetic()
            || !volume[..7].eq_ignore_ascii_case("Volume-")
            || digits.starts_with('0')
            || !digits.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(SYNTAX);
        }
        Ok(Self {
            letter: char::from(letter.to_ascii_uppercase()),
            number: digits.parse().map_err(|_| SYNTAX)?,
        })
    }
}

/// A confirmed drive letter and how it was assigned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriveLetter {
    /// Matched a unique partition identifier in the offline SYSTEM hive.
    MountedDevices(char),
    /// The analyst explicitly selected this volume.
    Manual(char),
}

impl DriveLetter {
    /// The uppercase ASCII drive letter, without a colon.
    pub fn letter(self) -> char {
        match self {
            Self::MountedDevices(c) | Self::Manual(c) => c,
        }
    }

    /// Stable label for recording the provenance of the mapping.
    pub fn source(self) -> &'static str {
        match self {
            Self::MountedDevices(_) => "MountedDevices",
            Self::Manual(_) => "Manual",
        }
    }
}

impl PartitionId {
    /// Decode a MountedDevices value for a basic MBR or GPT partition. Device paths,
    /// including optical drives, have no corresponding partition.
    pub fn from_mounted_device(bytes: &[u8]) -> Option<Self> {
        if bytes.len() == 12 {
            let signature = u32::from_le_bytes(bytes[..4].try_into().ok()?);
            let offset = u64::from_le_bytes(bytes[4..].try_into().ok()?);
            return (signature != 0 && offset != 0).then_some(Self::Mbr { signature, offset });
        }
        let guid: [u8; 16] = bytes.strip_prefix(b"DMIO:ID:")?.try_into().ok()?;
        (guid != [0; 16]).then_some(Self::Gpt(guid))
    }
}

fn resolve<'a>(
    partitions: impl Iterator<Item = Option<PartitionId>>,
    devices: impl IntoIterator<Item = (char, &'a [u8])>,
    overrides: &[DriveOverride],
) -> io::Result<Vec<Option<DriveLetter>>> {
    // One letter must name exactly one partition and vice versa. Count stale or
    // conflicting records too, before deciding which volumes are readable.
    let mut by_id = HashMap::new();
    let mut letters = HashSet::new();
    let mut repeated = HashSet::new();
    for (letter, bytes) in devices {
        if !letter.is_ascii_alphabetic() {
            continue;
        }
        let letter = letter.to_ascii_uppercase();
        if !letters.insert(letter) {
            repeated.insert(letter);
        }
        if let Some(id) = PartitionId::from_mounted_device(bytes) {
            by_id
                .entry(id)
                .and_modify(|l| *l = None)
                .or_insert(Some(letter));
        }
    }
    let mut result: Vec<_> = partitions
        .map(|id| {
            let letter = (*by_id.get(&id?)?)?;
            (!repeated.contains(&letter)).then_some(DriveLetter::MountedDevices(letter))
        })
        .collect();

    // Validate the complete set before overriding anything. Swapping two letters
    // is allowed, assigning the same letter or volume twice is not.
    let mut manual = HashSet::new();
    let mut volumes = HashSet::new();
    for &DriveOverride { letter, number } in overrides {
        if number > result.len() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "Volume-{number} is unavailable ({} readable NTFS volumes)",
                    result.len()
                ),
            ));
        }
        if !manual.insert(letter) || !volumes.insert(number) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Each drive letter and NTFS volume can be mapped only once",
            ));
        }
    }
    for slot in &mut result {
        if slot.is_some_and(|d| manual.contains(&d.letter())) {
            *slot = None;
        }
    }
    for &DriveOverride { letter, number } in overrides {
        result[number - 1] = Some(DriveLetter::Manual(letter));
    }
    Ok(result)
}

impl Image {
    /// Match (letter, binary value data) pairs from one SYSTEM\MountedDevices key.
    /// The result has one entry per readable NTFS volume in image order. Missing
    /// and ambiguous assignments are None. Manual assignments take precedence.
    pub fn drive_letters<'a>(
        &self,
        devices: impl IntoIterator<Item = (char, &'a [u8])>,
        overrides: &[DriveOverride],
    ) -> io::Result<Vec<Option<DriveLetter>>> {
        resolve(
            self.volumes.iter().map(|v| v.partition_id),
            devices,
            overrides,
        )
    }

    /// Read the SYSTEM hive and its sibling logs from the only Windows installation
    /// on this image, without following links. Skip unrelated collection trees and
    /// images without trustworthy partition identities. Multiple installations
    /// can disagree about drive letters and require explicit assignments.
    pub fn windows_system_hive(&self) -> io::Result<Option<SystemHive>> {
        if self.volumes.iter().all(|v| v.partition_id.is_none()) {
            return Ok(None);
        }
        let mut found = None;
        for volume in &self.volumes {
            let Some(config) = config_dir(volume)? else {
                continue;
            };
            let Some(record) = local_entry(volume, config, "SYSTEM", false)? else {
                continue;
            };
            if found.is_some() {
                return Err(io::Error::other(
                    "Multiple Windows SYSTEM hives in one disk image",
                ));
            }
            found = Some((volume, config, record));
        }
        let Some((volume, config, record)) = found else {
            return Ok(None);
        };
        // Bound the aggregate allocation, including when reading malformed or
        // artificially large sparse files. Read and release one image at a time.
        let mut budget = 512 * 1024 * 1024;
        let mut read = |record| {
            let size = volume.stat(record)?.size;
            if size > budget {
                return Err(io::Error::other("SYSTEM and logs exceed 512 MiB"));
            }
            budget -= size;
            let bytes = volume.read(record, 0, size as usize)?;
            if bytes.len() as u64 != size {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "Incomplete SYSTEM hive or log",
                ));
            }
            Ok(bytes)
        };
        let primary = read(record)?;
        let mut logs = Vec::new();
        for name in ["SYSTEM.LOG", "SYSTEM.LOG1", "SYSTEM.LOG2"] {
            if let Some(record) = local_entry(volume, config, name, false)? {
                let bytes = read(record)?;
                if !bytes.is_empty() {
                    logs.push((name.to_owned(), bytes));
                }
            }
        }
        Ok(Some(SystemHive { primary, logs }))
    }
}

/// Raw registry files for a caller to parse and recover using its registry reader.
pub struct SystemHive {
    pub primary: Vec<u8>,
    pub logs: Vec<(String, Vec<u8>)>,
}

fn config_dir(volume: &Volume) -> io::Result<Option<u64>> {
    let mut dir = ROOT_RECORD;
    for name in ["Windows", "System32", "config"] {
        let Some(next) = local_entry(volume, dir, name, true)? else {
            return Ok(None);
        };
        dir = next;
    }
    Ok(Some(dir))
}

fn local_entry(volume: &Volume, dir: u64, name: &str, directory: bool) -> io::Result<Option<u64>> {
    let entries = volume.list(dir)?;
    let mut matches = entries.iter().filter(|e| e.name.eq_ignore_ascii_case(name));
    let Some(entry) = matches.next() else {
        return Ok(None);
    };
    if matches.next().is_some() {
        return Err(io::Error::other("Ambiguous Windows registry path"));
    }
    let stat = volume.stat(entry.record)?;
    if entry.directory != directory || stat.directory != directory {
        return Ok(None);
    }
    if stat.reparse_point
        && !matches!(
            volume.reparse_point(entry.record)?,
            Some(ReparsePoint::LocalData(_) | ReparsePoint::Wof(_))
        )
    {
        return Ok(None);
    }
    Ok(Some(entry.record))
}

#[cfg(test)]
mod tests {
    use super::*;
    use DriveLetter::{Manual, MountedDevices};

    fn mbr(signature: u32, offset: u64) -> Vec<u8> {
        [signature.to_le_bytes().as_slice(), &offset.to_le_bytes()].concat()
    }

    #[test]
    fn mounted_devices_match_raw_partition_ids_in_any_order() {
        let guid = [
            0x32, 0x10, 0x76, 0x54, 0x98, 0xba, 0xdc, 0xfe, 1, 2, 3, 4, 5, 6, 7, 8,
        ];
        let gpt = [b"DMIO:ID:".as_slice(), &guid].concat();
        let first = mbr(0xaabb_ccdd, 0x1_1234_5000);
        let next = mbr(0xaabb_ccdd, 0x2_1234_5000);
        let stale = mbr(0xaabb_ccde, 0x1_1234_5000);
        let parts = [
            Some(PartitionId::Gpt(guid)),
            Some(PartitionId::Mbr {
                signature: 0xaabb_ccdd,
                offset: 0x2_1234_5000,
            }),
            None,
            Some(PartitionId::Mbr {
                signature: 0xaabb_ccdd,
                offset: 0x1_1234_5000,
            }),
        ];
        let entries = [
            ('c', first.as_slice()),
            ('D', next.as_slice()),
            ('X', stale.as_slice()),
            ('Z', b"\\??\\CDROM#driver"),
            ('F', gpt.as_slice()),
        ];
        assert_eq!(
            resolve(parts.into_iter(), entries, &[]).unwrap(),
            [
                Some(MountedDevices('F')),
                Some(MountedDevices('D')),
                None,
                Some(MountedDevices('C'))
            ]
        );
    }

    #[test]
    fn conflicts_and_zero_or_unrecognized_ids_do_not_produce_letters() {
        let a = mbr(1, 512);
        let b = mbr(2, 512);
        let parts = [
            PartitionId::from_mounted_device(&a),
            PartitionId::from_mounted_device(&b),
        ];
        for entries in [
            [('D', a.as_slice()), ('d', b.as_slice())],
            [('D', a.as_slice()), ('E', a.as_slice())],
            [('D', a.as_slice()), ('D', b"device")],
        ] {
            assert_eq!(
                resolve(parts.into_iter(), entries, &[]).unwrap(),
                [None, None]
            );
        }
        for invalid in [
            mbr(0, 512),
            mbr(1, 0),
            [b"DMIO:ID:".as_slice(), &[0; 16]].concat(),
            vec![3; 24],
            vec![3; 11],
        ] {
            assert_eq!(PartitionId::from_mounted_device(&invalid), None);
        }
    }

    #[test]
    fn overrides_replace_both_sides_of_an_assignment_and_reject_conflicts() {
        let a = mbr(1, 512);
        let b = mbr(1, 1024);
        let parts = [
            PartitionId::from_mounted_device(&a),
            PartitionId::from_mounted_device(&b),
            None,
        ];
        let entries = [('C', a.as_slice()), ('D', b.as_slice())];
        let run = |args: &[&str]| {
            let overrides = args.iter().map(|s| s.parse().unwrap()).collect::<Vec<_>>();
            resolve(parts.into_iter(), entries, &overrides)
        };
        assert_eq!(
            run(&["d=volume-1"]).unwrap(),
            [Some(Manual('D')), None, None]
        );
        assert_eq!(
            run(&["D=Volume-1", "C=Volume-2", "X=Volume-3"]).unwrap(),
            [Some(Manual('D')), Some(Manual('C')), Some(Manual('X'))]
        );
        assert!(run(&["D=Volume-1", "d=Volume-2"]).is_err());
        assert!(run(&["C=Volume-2", "D=Volume-2"]).is_err());
        assert!(run(&["C=Volume-4"]).is_err());
        for invalid in [
            "",
            "D",
            "1=Volume-1",
            "D=Volume-0",
            "D=1",
            "D=Volume-01",
            "D=Volume-+1",
            "C=Volum日本",
            "D=Volume-1/..",
            "D=Volume-9999999999999999999999999",
        ] {
            assert!(invalid.parse::<DriveOverride>().is_err(), "{invalid}");
        }
    }
}
