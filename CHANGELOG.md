# Changes

## 1.5.0 - 2026-12-18

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.5.0. The VHDX reader itself is unchanged.

- `ys-vhdx-mount`: match Windows drive letters to MBR and GPT partitions in offline images. Callers can read the SYSTEM hive and logs, supply recovered `MountedDevices` values and override specific drive assignments. Ambiguous or damaged identifiers leave the volume unlettered.

## 1.4.0 - 2026-12-16

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.4.0. The VHDX reader itself is unchanged.

- `ys-vhdx-mount`: read local WOF file-provider data by chunk in NTFS images and Linux FUSE. Support XPRESS4K, XPRESS8K, XPRESS16K and LZX.
- `ys-vhdx-mount`: expose app execution alias buffers as metadata and refuse to open aliases or unsupported reparse points as ordinary files.
- `ys-vhdx-mount`: read files and folders of other reparse providers, such as downloaded OneDrive files, when their unnamed stream is completely stored on the volume. Links, junctions, mount points and online-only files stay unreadable.
- `ys-vhdx-mount`: report a missing first NTFS data extent as an error so a damaged file cannot be collected as a valid empty file.
- `ys-vhdx-mount`: return logical zeros for uninitialized LZNT1 ranges without decoding stale clusters.
- `ys-vhdx-mount`: update the Linux FUSE adapter to fuser 0.20 and refresh compatible locked dependencies.
- `ys-vhdx-mount`: report partitions that extend beyond the disk image while keeping readable NTFS evidence available.
- `ys-vhdx-mount`: read MFT and directory index records on native 4 KiB-sector NTFS volumes.
- `ys-vhdx-mount`: expose the NTFS logical sector size and reparse-point status to image collectors.

## 1.3.0 - 2026-12-09

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.3.0. The VHDX reader itself is unchanged.

- `ys-vhdx-mount`: `Image::problems` now lists the partitions the reader can't open:
  BitLocker-encrypted volumes, including BitLocker To Go volumes with a FAT discovery header,
  ReFS volumes, and partitions whose boot sector can't be read, with the read error. Each is
  named by its byte offset. These partitions were passed over silently, so a disk with an
  encrypted system volume and an NTFS recovery partition opened as if the recovery partition
  were its only Windows volume. Readable NTFS volumes on the same disk still open.
- `ys-vhdx-mount`: a disk with no readable NTFS volume gives an error that names those
  partitions instead of "no NTFS volume found".
- `ys-vhdx-mount`: a BitLocker, BitLocker To Go or ReFS volume without a partition table is no
  longer read as an MBR. Its boot sector also ends in `55 AA`.
- `ys-vhdx-mount`: update `ntfs-core` to 0.10.0, `fuser` to 0.19.0, `ctrlc` to 3.5.4 and the
  test dependency `sha2` to 0.11.3, and refresh the lockfile. With fuser 0.19, unmounting as root
  is lazy, as it already was for other users.

## 1.2.0 - 2026-11-29

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.2.0. The VHDX reader itself is unchanged.

- `ys-vhdx-mount`: list only the INDX blocks of a directory's `$INDEX_ALLOCATION` that its
  `$BITMAP:$I30` marks as in use. NTFS clears the bit of a freed block but leaves the block and
  its old entries on disk, so deleted files were listed, and staged by Juntei, as if they still
  existed. The index block size now comes from the directory's `$INDEX_ROOT` instead of the boot
  sector. A block marked in use without an `INDX` signature, or a bitmap shorter than the index,
  is an error. `Image::stream_reader` still reads the whole raw stream, freed blocks included.
- `ys-vhdx-mount`: `Volume::index_allocation_bitmap` returns a named index's block size and
  allocation bitmap, and `image::Stream` gains `IndexRoot` and `Bitmap`, so forensic readers can
  tell entries in freed blocks from live ones.
- The CLA check no longer needs a signature record for the CLA recipients' own accounts,
  @Shirofune-Security and @YamatoSecurity. Every other author still does.

## 1.1.0 - 2026-11-29

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.1.0. The VHDX reader itself is unchanged.

- `ys-vhdx-mount`: `image::Image::stream_reader` opens a named stream of a record for streaming
  reads, chosen with `image::Stream`: a named `$DATA` stream such as `$Extend\$UsnJrnl:$J` or
  `$Secure:$SDS`, or a directory's `$INDEX_ALLOCATION:$I30` as its INDX records are on disk,
  without fixups applied. The name is matched case-insensitively, as NTFS does; an empty name
  is an `InvalidInput` error. A stream split across extension records named by an
  `$ATTRIBUTE_LIST` is read whole; sparse runs and the part past its initialized size read as
  zeros, sparse runs without reading the disk. A record without the stream gives `None`. Only a file's
  unnamed `$DATA` stream could be read, so Juntei's image staging had none of these.

- `ys-vhdx-mount`: list every entry of a directory whose `$INDEX_ALLOCATION` is in MFT extension
  records named by its `$ATTRIBUTE_LIST`, in one or more pieces, as Windows stores the index of a
  large or often changed directory. Such directories listed only their `$INDEX_ROOT` entries,
  without an error: on a public Windows XP image, `WINDOWS\system32` showed 2 of its 1,976
  entries. An index that can't be read whole is now an error rather than a shorter listing.
  (Juntei #160)

- Make `ys-vhdx-mount::image` available on Linux, macOS, and Windows, including NTFS
  traversal and seekable `Image::file_reader` streams. Direct reads require no FUSE
  driver, mount helper, administrator privileges, or temporary extraction. Linux
  FUSE mounting remains available through `image_mount`.

- Reject invalid logical sector sizes in `Image::from_disk` and check MBR/EBR byte-range
  arithmetic so malformed geometry returns an error instead of panicking or wrapping.
- Keep FUSE mount ownership shared with registered unmount handles instead of moving it
  into `BackgroundSession`. Interrupt callbacks now actually detach mounted images;
  mount creation/registration is serialized with interrupt cleanup and process exit.

- `ys-vhdx-mount`: `image::Image::from_disk` opens the NTFS volumes of a disk that the caller
  reads from any other container (any `Read + Seek + Send`), such as an E01 image, and
  `image_mount::mount_image` mounts an opened image. A disk that is a single NTFS volume
  without a partition table is one volume, as for VHDX. (Juntei #140)

- `ys-vhdx-mount` is available under RPL-1.5 OR AGPL-3.0-only.
- Contributions now need the [CLA](CLA.md), checked by the `cla/required` status (see
  [CONTRIBUTING.md](CONTRIBUTING.md)). Refresh the lockfile's dependency versions.

## 1.0.0 - 2026-11-07

- Version both `ys-vhdx-parser` and `ys-vhdx-mount` as 1.0.0 through shared workspace metadata.
- Use Rust edition 2024 and Cargo resolver 3 for both crates.
- Update dependency requirements and the lockfile, including `forensic-vfs` 0.10 and
  `sha2` 0.11. Rust 1.88 or newer is required, matching the updated hash dependency.

## Initial import

- Preserve the `vhdx-core` 0.4.1 reader and tests as `ys-vhdx-parser`.
- Extract Juntei's read-only NTFS/FUSE implementation into `ys-vhdx-mount`, including
  bounded deferred decompression, checked partition offsets, cycle detection,
  partial-volume diagnostics and precise FILETIME conversion.
- Keep the component licenses and original public test-data attribution.
