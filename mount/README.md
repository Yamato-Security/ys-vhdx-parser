# ys-vhdx-mount

Cross-platform read-only NTFS image access and Linux FUSE mounting for Yamato Security's [VHDX SDK](../README.md), extracted
from Juntei PR #135. `image::Image` and its file readers are available on Linux, macOS, and Windows.
Only the FUSE mounting API requires Linux. This crate is dual-licensed under **RPL-1.5 OR AGPL-3.0-only**, at your choice; see
[LICENSE](LICENSE) and [LICENSE-AGPL-3.0](LICENSE-AGPL-3.0). The AGPL alternative lets
Hayabusa reuse the same read-only mounting implementation.

- `image::Image::open`: read VHDX and discover NTFS volumes; inspect `problems` for
  unreadable partition boot sectors (byte offset and read error), damaged NTFS volumes,
  and unsupported BitLocker, BitLocker To Go, or ReFS volumes.
- `image::Image::from_disk`: the same for a disk that the caller reads from another
  container (an E01 image, for example), given as any `Read + Seek + Send`. Logical
  sector sizes are powers of two from 512 through 4096 bytes; smaller supplied values
  retain the default of 512 bytes. Invalid geometry returns an error.
- `image::Image::file_reader`: open a seekable, read-only stream without mounting or extracting a file.
- `image::Image::stream_reader`: the same for a named stream of a record, chosen with
  `image::Stream`: a named `$DATA` stream (`$UsnJrnl:$J`, `$Secure:$SDS`) or a directory's
  `$INDEX_ALLOCATION:$I30`, its INDX records as on disk. `None` when the record has no such stream.
- `image::Volume`: enumerate files, read standard-information timestamps and serve
  arbitrary-offset resident, fragmented, sparse and compressed content.
- `image_mount::new_session`: construct a read-only FUSE session.
- `image_mount::mount`: start a background mount, returned as `Mounted`.
- `image_mount::mount_image`: the same for an `Image` opened with `from_disk`.
- `Mounted::unmount`: unmount and join the worker threads; dropping it also unmounts.
- `image_mount::unmount_on_interrupt`: opt in to a process-wide signal handler.

## Offline Windows drive letters

`Volume::partition_id` identifies a basic partition using its MBR disk signature and
absolute byte offset or its unique GPT partition GUID. The GPT header and entry array
must pass their CRC checks. Damaged or duplicate identifiers and bare NTFS volumes
remain readable without an automatic drive assignment.

`Image::windows_system_hive` reads a single installation's `Windows/System32/config/SYSTEM`
and sibling logs into memory, up to 512 MiB combined. It never follows links or
searches nested collection directories. Parse those files with a registry reader,
replay a dirty hive, and pass the drive letters and binary `MountedDevices` values to
`Image::drive_letters`. The [registry format reference](https://github.com/libyal/winreg-kb/blob/main/docs/sources/system-keys/Mounted-devices.md)
describes the `\DosDevices\X:` records. Skip automatic assignments when the hive is
unrecoverable or more than one installation is present.

The returned slots follow `Image::volumes` in order. An explicit `DriveOverride` such as
`D=Volume-3` selects the third readable NTFS volume. The assignment replaces a previous
match on either side, including an automatic match. Reusing a letter or volume in two
overrides is an error. `DriveLetter::source()` records `MountedDevices` or `Manual`.

## Mounting

FUSE 3 and `/dev/fuse` are required only for mounting; direct image and NTFS file reads need no driver, mount helper, or administrator privileges. Do not install multiple process-wide
interrupt handlers. Mount creation and registration are synchronized with the handler;
registered handles remain usable after the worker starts. `Mounted::unmount` also works
when a callback has already detached the image. The CLI and orchestration remain in Juntei.

The VHDX reader is the workspace's `ys-vhdx-parser`; `ntfs-core`, `fuser` and `ctrlc`
provide NTFS decoding, the FUSE protocol and signal delivery respectively. Source
images are opened read-only and writes through the mount are refused.

## Reparse metadata and logical reads

`Volume::stat` keeps `reparse_point` set for compressed files. Call
`Volume::reparse_point(record)` to distinguish the following cases.

- `ReparsePoint::Wof` indicates a local [WOF file provider](https://learn.microsoft.com/en-us/windows/win32/api/wofapi/ns-wofapi-wof_file_compression_info_v1).
  `Image::file_reader`, `Volume::read` and Linux FUSE return the logical file.
  XPRESS4K, XPRESS8K, XPRESS16K and LZX are supported. Seek reads decode only
  overlapping chunks, in batches of up to 64. The original compressed bytes
  remain available through `Image::stream_reader` with `Stream::Data("WofCompressedData".into())`.
- `ReparsePoint::AppExecLink` returns the original reparse buffer for a
  Windows app execution alias. Save it separately as metadata if needed.
- `ReparsePoint::LocalData` carries another provider's tag on a record whose
  unnamed stream is completely stored on the volume, such as a downloaded
  OneDrive file or a OneDrive folder. Reads return that stream, and a
  directory's own index lists its children. The provider is never called.
- `ReparsePoint::Other` identifies a link, junction or mount point, a tag whose
  data isn't all on the volume (an online-only OneDrive file, deduplicated or
  WIM-backed data), or a flag-only entry without a tag. A sparse range or
  LZNT1 compression is treated as data that may be missing.

Alias and `Other` file opens fail. No target paths are resolved. When walking
a tree, skip directories whose reparse point is `Other`; their targets are
elsewhere. Malformed metadata and damaged compressed chunks return errors. A
successful range read checks the chunks it touches and does not verify the
integrity of the rest of the file. Uninitialized LZNT1 data reads as logical
zeros, even when the underlying clusters contain stale bytes.
