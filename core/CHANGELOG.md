# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [1.5.0] - 2026-12-18

- Adopt shared workspace version 1.5.0. No changes to the VHDX reader.

## [1.4.0] - 2026-12-16

- Adopt shared workspace version 1.4.0. No changes to the VHDX reader.

## [1.3.0] - 2026-12-09

- Adopt shared workspace version 1.3.0. No changes to the VHDX reader.

## [1.2.0] - 2026-11-29

- Adopt shared workspace version 1.2.0. No changes to the VHDX reader.

## [1.1.0] - 2026-11-29

- Adopt shared workspace version 1.1.0. No changes to the VHDX reader.

## [1.0.0] - 2026-11-07

- Adopt shared workspace version 1.0.0 and Rust edition 2024.
- Update dependencies, including `forensic-vfs` 0.10, and require Rust 1.88 or newer.

## [0.4.1](https://github.com/SecurityRonin/vhdx-forensic/compare/vhdx-core-v0.4.0...vhdx-core-v0.4.1) - 2026-08-07

### Fixed

- *(docs)* repair intra-doc links the rustdoc gate rejects

## [0.4.0](https://github.com/SecurityRonin/vhdx-forensic/compare/vhdx-core-v0.3.1...vhdx-core-v0.4.0) - 2026-08-05

### Fixed

- *(core)* reject malformed payload BAT entries
- *(core)* correct payload-state routing and batch partial-block reads
- *(core)* honor partial-block sector bitmaps
