[English](README.md) | [ภาษาไทย](README.th.md)

# darwinZ

A lightweight, portable Windows 10/11 x64 desktop utility for inspecting downloaded files—computing offline cryptographic hashes, verifying them against published references, and optionally querying existing VirusTotal reports (BYOK).

![darwinZ Main Window](docs/images/darwinz-main.png)

## Key Features
- **Portable Single-File Executable**: Run `release/darwinZ.exe` directly from a local folder or USB drive—no `.NET` installation or registry changes required.
- **Single-Pass Offline Hashing**: Computes **MD5**, **SHA-1**, and **SHA-256** simultaneously in one streaming read.
- **Reference Hash Verification**: Supports bare hex, labeled (`SHA-256: ...`), GNU, and BSD checksum lines with **Match**, **Mismatch**, **Conflict**, and **Not provided** states.
- **Floating Drop Icon**: Minimizing the window displays a compact always-on-top drop target; drop files or click to restore.
- **Optional VirusTotal Lookup (BYOK)**: Explicit, user-initiated `GET /api/v3/files/{sha256}` using your own API key, with Windows DPAPI (`CurrentUser`) storage.

## Quick Start
1. Download or build `release/darwinZ.exe` and verify its SHA-256 against `release/SHA256SUMS`.
2. Launch `darwinZ.exe` and drag-and-drop files onto the window (or click **Add files**).
3. See [User Guide (EN)](docs/USER_GUIDE.md) | [คู่มือผู้ใช้ (TH)](docs/USER_GUIDE.th.md) for full instructions.

## Documentation
- [User Guide (English)](docs/USER_GUIDE.md) | [คู่มือผู้ใช้ (ภาษาไทย)](docs/USER_GUIDE.th.md)
- [Installation](docs/INSTALL.md) | [Architecture](docs/ARCHITECTURE.md) | [Development](docs/DEVELOPMENT.md) | [Testing](docs/TESTING.md) | [Security](SECURITY.md)

## Security & Non-Goals
- **Evidence, not an antivirus**: Matching hashes prove integrity against the supplied reference only; VirusTotal reports are historical observations, not a safety guarantee.
- **No file uploads or telemetry**: Only the computed SHA-256 hash is sent when you explicitly click **Check VirusTotal**.

## Author
- **Offy-** — [GitHub Repositories](https://github.com/dejchai?tab=repositories)
