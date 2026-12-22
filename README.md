[English](README.md) | [ภาษาไทย](README.th.md)

# darwinZ

![Windows 10/11](https://img.shields.io/badge/Windows-10%2F11-0078D4)
![x64 portable](https://img.shields.io/badge/x64-portable-555555)
[![MIT License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

darwinZ is a portable Windows desktop utility for offline file hashing and reference verification, with optional, user-initiated VirusTotal report lookup using your own API key.

![darwinZ main application window](docs/images/darwinZ-main.png)

*The main window: file queue, computed hashes, reference verification, and optional VirusTotal results.*

## Portable installation

1. Copy `release/darwinZ.exe` to a local folder or removable drive.
2. Optionally verify the download:

   ```powershell
   Get-FileHash .\release\darwinZ.exe -Algorithm SHA256
   Get-Content .\release\SHA256SUMS
   ```

   Compare the printed SHA-256 value with `release/SHA256SUMS`.
3. Run `darwinZ.exe`. No .NET runtime installation or Windows registry changes are required for the provided self-contained x64 build.

## Quick Start

1. Add files by dragging them onto the main window or using **Add files**.
2. darwinZ computes MD5, SHA-1, and SHA-256 in one streaming pass.
3. Paste a reference when available and select **Apply**:
   - bare hexadecimal hashes;
   - labeled values such as `SHA-256: <hex>`;
   - GNU-style checksum lines;
   - BSD-style `SHA256 (<filename>) = <hex>` lines.
4. Review the per-algorithm and aggregate integrity status.

When the main window is minimized, darwinZ can show a floating, always-on-top drop target at the lower-right of the primary work area. Drop files onto it or click it to restore the main window.

> Hash matching confirms agreement with the reference text supplied. It does not establish the trustworthiness or safety of the file or its source.

## Hash and reference verification

- **MD5** and **SHA-1** are legacy fingerprints.
- **SHA-256** is preferred when a trusted publisher or trusted signed reference is available.
- `Match`, `Mismatch`, `Conflict`, and `Not provided` describe the relationship between computed and supplied references.
- Multiple reference values can be entered; `darwinZ05.png` demonstrates matching MD5, SHA-1, and SHA-256 values.

<details>
<summary>Multiple-hash verification screenshot</summary>

![Multiple hash values matching a reference set](docs/images/darwinZ05.png)

*Multiple reference hashes applied to one file; each supported algorithm can show a Match status.*

</details>

## VirusTotal: BYOK, limits, and offline use

VirusTotal lookup is optional and bring-your-own-key (BYOK). Open **Settings**, enter your personal VirusTotal API v3 key, and optionally select **Remember on this PC (DPAPI)**. Saving encrypts the key with Windows DPAPI for the current Windows user and stores it at `%LOCALAPPDATA%\darwinZ\vtkey.bin`; **Forget** removes it from memory and deletes the persisted blob. A key can also remain session-only.

<details>
<summary>BYOK configuration screenshot</summary>

![VirusTotal BYOK settings](docs/images/darwinZ04.png)

*VirusTotal API-key configuration, with optional DPAPI persistence for the current Windows user.*

</details>

Before a lookup, darwinZ asks for confirmation and sends only the computed SHA-256 hash to VirusTotal; it does not upload file bytes or send the filename/path in that request. Hashing and reference verification work offline without a key or network connection.

The implemented public-API client applies a 15-second minimum request interval, at most 4 requests in a rolling 60-second window, 500 requests per UTC day, a 10-minute in-session cache, and request timeout/rate-limit handling. Provider plans, quotas, account permissions, and availability can change.

### Understanding 1/73 versus 1/67

The screenshots can show:

- darwinZ: **1 / 73** (as in `darwinZ02.png`).
- VirusTotal web: **1 / 67** (as in `darwinZ01.png`).

These are not necessarily the same denominator or the same report snapshot. The verified darwinZ implementation parses VirusTotal `last_analysis_stats`, counts `malicious` for the numerator, and computes the denominator by summing every numeric `last_analysis_stats` category. It is therefore a **malicious / sum-of-returned-stat-categories** value. The VirusTotal website uses its own report and vendor-analysis presentation. Its 67 shown in the screenshot is not documented here as an identical category sum, and the web/API report can vary over time as engine sets, data, or account/API presentation change.

<details>
<summary>VirusTotal engine results and report-view screenshots</summary>

![darwinZ VirusTotal engine results](docs/images/darwinZ02.png)

*darwinZ presents the API report's malicious/suspicious counts and per-engine categories.*

![VirusTotal View VT functionality](docs/images/darwinZ03.png)

*The View VT action opens the corresponding VirusTotal web report.*

</details>

<details>
<summary>Original VirusTotal web report screenshot</summary>

![Original VirusTotal web report](docs/images/darwinZ01.png)

*Original VirusTotal web report for the same sample hash; its vendor-analysis denominator is presented as 67 in this screenshot.*

</details>

## Privacy and security limitations

- darwinZ has no file-upload path for VirusTotal; only the SHA-256 lookup identifier is sent when the user explicitly confirms and initiates the request.
- API-key protection is local credential handling, not a security boundary against malware running with the user's account; DPAPI does not make an API key publicly safe.
- A DPAPI-protected value should be treated as recoverable only under the applicable Windows user/profile context.
- VirusTotal results are historical, potentially changing observations, not a guarantee of safety.
- 0 detections does not prove a file is safe, and a hash match does not prove the download source is trustworthy.
- Network/DNS/TLS endpoints, VirusTotal policies, and public API behavior are outside darwinZ's control.

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [Installation](docs/INSTALL.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development](docs/DEVELOPMENT.md)
- [Testing](docs/TESTING.md)
- [Security policy](SECURITY.md)
- [License](LICENSE)

## Author

[Offy-](https://github.com/dejchai) · [Repository](https://github.com/dejchai/dawinZ-public)
