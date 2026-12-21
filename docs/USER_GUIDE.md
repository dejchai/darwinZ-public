[English](USER_GUIDE.md) | [ภาษาไทย](USER_GUIDE.th.md)

# darwinZ User Guide

![darwinZ Main Window](images/darwinz-main.png)

## 1. Portable Usage & File Intake
- Run `darwinZ.exe` from any writable folder or read-only USB drive.
- Add files via **Drag and Drop**, **Add files**, or command-line arguments.
- **Floating Drop Icon**: Minimizing the main window opens a compact floating drop target. Drop files onto it to enqueue them, or click it to restore the main window.

## 2. Hash Verification
- **MD5**, **SHA-1**, and **SHA-256** are computed in one streaming pass without modifying the source file.
- Paste or type reference hashes (bare hex, `SHA-256: <hex>`, GNU `<hex> *<filename>`, or BSD `SHA256 (<filename>) = <hex>`) and click **Apply**.
- **Conflict**: Entering two different values for the same algorithm flags **Conflict** and never declares a match.
- Use **Copy** next to each hash, **Copy hashes**, or **Copy report** (omits local file path and API key by default).

## 3. VirusTotal BYOK Setup & Quotas
- **Acquiring an API Key**: Sign in to VirusTotal and copy your personal Public API v3 key from your account profile.
- **Configuration**: Click **Settings**, paste your key into the masked field, optionally check **Remember on this PC (DPAPI)**, and click **Save**. Click **Forget** to clear memory and delete the DPAPI blob (`%LOCALAPPDATA%\darwinZ\vtkey.bin`).
- **Quota Limitations (Public API)**: Enforces 4 requests per rolling 60 seconds, 15-second minimum interval, 500 requests per UTC day, and a 10-minute session cache.
- **Privacy & Offline Usage**: All hashing and reference verification work 100% offline with no API key. Network requests occur only when you explicitly click **Check VirusTotal**, sending only the computed SHA-256 hash.

## 4. Troubleshooting & Security Limitations
- **File locked / changed**: If a file is modified while hashing, darwinZ discards partial results and reports an error.
- **HTTP 429**: Wait for the displayed cooldown or UTC day reset.
- **Limitations**: Matching hashes do not prove a download source is trustworthy; 0 VirusTotal detections do not guarantee a file is safe.

## Author
- **Offy-** — [GitHub Repositories](https://github.com/dejchai?tab=repositories)
