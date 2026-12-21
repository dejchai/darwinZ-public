# darwinZ Architecture (Phase 1)

- `src/DarwinZ.Core/`: `M02` (`HashEngine`), `M03` (`ReferenceVerifier`), `M06` (`ReportComposer`), `M10` (`Coordinator`), and immutable DTOs/interfaces (`Contracts`). Zero WinForms or HTTP dependencies.
- `src/DarwinZ.Windows/`: `M01` (`SingleInstanceIpc`), `M04` (`VirusTotalClient`), `M05` (`DpapiCredentialStore`), `M07` (`MainForm`), and `Program.cs`.
- `tests/DarwinZ.Tests/`: xUnit tests with `FakeClock`, `FakeHttpHandler`, and `FakeCredentialStore`.
- Phase 2 (`M08` / `FR-09` optional Explorer integration) is separated per `CR-001`.
