# darwinZ Development

## Prerequisites
- .NET SDK `10.0.405` (`win-x64`, pinned in `global.json`)
- Python 3.10+ (governance tooling `.workflow/verify.py` only)

## Build, Test, and Publish
```powershell
& "C:\Program Files\dotnet\dotnet.exe" restore tests\DarwinZ.Tests\DarwinZ.Tests.csproj
& "C:\Program Files\dotnet\dotnet.exe" test tests\DarwinZ.Tests\DarwinZ.Tests.csproj --no-restore
& "C:\Program Files\dotnet\dotnet.exe" publish src\DarwinZ.Windows\DarwinZ.Windows.csproj -c Release -r win-x64 --no-restore -o release
```
