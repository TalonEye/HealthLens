# Builds the release files into .\dist:
#   HealthLens.exe       the desktop app (single file, no .NET install needed)
#   HealthLens-cli.exe   the console scanner
param([string]$Runtime = "win-x64")
$ErrorActionPreference = "Stop"
$dist = Join-Path $PSScriptRoot "dist"
$tmp = Join-Path $PSScriptRoot "artifacts\publish"
if (Test-Path $tmp) { Remove-Item $tmp -Recurse -Force }
New-Item -ItemType Directory -Force $dist | Out-Null

dotnet publish "$PSScriptRoot\src\HealthLens.App" -c Release -r $Runtime -o "$tmp\app"
if ($LASTEXITCODE) { exit $LASTEXITCODE }
dotnet publish "$PSScriptRoot\src\HealthLens.Cli" -c Release -r $Runtime -o "$tmp\cli" `
    -p:SelfContained=true -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:DebugType=none
if ($LASTEXITCODE) { exit $LASTEXITCODE }

Copy-Item "$tmp\app\HealthLens.exe" "$dist\HealthLens.exe" -Force
Copy-Item "$tmp\cli\HealthLens.Cli.exe" "$dist\HealthLens-cli.exe" -Force
Get-ChildItem $dist -Filter *.exe | ForEach-Object { "{0,-20} {1,8:N1} MB" -f $_.Name, ($_.Length / 1MB) }
