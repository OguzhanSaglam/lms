# Windows'ta MSI üretir. Kullanım: .\build-msi.ps1 -Exe lms-agent.exe -Version 1.0.0 -Arch x64 -Out lms-agent.msi   (WiX 3.14 gerekir)
param([Parameter(Mandatory)][string]$Exe, [Parameter(Mandatory)][string]$Version, [ValidateSet('x64','arm64')][string]$Arch = 'x64', [string]$Out = 'lms-agent.msi')
$ErrorActionPreference = 'Stop'
$wix = if ($env:WIX) { Join-Path $env:WIX 'bin' } else { (Get-ChildItem 'C:\Program Files (x86)\WiX Toolset v3*\bin' | Select-Object -Last 1).FullName }
$obj = Join-Path ([IO.Path]::GetTempPath()) "lms-$PID.wixobj"
& "$wix\candle.exe" -nologo -arch $Arch "-dVersion=$Version" "-dArch=$Arch" "-dExe=$((Resolve-Path $Exe).Path)" -out $obj "$PSScriptRoot\lms-agent.wxs"
if ($LASTEXITCODE) { exit 1 }
& "$wix\light.exe" -nologo -spdb -sw1076 -out $Out $obj
if ($LASTEXITCODE) { exit 1 }
Remove-Item $obj
