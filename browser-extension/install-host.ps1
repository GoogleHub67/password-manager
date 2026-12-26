param([Parameter(Mandatory=$true)][string]$ExtensionId,[Parameter(Mandatory=$true)][string]$HostExe)
$ErrorActionPreference="Stop"
if($ExtensionId -notmatch '^[a-p]{32}$'){throw "ExtensionId must be the 32-character Chrome extension ID."}
$resolvedExe=(Resolve-Path $HostExe).Path
$directory=Join-Path $env:LOCALAPPDATA "MasterKey\browser-host"
New-Item -ItemType Directory -Force -Path $directory | Out-Null
$manifestPath=Join-Path $directory "com.masterkey.desktop.json"
$manifest=@{name="com.masterkey.desktop";description="MasterKey local browser integration";path=$resolvedExe;type="stdio";allowed_origins=@("chrome-extension://$ExtensionId/")} | ConvertTo-Json -Depth 4
[System.IO.File]::WriteAllText($manifestPath,$manifest,[System.Text.UTF8Encoding]::new($false))
$key="HKCU:\Software\Google\Chrome\NativeMessagingHosts\com.masterkey.desktop"
New-Item -Path $key -Force | Out-Null
Set-ItemProperty -Path $key -Name "(default)" -Value $manifestPath
Write-Host "Registered MasterKey native messaging host: $manifestPath"