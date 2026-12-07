$ErrorActionPreference = "Stop"

$UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$PluginDir = Join-Path $UserHome ".gemini\config\plugins\senior-standards"

if (Test-Path $PluginDir) {
  Remove-Item -Recurse -Force $PluginDir
  Write-Host "Removed Senior Standards plugin from $PluginDir"
} else {
  Write-Host "Senior Standards is not installed at $PluginDir"
}
