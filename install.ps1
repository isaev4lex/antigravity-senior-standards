$ErrorActionPreference = "Stop"

$RepoSlug = "isaev4lex/antigravity-senior-standards"
$Branch = "main"
$UserHome = if ($env:USERPROFILE) { $env:USERPROFILE } else { $HOME }
$PluginsRoot = Join-Path $UserHome ".gemini\config\plugins"
$PluginDir = Join-Path $PluginsRoot "senior-standards"

function Resolve-PythonBinary {
  $candidates = @()
  foreach ($name in @("python", "python3")) {
    $cmd = Get-Command $name -ErrorAction SilentlyContinue
    if ($cmd -and $cmd.Source -and ($cmd.Source -notlike "*\WindowsApps\*")) {
      $candidates += $cmd.Source
    }
  }
  $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
  if ($pyLauncher) {
    try {
      $resolved = (& $pyLauncher.Source -3 -c "import sys; print(sys.executable)" 2>$null).Trim()
      if ($resolved -and (Test-Path $resolved)) { $candidates += $resolved }
    } catch {}
  }
  foreach ($base in @($env:LOCALAPPDATA, $env:ProgramFiles)) {
    if ($base) {
      $found = Get-ChildItem -Path (Join-Path $base "Programs\Python\Python*\python.exe"), (Join-Path $base "Python*\python.exe") -ErrorAction SilentlyContinue |
        Sort-Object FullName -Descending |
        Select-Object -ExpandProperty FullName
      if ($found) { $candidates += $found }
    }
  }
  foreach ($cand in $candidates) {
    try {
      $exe = (& $cand -c "import sys; assert sys.version_info >= (3, 9); print(sys.executable)" 2>$null).Trim()
      if ($exe -and (Test-Path $exe)) { return $exe }
    } catch {}
  }
  throw "Python 3.9+ is required. Install Python from https://python.org or run: winget install Python.Python.3.12"
}

$PythonBin = Resolve-PythonBinary
$TempDir = $null
$StageDir = Join-Path $PluginsRoot (".stage_senior_standards_" + $PID)
$OldDir = Join-Path $PluginsRoot (".old_senior_standards_" + $PID)

try {
  $SourceDir = $null
  if ($MyInvocation.MyCommand.Path) {
    $Cand = Split-Path -Parent $MyInvocation.MyCommand.Path
    if ((Test-Path (Join-Path $Cand "plugin.json")) -and (Test-Path (Join-Path $Cand "hooks"))) {
      $SourceDir = $Cand
    }
  }

  if (-not $SourceDir) {
    $TempBase = if ($env:TEMP) { $env:TEMP } else { [System.IO.Path]::GetTempPath() }
    $TempDir = Join-Path $TempBase ("senior_standards_dl_" + [Guid]::NewGuid().ToString("N"))
    New-Item -ItemType Directory -Force -Path $TempDir | Out-Null
    $ZipPath = Join-Path $TempDir "repo.zip"
    Write-Host "==> Downloading Senior Standards ($Branch)..."
    Invoke-WebRequest -Uri "https://github.com/$RepoSlug/archive/refs/heads/$Branch.zip" -OutFile $ZipPath -UseBasicParsing
    Expand-Archive -Path $ZipPath -DestinationPath $TempDir -Force
    $Extracted = Get-ChildItem -Path $TempDir -Directory | Select-Object -First 1
    if (-not $Extracted -or -not (Test-Path (Join-Path $Extracted.FullName "plugin.json"))) {
      throw "Downloaded archive did not contain plugin.json."
    }
    $SourceDir = $Extracted.FullName
  }

  New-Item -ItemType Directory -Force -Path $PluginsRoot | Out-Null
  if (Test-Path $StageDir) { Remove-Item -Recurse -Force $StageDir }
  New-Item -ItemType Directory -Force -Path $StageDir | Out-Null

  foreach ($item in @("plugin.json", "README.md", "LICENSE", "SECURITY.md", "rules", "cards", "skills", "agents", "assets", "hooks", "scripts")) {
    $src = Join-Path $SourceDir $item
    if (Test-Path $src) {
      Copy-Item -Recurse -Force $src (Join-Path $StageDir $item)
    }
  }

  Get-ChildItem -Path $StageDir -Recurse -Force -Include "__pycache__", ".DS_Store" -ErrorAction SilentlyContinue |
    Remove-Item -Recurse -Force -ErrorAction SilentlyContinue

  $WriteHooksPy = @'
import json
import os
import subprocess
import sys

stage_dir, py_bin = sys.argv[1:3]

def cmd_for(mode: str) -> str:
    return subprocess.list2cmdline([py_bin, "./scripts/guard.py", mode])

hooks_cfg = {
    "senior-standards-pre-invocation": {
        "PreInvocation": [
            {"type": "command", "command": cmd_for("pre-invocation"), "timeout": 5}
        ]
    },
    "senior-standards-pre-tool": {
        "PreToolUse": [
            {
                "matcher": "read_file|run_command|write_file|edit_file|invoke_subagent|run_workflow|call_mcp_tool|mcp_chrome-bridge_local_chrome_.*|schedule|manage_task|update_steps|update_focus",
                "hooks": [
                    {"type": "command", "command": cmd_for("pre-tool"), "timeout": 5}
                ],
            }
        ]
    },
    "senior-standards-stop-gate": {
        "Stop": [
            {"type": "command", "command": cmd_for("stop"), "timeout": 5}
        ]
    },
}

with open(os.path.join(stage_dir, "hooks.json"), "w", encoding="utf-8") as fh:
    json.dump(hooks_cfg, fh, indent=2)
    fh.write("\n")
'@

  & $PythonBin -c $WriteHooksPy $StageDir $PythonBin
  if ($LASTEXITCODE -ne 0) { throw "Failed to configure hooks.json" }

  if (Test-Path $OldDir) { Remove-Item -Recurse -Force $OldDir }
  if (Test-Path $PluginDir) { Move-Item -Path $PluginDir -Destination $OldDir }
  Move-Item -Path $StageDir -Destination $PluginDir
  if (Test-Path $OldDir) { Remove-Item -Recurse -Force $OldDir -ErrorAction SilentlyContinue }

  Write-Host "==> Running post-install self-verification..."
  & $PythonBin (Join-Path $PluginDir "scripts\test.py") --installed
  if ($LASTEXITCODE -ne 0) { throw "Self-verification failed" }

  $PluginVer = (Get-Content (Join-Path $PluginDir "plugin.json") -Raw | ConvertFrom-Json).version
  Write-Host ""
  Write-Host "Senior Standards v$PluginVer installed successfully at:"
  Write-Host "  $PluginDir"
  Write-Host "Active immediately across all existing and new Google Antigravity conversations (zero chat restart required)."
} finally {
  if ($OldDir -and (Test-Path $OldDir)) {
    Remove-Item -Recurse -Force $OldDir -ErrorAction SilentlyContinue
  }
  if ($StageDir -and (Test-Path $StageDir)) {
    Remove-Item -Recurse -Force $StageDir -ErrorAction SilentlyContinue
  }
  if ($TempDir -and (Test-Path $TempDir)) {
    Remove-Item -Recurse -Force $TempDir -ErrorAction SilentlyContinue
  }
}
