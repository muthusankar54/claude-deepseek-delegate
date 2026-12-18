<#
.SYNOPSIS
  Install the deepseek-delegate skill on Windows for Claude Code, Gemini CLI and OpenAI Codex.
.DESCRIPTION
  .\install.ps1                     link the skill folder (directory junctions; no admin needed)
  .\install.ps1 -WithInstructions   also add a short section to ~\.codex\AGENTS.md and
                                    ~\.gemini\GEMINI.md (between markers; old file kept as .bak)
  .\install.ps1 -Uninstall          remove junctions that point here and the marked sections
#>
[CmdletBinding()]
param([switch]$WithInstructions, [switch]$Uninstall)
$ErrorActionPreference = 'Stop'
$Here = Split-Path -Parent $MyInvocation.MyCommand.Path
$Src  = Join-Path $Here 'skill\deepseek-delegate'
$H    = $env:USERPROFILE

$Targets = @()
if (Test-Path (Join-Path $H '.claude')) { $Targets += (Join-Path $H '.claude\skills') }
if ((Test-Path (Join-Path $H '.gemini')) -or (Test-Path (Join-Path $H '.agents'))) { $Targets += (Join-Path $H '.agents\skills') }
if (Test-Path (Join-Path $H '.codex')) { $Targets += (Join-Path $H '.codex\skills') }

function Get-LinkTarget($path) {
  $item = Get-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
  if ($item -and $item.LinkType) { return [string]($item.Target | Select-Object -First 1) }
  return $null
}

$Start = '<!-- deepseek-delegate:start -->'; $End = '<!-- deepseek-delegate:end -->'
function Edit-Section([string]$File, [string]$Snippet) {
  if (-not (Test-Path $File) -and -not $Snippet) { return }
  $text = if (Test-Path $File) { [IO.File]::ReadAllText($File) } else { '' }
  $pattern = '(?s)\r?\n*' + [regex]::Escape($Start) + '.*?' + [regex]::Escape($End) + '\r?\n*'
  $new = ([regex]::Replace($text, $pattern, "`n")).TrimEnd("`r", "`n")
  if ($Snippet) {
    $add = ([IO.File]::ReadAllText($Snippet)).TrimEnd("`r", "`n")
    $new = if ($new) { "$new`n`n$add" } else { $add }
  }
  if ($new) { $new += "`n" }
  if ($new -eq $text) { return }
  if (Test-Path $File) { Copy-Item $File "$File.bak" -Force }
  $tmp = "$File.dsd-tmp"
  [IO.File]::WriteAllText($tmp, $new, (New-Object Text.UTF8Encoding $false))
  Move-Item $tmp $File -Force
  Write-Host "updated $File"
}

foreach ($dir in $Targets) {
  $link = Join-Path $dir 'deepseek-delegate'
  $current = Get-LinkTarget $link
  if ($Uninstall) {
    if ($current -and ((Resolve-Path $current -ErrorAction SilentlyContinue).Path -eq (Resolve-Path $Src).Path)) {
      (Get-Item -LiteralPath $link -Force).Delete(); Write-Host "removed $link"
    } elseif (Test-Path $link) { Write-Host "skip ${link}: not a link to $Src" }
    continue
  }
  New-Item -ItemType Directory -Force -Path $dir | Out-Null
  if ($current) {
    if ((Resolve-Path $current -ErrorAction SilentlyContinue).Path -eq (Resolve-Path $Src).Path) { Write-Host "ok   $link"; continue }
    Write-Host "skip ${link}: already links to $current (remove it first to switch)"; continue
  }
  if (Test-Path $link) { Write-Host "skip ${link}: exists and is not a link (move it away first)"; continue }
  New-Item -ItemType Junction -Path $link -Target $Src | Out-Null
  Write-Host "linked $link -> $Src"
}

$pairs = @(@((Join-Path $H '.codex\AGENTS.md'), (Join-Path $Here 'adapters\AGENTS.md')),
           @((Join-Path $H '.gemini\GEMINI.md'), (Join-Path $Here 'adapters\GEMINI.md')))
foreach ($p in $pairs) {
  if ($Uninstall) { Edit-Section $p[0] ''; continue }
  if ($WithInstructions -and (Test-Path (Split-Path -Parent $p[0]))) { Edit-Section $p[0] $p[1] }
}
if ($Uninstall) { exit 0 }

New-Item -ItemType Directory -Force -Path (Join-Path $H '.deepseek-delegate') | Out-Null
if ($Targets.Count -eq 0) { Write-Host 'note: no Claude Code, Gemini CLI or Codex home folder found; nothing linked.' }
if (-not $env:DEEPSEEK_API_KEY) { Write-Host 'note: DEEPSEEK_API_KEY is not set; see README "Set your API key".' }
Write-Host "done. In a git repo, try: py -3 `"$Src\scripts\delegate.py`" run --spec spec.md -f <file> --dry-run"
