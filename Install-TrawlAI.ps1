# Gets Trawl DFIR Kit and runs setup_ai.py, which sets up a model on this computer for the AI review.
# Windows PowerShell 5.1 or later:  .\Install-TrawlAI.ps1 [-Update] [options of setup_ai.py]
# It asks for no admin rights. Every choice about the model and Ollama is in setup_ai.py.

$ErrorActionPreference = 'Stop'
$url = 'https://github.com/dandwhelan/trawl-dfirkit/archive/refs/heads/main.zip'

$update = $args -contains '-Update'
$rest = @($args | Where-Object { $_ -ne '-Update' })
$check = $rest -contains '--check'

# Runs one way of starting Python and says whether it is 3.9 or later. The Microsoft Store's stand-in fails this.
function Test-Python([string[]]$Command) {
    if (-not (Get-Command $Command[0] -ErrorAction SilentlyContinue)) { return $false }
    $ErrorActionPreference = 'Continue'
    $more = @($Command | Select-Object -Skip 1)
    try { & $Command[0] @more -c 'import sys; sys.exit(sys.version_info < (3, 9))' 2>&1 | Out-Null } catch { return $false }
    return $LASTEXITCODE -eq 0
}

function Find-Python {
    $ways = @(@('py', '-3'), @('python'), @('python3'), @("$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"))
    foreach ($way in $ways) { if (Test-Python $way) { return , $way } }
}

$python = Find-Python
if (-not $python) {
    Write-Host 'Trawl needs Python 3.9 or later, and none was found.'
    $install = 'winget install --id Python.Python.3.13 -e'
    if ($check) { Write-Host "Without --check this would offer: $install  Nothing was changed."; exit 0 }
    if (-not (Get-Command winget -ErrorAction SilentlyContinue)) {
        Write-Host 'Install it from https://www.python.org/downloads/windows/ and run this file again.'
        exit 1
    }
    if ($rest -notcontains '--yes') {
        if ([Console]::IsInputRedirected) { Write-Host 'There is nobody to ask and --yes was not given, so nothing was changed.'; exit 1 }
        if ((Read-Host "Install it now with: $install  [y/N]") -notmatch '^(y|yes)$') { Write-Host 'Nothing was changed.'; exit 1 }
    }
    winget install --id Python.Python.3.13 -e
    # This window does not have the new PATH yet.
    $env:Path = [Environment]::GetEnvironmentVariable('Path', 'Machine') + ';' + [Environment]::GetEnvironmentVariable('Path', 'User')
    $python = Find-Python
    if (-not $python) { Write-Host 'Python is still not found. Open a new window and run this file again.'; exit 1 }
}

# Run from a copy of the repository, that copy is used.
$root = $PSScriptRoot
if ((Test-Path "$root\setup_ai.py") -and (Test-Path "$root\backend\setup_ai.py")) {
    if ($update) { Write-Host 'This is your own copy of Trawl, so -Update does nothing here. Update it with: git pull' }
} else {
    $root = Join-Path $env:LOCALAPPDATA 'Trawl-DFIR-Kit'
    if ($update -or -not (Test-Path "$root\setup_ai.py")) {
        if ($check) { Write-Host "Trawl would be downloaded from $url into $root. Run without --check to do that. Nothing was changed."; exit 0 }
        if ($rest -contains '--remove') { Write-Host "Trawl is not in $root, so there is nothing for this to take off."; exit 0 }
        if ((Test-Path $root) -and -not (Test-Path "$root\setup_ai.py")) { Write-Host "$root is there and is not a copy of Trawl. Move it away, then run this again."; exit 1 }

        # Unpacked beside the old copy and swapped in whole.
        $work = "$root.new.$([Guid]::NewGuid().ToString('N'))"
        New-Item -ItemType Directory -Path $work | Out-Null
        try {
            Write-Host "Downloading Trawl from $url"
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
            $ProgressPreference = 'SilentlyContinue'
            Invoke-WebRequest -Uri $url -OutFile "$work\trawl.zip" -UseBasicParsing
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            $zip = [System.IO.Compression.ZipFile]::OpenRead("$work\trawl.zip")
            try {
                foreach ($entry in $zip.Entries) {
                    $parts = $entry.FullName -split '[\\/]'
                    if ($entry.FullName -match '^[\\/]' -or $entry.FullName -match ':' -or $parts -contains '..') {
                        throw "A path in the archive leads out of it: $($entry.FullName)"
                    }
                }
            } finally { $zip.Dispose() }
            [System.IO.Compression.ZipFile]::ExtractToDirectory("$work\trawl.zip", "$work\out")
            $new = Get-ChildItem "$work\out" | Where-Object { Test-Path (Join-Path $_.FullName 'setup_ai.py') } | Select-Object -First 1
            if (-not $new) { throw 'The archive is not Trawl with setup_ai.py in it.' }
            if (Test-Path $root) {
                $old = "$root.previous.$(Get-Date -Format yyyyMMdd-HHmmss)"
                Move-Item -LiteralPath $root -Destination $old
                Write-Host "The copy from before is kept in $old. Delete it when you like."
            }
            Move-Item -LiteralPath $new.FullName -Destination $root
        } catch {
            Write-Host "Trawl could not be downloaded or unpacked: $($_.Exception.Message)"
            exit 1
        } finally {
            Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
        }
    }
}

$more = @($python | Select-Object -Skip 1)
& $python[0] @more (Join-Path $root 'setup_ai.py') @rest
exit $LASTEXITCODE
