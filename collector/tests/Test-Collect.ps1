<#
.SYNOPSIS
    Tests for Collect-Trawl.ps1 that need no administrator rights.

.DESCRIPTION
    Builds a small made-up folder tree under -Work, then runs the script's
    own listing, copying, manifest and zip code on it. Nothing from the real
    machine is collected and nothing outside -Work is written or removed.

    With -Old it does the same the way an older Windows makes it: without what
    came with PowerShell 3.0 and later and with .NET 4 and later. This file has
    to run in PowerShell 2.0 too.

    It does not test the live data, the shadow copy (esentutl /vss) fallback
    or the reg save fallback: those need a real system and administrator rights.

.EXAMPLE
    powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Collect.ps1 -Work C:\Temp\trawl-test

.EXAMPLE
    powershell.exe -Version 2 -NoProfile -ExecutionPolicy Bypass -File .\tests\Test-Collect.ps1 -Work C:\Temp\trawl-test
#>
param([Parameter(Mandatory = $true)][string]$Work, [switch]$Old, [string]$CtrlC = '')

$script:TestFile = $MyInvocation.MyCommand.Path
$here = Split-Path -Parent $script:TestFile
. ([System.IO.Path]::Combine((Split-Path -Parent $here), 'Collect-Trawl.ps1'))   # defines the functions, collects nothing

$script:Failed = 0
$script:Passed = 0
function Check([string]$What, [bool]$Ok) {
    if ($Ok) { $script:Passed++ } else { $script:Failed++; [System.Console]::WriteLine('FAIL  ' + $What) }      # not Write-Host, which some tests replace
}
if ($Old) {
    foreach ($k in @($script:Has.Keys)) { $script:Has[$k] = $false }
    function Test-Command([string]$Name) { return $false }
}
$script:Prefix = ''
if ($script:Has.LongPaths) { $script:Prefix = '\\?\' }        # an older .NET has no paths over 260 characters
function New-TestFile([string]$Rel, [string]$Text) {
    $p = $script:Prefix + $script:Tree + $Rel
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($p))
    [System.IO.File]::WriteAllText($p, $Text, $script:Utf8)
}
function Get-Sha256Text([byte[]]$Bytes) {
    $sha = New-Sha256
    try { return ([System.BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace('-', '').ToLowerInvariant() } finally { $sha.Clear() }
}
function Get-TestCsv([string]$Path) { return ([System.IO.File]::ReadAllText($Path, $script:Utf8) | ConvertFrom-Csv) }
function Get-TestJson([string]$Text) {
    if (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue) { return ($Text | ConvertFrom-Json) }
    return Read-Json $Text
}
# Reads a zip by itself, from the list at its end, as any program that opens one does.
function Get-TestZip([string]$Path) {
    $b = [System.IO.File]::ReadAllBytes($Path)
    $end = $b.Length - 22
    $count = [long][System.BitConverter]::ToUInt16($b, $end + 10)
    $at = [long][System.BitConverter]::ToUInt32($b, $end + 16)
    if ($at -eq 4294967295) {
        $big = [int][System.BitConverter]::ToUInt64($b, $end - 20 + 8)
        $count = [long][System.BitConverter]::ToUInt64($b, $big + 32)
        $at = [long][System.BitConverter]::ToUInt64($b, $big + 48)
    }
    for ($i = 0; $i -lt $count; $i++) {
        if ([System.BitConverter]::ToUInt32($b, $at) -ne 0x02014b50) { throw 'the list of the zip is wrong' }
        $way = [System.BitConverter]::ToUInt16($b, $at + 10)
        $time = [System.BitConverter]::ToUInt16($b, $at + 12); $day = [System.BitConverter]::ToUInt16($b, $at + 14)
        $packed = [int][System.BitConverter]::ToUInt32($b, $at + 20); $size = [int][System.BitConverter]::ToUInt32($b, $at + 24)
        $nameLen = [System.BitConverter]::ToUInt16($b, $at + 28); $more = [System.BitConverter]::ToUInt16($b, $at + 30); $said = [System.BitConverter]::ToUInt16($b, $at + 32)
        $start = [long][System.BitConverter]::ToUInt32($b, $at + 42)
        if ($start -eq 4294967295) { $start = [long][System.BitConverter]::ToUInt64($b, $at + 46 + $nameLen + 4) }
        $name = $script:Utf8.GetString($b, $at + 46, $nameLen)
        $data = $start + 30 + [System.BitConverter]::ToUInt16($b, $start + 26) + [System.BitConverter]::ToUInt16($b, $start + 28)
        $out = New-Object byte[] $size
        $in = New-Object System.IO.MemoryStream($b, [int]$data, $packed)
        if ($way -eq 8) { $in = New-Object System.IO.Compression.DeflateStream($in, [System.IO.Compression.CompressionMode]::Decompress) }
        $got = 0
        while ($got -lt $size) { $n = $in.Read($out, $got, $size - $got); if ($n -le 0) { throw ('cut short: ' + $name) }; $got += $n }
        $when = New-Object System.DateTime(([int][math]::Floor($day / 512) + 1980), ([int][math]::Floor($day / 32) % 16), ($day % 32), ([int][math]::Floor($time / 2048)), ([int][math]::Floor($time / 32) % 64), (($time % 32) * 2))
        @{ FullName = $name; Bytes = $out; When = $when }
        $at += 46 + $nameLen + $more + $said
    }
}
# Runs the file collection on the made-up tree into a new staging folder.
function Start-TestCollection([string]$Name, [bool]$Secrets, [bool]$ToolSettings = $false, [bool]$Content = $false) {
    Reset-Collection
    $script:Stage = [System.IO.Path]::Combine($script:Base, $Name)
    $script:LiveDir = [System.IO.Path]::Combine($script:Stage, 'Live')
    [void][System.IO.Directory]::CreateDirectory($script:LiveDir)
    $script:Root = $script:Tree
    $script:DriveLetter = 'C'
    $script:IsLiveRoot = $false
    $script:Elevated = $false          # so the fallbacks are never run by a test
    $script:IncludeSecrets = $Secrets
    $script:IncludeToolSettings = $ToolSettings
    $script:IncludeScreens = $false
    $script:IncludeContent = $Content
    $script:SkipListing = $false
    $script:OnlyLive = $false
    $script:WebLogDays = 60
    $script:WebLogMaxMB = 2048
    $script:SystemRootDrive = $false
    $script:TranscriptFolder = ''
    Invoke-FileCollection
}

# The test of Ctrl+C starts this file once more like this, in a hidden window of its own:
# Ctrl+C is for every program in a window, and it ends this one too, all but its finally blocks.
if ($CtrlC -ne '') {
    # What started the tests can have switched Ctrl+C off, and that is handed down.
    Add-Type -Namespace TrawlTest -Name Keys -MemberDefinition '[DllImport("kernel32.dll")] public static extern bool SetConsoleCtrlHandler(System.IntPtr handler, bool add);'
    [void][TrawlTest.Keys]::SetConsoleCtrlHandler([System.IntPtr]::Zero, $false)
    $script:Said = $Work + '\' + $CtrlC + '.txt'
    function Write-Host($Object, $ForegroundColor, [switch]$NoNewline) { [System.IO.File]::AppendAllText($script:Said, [string]$Object + "`n") }
    function Invoke-LiveCollection { Save-Text 'made-up.txt' 'made up' 'made up' }
    function Get-ThorFolder { return $Work + '\made up' }
    function Get-Signature([string]$Path) {
        $who = New-Object PSObject
        $who | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($a, $b) return 'Nextron Systems GmbH' }
        return New-Object PSObject -Property @{ Status = 'Valid'; SignerCertificate = $who }
    }
    if ($CtrlC -eq 'no window') { function Test-Redirected { return $true } }
    $Out = $Work + '\' + $CtrlC
    $LiveOnly = $true
    $NoPersist = $true
    $Quiet = $true
    $Thor = $true
    [void](Invoke-Main)
    Write-Host 'it went on'
    exit 0
}

$Work = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Work)
[void][System.IO.Directory]::CreateDirectory($Work)
$script:Base = [System.IO.Path]::Combine($Work, ('t' + [guid]::NewGuid().ToString('N')))   # always new, so nothing that was there can be removed
$script:Tree = $script:Base + '\tree\'
$haveJunction = $false
$junction = ''
# The made-up drives go whether the tests end or an error stops them: left behind, they read as a break-in on this machine.
# A test may have put functions of its own over the collector's, so this uses none of them.
function Clear-TestFolder {
    if ($haveJunction) { try { [System.IO.Directory]::Delete($junction, $false) } catch { } }
    try { [System.IO.Directory]::Delete($script:Prefix + $script:Base, $true) } catch { Write-Host ('note: could not remove ' + $script:Base + ': ' + $_) }
}
trap { Clear-TestFolder; break }
[void][System.IO.Directory]::CreateDirectory($script:Tree)
Write-Host ('PowerShell {0}, work folder {1}' -f $PSVersionTable.PSVersion, $script:Base)

# --- the made-up tree -------------------------------------------------------
$sid = 'S-1-5-21-1111111111-2222222222-3333333333-1001'
$accent = 'caf' + [char]0xE9 + ' ' + [char]0x65E5 + [char]0x672C + '.lnk'       # a name outside ASCII
$long = 'a\'
if ($script:Has.LongPaths) { $long = ('a' * 60 + '\') * 5 }                     # makes a path over 260 characters
$wanted = @(
    'Windows\Prefetch\CMD.EXE-0BD30981.pf',
    'Windows\Prefetch\POWERSHELL.EXE-022A1004.pf',
    ('$Recycle.Bin\' + $sid + '\$IABC123.txt'),
    ('$Recycle.Bin\' + $sid + '\$IXYZ789'),
    'Windows\System32\winevt\Logs\Security.evtx',
    'Windows\System32\winevt\Logs\Microsoft-Windows-PowerShell%4Operational.evtx',
    'Windows\System32\Tasks\Top Task',
    'Windows\System32\Tasks\Microsoft\Windows\Demo\Task One',
    'Windows\System32\sru\SRUDB.dat',
    'Windows\AppCompat\Programs\Amcache.hve',
    'Windows\AppCompat\Programs\Amcache.hve.LOG1',
    'Windows\System32\config\SYSTEM',
    'Windows\System32\config\SYSTEM.LOG1',
    'Windows\System32\config\SYSTEM.LOG2',
    'Windows\System32\config\SOFTWARE',
    'Users\alice\NTUSER.DAT',
    'Users\alice\NTUSER.DAT.LOG1',
    'Users\alice\AppData\Local\Microsoft\Windows\UsrClass.dat',
    'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\report.docx.lnk',
    ('Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent),
    'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\AutomaticDestinations\5f7b5f1e01b83767.automaticDestinations-ms',
    ('Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $long + 'deep.lnk'),
    'Users\alice\AppData\Roaming\Microsoft\Windows\PowerShell\PSReadLine\ConsoleHost_history.txt',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\History',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Profile 1\History',
    'Users\alice\AppData\Local\Microsoft\Edge\User Data\Default\History',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\places.sqlite',
    'Windows\System32\LogFiles\Sum\Current.mdb',
    'Windows\System32\LogFiles\Sum\{11111111-2222-3333-4444-555555555555}.mdb',
    'ProgramData\AnyDesk\ad_svc.trace',
    'ProgramData\AnyDesk\connection_trace.txt',
    'Users\alice\AppData\Roaming\AnyDesk\ad.trace',
    'Users\alice\AppData\Roaming\AnyDesk\connection_trace.txt',
    'Program Files\TeamViewer\Connections_incoming.txt',
    'Program Files (x86)\TeamViewer\Connections_incoming.txt',
    'Users\alice\AppData\Roaming\TeamViewer\Connections.txt',
    'Windows\INF\setupapi.dev.log',
    'Windows\INF\setupapi.dev.20240102_030405.log',
    'Windows\System32\drivers\etc\hosts',
    'Users\alice\.ssh\known_hosts',
    'Users\alice\.ssh\authorized_keys',
    'ProgramData\ssh\administrators_authorized_keys',
    'Windows\System32\dhcp\DhcpSrvLog-Mon.log',
    'Windows\System32\dhcp\DhcpV6SrvLog-Mon.log',
    'Windows\System32\dns\dns.log',
    'Windows\System32\winevt\Logs\Microsoft-Windows-DNSServer%4Analytical.etl',
    'Windows\System32\LogFiles\IN2401.log',
    'Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Log\ERRORLOG',
    'Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\Log\ERRORLOG.1',
    'Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Scripts\scripts.ini',
    'Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\User\Scripts\Logon\map.cmd',
    'Windows\SYSVOL_DFSR\domain\scripts\logon.bat',
    'ProgramData\Veeam\Backup\Svc.VeeamBackup.log',
    'ProgramData\Veeam\Backup\Audit\audit.csv',
    'Program Files\Microsoft\Exchange Server\V15\Logging\CmdletInfra\LocalPowerShell\Cmdlet\cmdlet_1.log',
    'Users\alice\AppData\Local\Ollama\server.log',
    'Users\alice\AppData\Local\Ollama\server-1.log',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Secure Preferences',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Preferences',
    'Users\alice\AppData\Local\Microsoft\Edge\User Data\Profile 1\Secure Preferences',
    'Users\alice\AppData\Roaming\Opera Software\Opera Stable\Preferences',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\extensions.json',
    'ProgramData\Symantec\Symantec Endpoint Protection\14.3.0.1\Data\Logs\AV\01022026.Log',
    'ProgramData\Sophos\Sophos Anti-Virus\logs\SAV.txt',
    'ProgramData\ESET\ESET Security\Logs\virlog.dat',
    'ProgramData\McAfee\DesktopProtection\OnAccessScanLog.txt',
    'ProgramData\McAfee\Endpoint Security\Logs\OnAccessScan_Activity.log',
    'ProgramData\Malwarebytes\MBAMService\RtpDetections\one.json',
    'Program Files (x86)\Trend Micro\OfficeScan Client\Misc\pccnt35.log',
    'Windows\Debug\mrt.log',
    'Windows\Debug\msert.log'
)
# Only with -IncludeToolSettings: these can hold saved passwords.
$settings = @(
    'Users\alice\AppData\Roaming\rclone\rclone.conf',
    'Users\alice\.config\rclone\rclone.conf',
    'Users\alice\AppData\Roaming\WinSCP.ini',
    'Users\alice\AppData\Roaming\FileZilla\sitemanager.xml',
    'Users\alice\AppData\Roaming\FileZilla\recentservers.xml',
    'Users\alice\Documents\Default.rdp',
    'Users\alice\Desktop\server one.rdp',
    'Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\ScheduledTasks\ScheduledTasks.xml',
    'Users\alice\AppData\Roaming\Claude\claude_desktop_config.json',
    'Users\alice\.claude.json',
    'Users\alice\.claude\settings.json',
    'Users\alice\.gemini\settings.json',
    'Users\alice\.copilot\mcp-config.json',
    'Users\alice\AppData\Local\Microsoft\Windows\WebCache\WebCacheV01.dat'
)
# Only with -IncludeContent: what people wrote and looked at.
$content = @(
    'Users\alice\AppData\Local\Packages\Microsoft.WindowsNotepad_8wekyb3d8bbwe\LocalState\TabState\1a2b.bin',
    'Users\alice\.claude\projects\C--work\session.jsonl',
    'Users\alice\.claude\history.jsonl',
    'Users\alice\.gemini\tmp\ab12\chats\one.json',
    'Users\alice\.copilot\session-state\s1\events.jsonl',
    'Users\alice\.copilot\logs\process-1.log',
    'Users\alice\AppData\Roaming\Claude\logs\mcp-server-files.log',
    'Users\alice\AppData\Local\Microsoft\Windows\Explorer\thumbcache_256.db',
    'ProgramData\Microsoft\Search\Data\Applications\Windows\Windows.edb'
)
$secret = @('Windows\System32\config\SAM', 'Windows\System32\config\SECURITY')
$never = @(
    'Windows\Prefetch\NOTES.txt',
    ('$Recycle.Bin\' + $sid + '\$RABC123.txt'),            # the deleted file itself: never collected
    ('$Recycle.Bin\' + $sid + '\desktop.ini'),
    'Windows\System32\config\DEFAULT',
    'Users\alice\Documents\secret plan, v2.docx',          # a document, and a comma for the CSV
    'ProgramData\app\settings.ini',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Local State',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Login Data',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Network\Cookies',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Cache\History',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\cookies.sqlite',
    'Users\alice\AppData\Roaming\Mozilla\Firefox\Profiles\ab12cd34.default-release\logins.json',
    'Users\alice\.ssh\id_ed25519',
    'Users\alice\.ssh\id_rsa',
    'Users\alice\.ssh\work_key',
    'Users\alice\.ssh\config',
    'ProgramData\ssh\ssh_host_ed25519_key',
    'Windows\INF\setupapi.setup.log',
    'Users\alice\Documents\folder\deeper.rdp',
    'Users\alice\.claude\.credentials.json',
    'Users\alice\.gemini\oauth_creds.json',
    'Users\alice\AppData\Roaming\Claude\config.json',
    'Users\alice\AppData\Local\Microsoft\Windows\INetCache\Content.Outlook\AB12CD34\invoice.docx',
    'Users\alice\AppData\Local\Packages\Distro_x\LocalState\ext4.vhdx',
    'Users\alice\AppData\Local\Ollama\db.sqlite',
    'ProgramData\Veeam\Backup\Job One\Job.One.log',
    'Program Files\Microsoft SQL Server\MSSQL16.MSSQLSERVER\MSSQL\DATA\master.mdf',
    'Windows\SYSVOL\domain\Policies\{31B2F340-016D-11D2-945F-00C04FB984F9}\Machine\Preferences\Groups\Groups.xml',
    'Users\alice\AppData\Local\Google\Chrome\User Data\Default\Web Data',
    'Users\alice\AppData\Local\Microsoft\Windows\WebCache\V01.log',
    'ProgramData\Symantec\Symantec Endpoint Protection\14.3.0.1\Data\Quarantine\1A2B3C4D.VBN',
    'ProgramData\Malwarebytes\MBAMService\Quarantine\ab12.data',
    'ProgramData\ESET\ESET Security\Quarantine\AB12.NQF'
)
$n = 0
foreach ($rel in ($wanted + $secret + $settings + $content + $never)) { $n++; New-TestFile $rel ('made-up file {0}: {1}' -f $n, $rel) }
[void][System.IO.Directory]::CreateDirectory($script:Tree + 'Users\bob')    # a profile with no hive: not an error
[void][System.IO.Directory]::CreateDirectory($script:Tree + 'Empty')
# A junction, as "C:\Users\All Users" is on a real system. Nothing may be listed or copied through it.
$junction = $script:Tree + 'Users\All Users'
$haveJunction = $false
try { [void](New-Item -ItemType Junction -Path $junction -Target ($script:Tree + 'ProgramData') -ErrorAction Stop); $haveJunction = $true }
catch {
    # New-Item can do that since PowerShell 5.0.
    $r = Invoke-Native ([string]$env:ComSpec) ('/c mklink /J "{0}" "{1}ProgramData"' -f $junction, $script:Tree) 30
    if ($r.ExitCode -eq 0) { $haveJunction = $true } else { Write-Host ('note: no junction could be made here, so that check is skipped: ' + $r.StdErr) }
}
$stamp = New-Object System.DateTime(2021, 3, 4, 5, 6, 7, [System.DateTimeKind]::Utc)
$stamp = $stamp.AddTicks(1234567)
[System.IO.File]::SetLastWriteTimeUtc($script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf', $stamp)
$all = $wanted + $secret + $settings + $content + $never
[System.IO.File]::SetAttributes($script:Tree + 'Users\alice\Documents\Default.rdp', [System.IO.FileAttributes]::Hidden)    # as Windows makes it

# --- small helpers ------------------------------------------------------------
Check 'csv: plain text is left alone' ((ConvertTo-CsvField 'abc') -ceq 'abc')
Check 'csv: comma is quoted' ((ConvertTo-CsvField 'a,b') -ceq '"a,b"')
Check 'csv: quote is doubled' ((ConvertTo-CsvField 'say "hi"') -ceq '"say ""hi"""')
Check 'csv: line break is quoted' ((ConvertTo-CsvField "a`r`nb") -ceq "`"a`r`nb`"")
Check 'csv: list is joined' ((ConvertTo-CsvField @('10.0.0.1', 'fe80::1')) -ceq '10.0.0.1; fe80::1')
Check 'csv: nothing is empty' ((ConvertTo-CsvField $null) -ceq '')
Check 'csv: time is UTC ISO 8601' ((ConvertTo-CsvField $stamp) -ceq '2021-03-04T05:06:07.1234567Z')
Check 'csv: 1601 is empty' ((ConvertTo-CsvField ([datetime]::FromFileTimeUtc(0))) -ceq '')
Check 'csv: NUL is dropped' ((ConvertTo-CsvField ('a' + [char]0 + 'b')) -ceq 'ab')
Check 'json: quote and backslash' ((ConvertTo-JsonText 'C:\a "b"') -ceq '"C:\\a \"b\""')
Check 'json: control and non-ASCII' ((ConvertTo-JsonText ("x`ty`n" + [char]0xE9 + [char]1)) -ceq '"x\ty\n\u00e9\u0001"')
Check 'long path gets the prefix, where .NET takes it' ((Get-LongPath ('C:\' + 'x' * 250)).StartsWith('\\?\C:\') -eq $script:Has.LongPaths)
Check 'short path is left alone' ((Get-LongPath 'C:\Windows') -ceq 'C:\Windows')

# --- the listing --------------------------------------------------------------
$listFile = [System.IO.Path]::Combine($script:Base, 'files.csv')
$res = Write-FileListing $script:Tree $listFile
$lines = [System.IO.File]::ReadAllLines($listFile, $script:Utf8)
Check 'listing: header is exact' ($lines[0] -ceq 'Path,Size,Created,Modified,Accessed')
$bytes = [System.IO.File]::ReadAllBytes($listFile)
Check 'listing: no byte order mark' ($bytes[0] -eq [byte][char]'P')
$rows = @(Get-TestCsv $listFile)
Check ('listing: one row per file ({0} of {1})' -f $rows.Count, $all.Count) ($rows.Count -eq $all.Count -and $res.Files -eq $all.Count)
$byPath = @{}
foreach ($r in $rows) { $byPath[$r.Path] = $r }
$missing = @($all | Where-Object { -not $byPath.ContainsKey($script:Tree + $_) })
Check ('listing: every file is there with its full path (missing {0})' -f $missing.Count) ($missing.Count -eq 0)
Check 'listing: folders are not rows' (-not $byPath.ContainsKey($script:Tree + 'Empty') -and -not $byPath.ContainsKey($script:Tree + 'Users\bob'))
Check 'listing: nothing through the junction' (@($rows | Where-Object { $_.Path -like '*\All Users\*' }).Count -eq 0)
Check 'listing: no \\?\ in paths' (@($rows | Where-Object { $_.Path.StartsWith('\\') }).Count -eq 0)
$timeForm = '^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d\.\d{7}Z$'
Check 'listing: times are ISO 8601 UTC' (@($rows | Where-Object { $_.Created -notmatch $timeForm -or $_.Modified -notmatch $timeForm -or $_.Accessed -notmatch $timeForm }).Count -eq 0)
$pf = $byPath[$script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf']
Check 'listing: modified time is exact' ($null -ne $pf -and $pf.Modified -ceq '2021-03-04T05:06:07.1234567Z')
Check 'listing: size is exact' ($null -ne $pf -and [long]$pf.Size -eq (New-Object System.IO.FileInfo($script:Tree + 'Windows\Prefetch\CMD.EXE-0BD30981.pf')).Length)
Check 'listing: a comma in a name survives' ($byPath.ContainsKey($script:Tree + 'Users\alice\Documents\secret plan, v2.docx'))
Check 'listing: a path over 260 characters is there' ($byPath.ContainsKey($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $long + 'deep.lnk'))
Check 'listing: a name outside ASCII survives' ($byPath.ContainsKey($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent))

# --- what the listing leaves out -------------------------------------------------
Check 'listing: nothing failed in it' ($res.FilesFailed -eq 0 -and $res.Unreadable -eq 0 -and $res.Unknown -eq 0 -and $res.Cloud -eq 0)
if ($haveJunction) {
    Check 'reparse: a junction is a link' ((Get-ReparseKind (New-Object System.IO.DirectoryInfo($junction))) -ceq 'link')
    Check 'listing: the junction is counted and named' ($res.Links -eq 1 -and $res.FolderPaths.Count -eq 1 -and $res.FolderPaths[0].Path -ceq $junction)
    # A cloud folder cannot be made up here, so the junction stands in for one.
    $realKind = ${function:Get-ReparseKind}
    $list2 = [System.IO.Path]::Combine($script:Base, 'files2.csv')
    function Get-ReparseKind($Dir) { return 'other' }
    $r2 = Write-FileListing $script:Tree $list2
    Check 'listing: a cloud folder is entered' ($r2.Files -eq $all.Count + @($all | Where-Object { $_ -like 'ProgramData\*' }).Count -and $r2.Cloud -eq 0 -and $r2.FolderPaths.Count -eq 0)
    $r2 = Write-FileListing $script:Tree $list2 $true
    Check 'listing: -NoCloud leaves it out and counts it' ($r2.Files -eq $all.Count -and $r2.Cloud -eq 1 -and $r2.FolderPaths[0].Path -ceq $junction)
    function Get-ReparseKind($Dir) { return 'unknown' }
    $r2 = Write-FileListing $script:Tree $list2
    Check 'listing: a folder of unknown kind is left out and counted' ($r2.Files -eq $all.Count -and $r2.Unknown -eq 1)
    ${function:Get-ReparseKind} = $realKind
}
$r2 = Write-FileListing ($script:Tree + 'not there\') ([System.IO.Path]::Combine($script:Base, 'files3.csv'))
Check 'listing: a folder that cannot be read is counted and named' ($r2.Unreadable -eq 1 -and $r2.FolderPaths[0].Path -ceq ($script:Tree + 'not there\') -and $r2.FolderPaths[0].Reason -ne '')

# --- times of tasks, refusals and the output folder ---------------------------------
$localText = '2024-07-01T12:00:00'
$localUtc = (New-Object System.DateTime(2024, 7, 1, 12, 0, 0, [System.DateTimeKind]::Local)).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ss.fffffffZ', $script:Inv)
Check 'tasks: a date with no zone is local, written as UTC' ((Format-TaskDate $localText) -ceq $localUtc)
Check 'tasks: a date with a zone is converted' ((Format-TaskDate '2024-07-01T12:00:00+02:00') -ceq '2024-07-01T10:00:00.0000000Z')
Check 'tasks: a date in UTC stays' ((Format-TaskDate '2024-07-01T12:00:00Z') -ceq '2024-07-01T12:00:00.0000000Z')
Check 'tasks: text that is not a date is kept' ((Format-TaskDate 'last spring') -ceq 'last spring' -and (Format-TaskDate '') -ceq '')
Check 'tasks: never run is empty' ((Format-TaskRun (New-Object System.DateTime(1999, 11, 30))) -ceq '' -and (Format-TaskRun $null) -ceq '')
Check 'tasks: a real run is kept' ((Format-TaskRun $stamp) -ceq '2021-03-04T05:06:07.1234567Z')
Check 'time: an odd old date is kept' ((Format-Utc (New-Object System.DateTime(1601, 6, 1, 0, 0, 0, [System.DateTimeKind]::Utc))) -ceq '1601-06-01T00:00:00.0000000Z')
Check 'refusal: antivirus errors are recognised' ((Test-Malware (New-Object System.ComponentModel.Win32Exception(225))) -and (Test-Malware (New-Object System.IO.IOException('x', -2147024670))))
Check 'refusal: a locked file is not one' (-not (Test-Malware (New-Object System.IO.IOException('x', -2147024864))) -and -not (Test-Malware $null))
$threw = $false
try { [void](Resolve-OutFolder 'HKLM:\SOFTWARE') } catch { $threw = $true }
Check 'out: a registry path is refused' $threw
Check 'out: a folder is accepted, brackets and all' ((Resolve-OutFolder ($script:Base + '\a [1]')) -ceq ($script:Base + '\a [1]'))

# --- copying, without secrets -------------------------------------------------
Start-TestCollection 'stage1' $false
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
$expect = @($wanted | ForEach-Object { 'C/' + $_.Replace('\', '/') })
$notGot = @($expect | Where-Object { -not $got.ContainsKey($_) })
$extra = @($got.Keys | Where-Object { $expect -cnotcontains $_ })
Check ('copy: every wanted file was collected (missing {0})' -f $notGot.Count) ($notGot.Count -eq 0)
Check ('copy: nothing else was collected (extra {0}: {1})' -f $extra.Count, ($extra -join ' | ')) ($extra.Count -eq 0)
Check 'copy: SAM and SECURITY are left out by default' (-not $got.ContainsKey('C/Windows/System32/config/SAM') -and -not $got.ContainsKey('C/Windows/System32/config/SECURITY'))
Check 'copy: $R contents are never collected' (@($got.Keys | Where-Object { ($_ -split '/')[-1] -like '$R*' }).Count -eq 0)
Check ('copy: no errors ({0})' -f $script:Errors.Count) ($script:Errors.Count -eq 0)
$named = @($script:NotCollected | ForEach-Object { $_.Source } | Sort-Object)
$expectNamed = @($settings + $content | ForEach-Object { $script:Tree + $_ } | Sort-Object)
Check ('settings: left out, and each one is named ({0})' -f $named.Count) (($named -join '|') -ceq ($expectNamed -join '|'))
Check 'settings: a note says how to get them' (@($script:Notes | Where-Object { $_ -like '*-IncludeToolSettings*' }).Count -eq 1)
$bad = 0
foreach ($rel in $wanted) {
    $f = $got['C/' + $rel.Replace('\', '/')]
    if ($null -eq $f) { $bad++; continue }
    $src = [System.IO.File]::ReadAllBytes($script:Prefix + $script:Tree + $rel)
    $staged = [System.IO.File]::ReadAllBytes($script:Prefix + $script:Stage + '\C\' + $rel)
    if ($f.Sha256 -cne (Get-Sha256Text $src) -or $f.Sha256 -cne (Get-Sha256Text $staged) -or $f.Size -ne $src.Length) { $bad++ }
    if ($f.Method -cne 'copy' -or $f.Source -cne ($script:Tree + $rel)) { $bad++ }
}
Check ('copy: size, SHA-256, method and source are right for every file (wrong {0})' -f $bad) ($bad -eq 0)
$f = $got['C/Windows/Prefetch/CMD.EXE-0BD30981.pf']
Check 'copy: modified time is recorded' ($null -ne $f -and $f.ModifiedUtc -ceq '2021-03-04T05:06:07.1234567Z')
Check 'copy: modified time is kept on the copy' ([System.IO.File]::GetLastWriteTimeUtc($script:Stage + '\C\Windows\Prefetch\CMD.EXE-0BD30981.pf') -eq $stamp)

# --- manifest and zip ---------------------------------------------------------
[System.IO.File]::WriteAllText($script:LiveDir + '\system.csv', "HostName`r`nTEST`r`n", $script:Utf8)
Register-LiveFile 'system.csv' 'made up'
Add-CollectionError 'a step' ('C:\some "quoted" path\' + $accent) "line one`r`nline two"
[void]$script:Notes.Add('a note')
$info = @{
    Host = 'TEST-HOST'; StartedUtc = '2026-01-02T03:04:05Z'; EndedUtc = '2026-01-02T03:05:06Z'; Elevated = $false
    Parameters = @{ out = 'C:\out "x"'; drive = 'C'; includeSecrets = $false; liveOnly = $false; noZip = $false; noListing = $true }
}
$script:Listing = $res
$manifestPath = $script:Stage + '\collection.json'
Write-Manifest $manifestPath $info
$text = [System.IO.File]::ReadAllText($manifestPath)
Check 'manifest: plain ASCII' ($text -cnotmatch '[^\x09\x0A\x0D\x20-\x7E]')
$m = $null
try { $m = Get-TestJson $text } catch { Write-Host ('  ' + (Get-ErrText $_)) }
Check 'manifest: is valid JSON' ($null -ne $m)
if ($null -ne $m) {
    Check 'manifest: tool, version, host' ($m.tool -ceq 'Collect-Trawl.ps1' -and $m.version -ceq $script:ToolVersion -and $m.host -ceq 'TEST-HOST')
    # ConvertFrom-Json in PowerShell 7 turns ISO times into dates, so compare as dates.
    Check 'manifest: start and end' (([datetime]$m.startedUtc).ToUniversalTime() -eq (New-Object System.DateTime(2026, 1, 2, 3, 4, 5, [System.DateTimeKind]::Utc)) -and $null -ne $m.endedUtc)
    Check 'manifest: elevated is a boolean' ($m.elevated -is [bool] -and $m.elevated -eq $false)
    Check 'manifest: parameters' ($m.parameters.out -ceq 'C:\out "x"' -and $m.parameters.noListing -eq $true -and $m.parameters.includeSecrets -eq $false)
    Check 'manifest: notes' (@($m.notes).Count -eq 3 -and @($m.notes)[0] -like '*-IncludeToolSettings*' -and @($m.notes)[1] -like '*-IncludeContent*' -and @($m.notes)[2] -ceq 'a note')
    Check 'manifest: what was left out on purpose' (@($m.notCollected).Count -eq $settings.Count + $content.Count -and @($m.notCollected | Where-Object { $_.source -cnotlike ($script:Tree + '*') -or ($_.reason -notlike '*-IncludeToolSettings*' -and $_.reason -notlike '*-IncludeContent*') }).Count -eq 0)
    Check 'manifest: no contents of what was left out' (-not $text.Contains('made-up file'))
    Check 'manifest: what the listing left out' ($m.listing.files -eq $all.Count -and $m.listing.foldersSkipped -eq [int]$haveJunction -and $m.listing.foldersSkippedBy.link -eq [int]$haveJunction -and $m.listing.filesFailed -eq 0 -and @($m.listing.filesFailedFirst).Count -eq 0)
    if ($haveJunction) { Check 'manifest: the skipped folder is named' (@($m.listing.foldersSkippedFirst)[0].path -ceq $junction) }
    Check 'manifest: every file is listed' (@($m.files).Count -eq $wanted.Count + 1)
    $one = @($m.files | Where-Object { $_.path -ceq ('C/Users/alice/AppData/Roaming/Microsoft/Windows/Recent/' + $accent) })
    Check 'manifest: a name outside ASCII round-trips' ($one.Count -eq 1 -and $one[0].source -ceq ($script:Tree + 'Users\alice\AppData\Roaming\Microsoft\Windows\Recent\' + $accent))
    Check 'manifest: file fields' ($one.Count -eq 1 -and $one[0].sha256 -cmatch '^[0-9a-f]{64}$' -and $one[0].method -ceq 'copy' -and $one[0].size -gt 0)
    $live = @($m.files | Where-Object { $_.path -ceq 'Live/system.csv' })
    Check 'manifest: live file is generated' ($live.Count -eq 1 -and $live[0].method -ceq 'generated')
    Check 'manifest: error round-trips' (@($m.errors).Count -eq 1 -and @($m.errors)[0].step -ceq 'a step' -and @($m.errors)[0].message -ceq "line one`r`nline two" -and @($m.errors)[0].target -ceq ('C:\some "quoted" path\' + $accent))
}

$zipPath = $script:Base + '\out.zip'
$count = Write-Zip $script:Stage $zipPath
function Test-Zip([string]$Path, [int]$Count) {
    $entries = @(Get-TestZip $Path)
    $names = @($entries | ForEach-Object { $_.FullName })
    Check ('zip: one entry per file ({0})' -f $names.Count) ($names.Count -eq $wanted.Count + 2 -and $count -eq $names.Count)
    Check 'zip: collection.json is first' ($names[0] -ceq 'collection.json')
    Check 'zip: forward slashes only' (@($names | Where-Object { $_.Contains('\') -or $_.StartsWith('/') -or $_.Contains(':') }).Count -eq 0)
    Check 'zip: no folder entries' (@($names | Where-Object { $_.EndsWith('/') }).Count -eq 0)
    Check 'zip: has Live/ and C/' (($names -ccontains 'Live/system.csv') -and ($names -ccontains 'C/Windows/Prefetch/CMD.EXE-0BD30981.pf'))
    Check 'zip: has the $I record and not the $R' (($names -ccontains ('C/$Recycle.Bin/' + $sid + '/$IABC123.txt')) -and @($names | Where-Object { ($_ -split '/')[-1] -like '$R*' }).Count -eq 0)
    $bad = 0
    foreach ($e in $entries) {
        if ($e.FullName -ceq 'collection.json') { continue }
        $want = @($script:Files | Where-Object { $_.Path -ceq $e.FullName })
        if ($want.Count -ne 1 -or $want[0].Sha256 -cne (Get-Sha256Text $e.Bytes)) { $bad++ }
    }
    Check ('zip: every entry matches its SHA-256 in the manifest (wrong {0})' -f $bad) ($bad -eq 0)
    $e = @($entries | Where-Object { $_.FullName -ceq 'C/Windows/Prefetch/CMD.EXE-0BD30981.pf' })
    Check 'zip: modified time is kept, as UTC (to 2 seconds)' ($e.Count -eq 1 -and [math]::Abs(($e[0].When - $stamp).TotalSeconds) -le 2)
    # And as .NET's own reader sees it, where there is one. It also checks the sums.
    try { Add-Type -AssemblyName System.IO.Compression.FileSystem } catch { return }
    if ($null -eq ('System.IO.Compression.ZipFile' -as [type])) { return }
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $wrong = 0
        foreach ($e in $entries) {
            $s = $zip.GetEntry($e.FullName).Open()
            $ms = New-Object System.IO.MemoryStream
            try { $s.CopyTo($ms) } finally { $s.Dispose() }
            if ((Get-Sha256Text $ms.ToArray()) -cne (Get-Sha256Text $e.Bytes)) { $wrong++ }
        }
        Check ('zip: .NET reads the same from it (wrong {0})' -f $wrong) ($wrong -eq 0 -and $zip.Entries.Count -eq $entries.Count)
    } finally { $zip.Dispose() }
}
Test-Zip $zipPath $count
# The writer for a .NET that cannot do it, and what it does when the zip grows over 4 GB.
$realHas = $script:Has.Zip
$script:Has.Zip = $false
Test-Zip ($script:Base + '\old.zip') (Write-Zip $script:Stage ($script:Base + '\old.zip'))
$script:ZipBig = [long]2000
Test-Zip ($script:Base + '\old64.zip') (Write-Zip $script:Stage ($script:Base + '\old64.zip'))
$script:ZipBig = [long]4294967295
$script:ZipMost = [long]20
$threw = $false
try { [void](Write-Zip $script:Stage ($script:Base + '\old4gb.zip')) } catch { $threw = $true }
Check 'zip: a file too large for the old writer stops it, and no zip is left' ($threw -and -not [System.IO.File]::Exists($script:Base + '\old4gb.zip'))
$script:ZipMost = [long]4294967295
$script:Has.Zip = $realHas

# --- a zip that cannot be finished ----------------------------------------------
$before = [System.IO.File]::ReadAllBytes($zipPath)
$threw = $false
try { [void](Write-Zip $script:Stage $zipPath) } catch { $threw = $true }
Check 'zip: one that is already there is an error and is left alone' ($threw -and (Get-Sha256Text $before) -ceq (Get-Sha256Text ([System.IO.File]::ReadAllBytes($zipPath))))
$zip2 = $script:Base + '\out2.zip'
$hold = New-Object System.IO.FileStream(($script:Stage + '\C\Windows\System32\sru\SRUDB.dat'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
$threw = $false
try { [void](Write-Zip $script:Stage $zip2) } catch { $threw = $true } finally { $hold.Dispose() }
Check 'zip: an unfinished one is removed' ($threw -and -not [System.IO.File]::Exists($zip2))

# --- tables, and a file that was written but never recorded -------------------
$odd = 'text'.ToString      # a method, not a value: it must not stop the table being written
$tableRows = @(
    @{ Name = 'one, two'; When = $stamp; List = @('a', 'b'); Odd = $odd },
    (New-Object PSObject -Property @{ Name = $accent; When = $null; List = $null; Odd = 5 })
)
$threw = $false
try { Save-Table -File 'table.csv' -Columns ('Name', 'When', 'List', 'Missing', 'Odd') -Rows $tableRows -Source 'made up' } catch { $threw = $true }
$back = @()
if (-not $threw) { $back = @(Get-TestCsv ($script:LiveDir + '\table.csv')) }
Check 'table: an odd value does not stop it' (-not $threw -and $back.Count -eq 2)
Check 'table: values round-trip' ($back.Count -eq 2 -and $back[0].Name -ceq 'one, two' -and $back[0].When -ceq '2021-03-04T05:06:07.1234567Z' -and $back[0].List -ceq 'a; b' -and $back[1].Name -ceq $accent -and $back[1].When -ceq '' -and $back[1].Odd -ceq '5')
Check 'table: it is recorded' (@($script:Files | Where-Object { $_.Path -ceq 'Live/table.csv' }).Count -eq 1)
Save-Table -File 'empty.csv' -Columns ('A', 'B') -Rows $null -Source 'made up'
Check 'table: an empty table is a header and nothing else' ([System.IO.File]::ReadAllText($script:LiveDir + '\empty.csv') -ceq "A,B`r`n")
$stray = $script:LiveDir + '\stray.csv'
[System.IO.File]::WriteAllText($stray, 'x')
$filesBefore = $script:Files.Count
$errorsBefore = $script:Errors.Count
Remove-Unrecorded
Check 'unrecorded: a file that was never recorded is removed and reported' (-not [System.IO.File]::Exists($stray) -and $script:Errors.Count -eq $errorsBefore + 1 -and $script:Errors[$script:Errors.Count - 1].Target -ceq 'Live/stray.csv')
$left = @([System.IO.Directory]::GetFiles($script:Prefix + $script:Stage, '*', [System.IO.SearchOption]::AllDirectories)).Count
Check ('unrecorded: every recorded file is left alone ({0})' -f $left) ($script:Files.Count -eq $filesBefore -and $left -eq $filesBefore + 1)

# --- copying, with secrets ----------------------------------------------------
Start-TestCollection 'stage2' $true
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'secrets: SAM and SECURITY are collected when asked for' ($got.ContainsKey('C/Windows/System32/config/SAM') -and $got.ContainsKey('C/Windows/System32/config/SECURITY'))
Check 'secrets: nothing else changes' ($script:Files.Count -eq $wanted.Count + 2 -and $script:Errors.Count -eq 0)

# --- copying, with tool settings ------------------------------------------------
Start-TestCollection 'stage2b' $false $true
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'settings: every one is collected when asked for, the hidden one too' (@($settings | Where-Object { -not $got.ContainsKey('C/' + $_.Replace('\', '/')) }).Count -eq 0)
Check 'settings: nothing else changes' ($script:Files.Count -eq $wanted.Count + $settings.Count -and $script:Errors.Count -eq 0 -and $script:NotCollected.Count -eq $content.Count)

# --- copying, with what people wrote ----------------------------------------------
Start-TestCollection 'stage2c' $false $false $true
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'content: every one is collected when asked for' (@($content | Where-Object { -not $got.ContainsKey('C/' + $_.Replace('\', '/')) }).Count -eq 0)
Check 'content: nothing else changes' ($script:Files.Count -eq $wanted.Count + $content.Count -and $script:Errors.Count -eq 0 -and $script:NotCollected.Count -eq $settings.Count)

# --- a file that cannot be opened, and one that is in use ---------------------
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\sru\SRUDB.dat'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$lockB = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\winevt\Logs\Security.evtx'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::ReadWrite)
try { Start-TestCollection 'stage3' $false } finally { $lockA.Dispose(); $lockB.Dispose() }
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
Check 'locked: the locked file is not in the collection' (-not $got.ContainsKey('C/Windows/System32/sru/SRUDB.dat'))
Check 'locked: no partial copy is left behind' (-not [System.IO.File]::Exists($script:Stage + '\C\Windows\System32\sru\SRUDB.dat'))
Check 'locked: it is in the errors, saying what is needed' ($script:Errors.Count -eq 1 -and $script:Errors[0].Target -ceq ($script:Tree + 'Windows\System32\sru\SRUDB.dat') -and $script:Errors[0].Message -like '*administrator*')
Check 'locked: a file open for writing elsewhere is still copied' ($got.ContainsKey('C/Windows/System32/winevt/Logs/Security.evtx'))
Check 'locked: everything else is still collected' ($script:Files.Count -eq $wanted.Count - 1)

# --- a hive and logs that come from shadow copies (esentutl is stood in for) ------
$realLocked = ${function:Copy-LockedFile}
function Copy-LockedFile([string]$Source, [string]$Dest, [string]$RegKey) {
    [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($Dest))
    [System.IO.File]::WriteAllText($Dest, 'made up')
    return @{ Method = 'esentutl-vss'; Tried = @() }
}
Reset-Collection
$script:Stage = [System.IO.Path]::Combine($script:Base, 'stage3b')
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\config\SYSTEM'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$script:Elevated = $true
try { Save-Hive -Rel 'Windows\System32\config\SOFTWARE'; $quietNotes = $script:Notes.Count; Save-Hive -Rel 'Windows\System32\config\SYSTEM'; Save-Hive -Rel 'Windows\System32\config\SYSTEM' }
finally { $script:Elevated = $false; $lockA.Dispose() }
$hiveNotes = @($script:Notes)
# The browser's history and the server's access log, while something has them open.
Reset-Collection
$script:Stage = [System.IO.Path]::Combine($script:Base, 'stage3c')
$lockA = New-Object System.IO.FileStream(($script:Tree + 'Users\alice\AppData\Local\Google\Chrome\User Data\Default\History'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$lockB = New-Object System.IO.FileStream(($script:Tree + 'Windows\System32\LogFiles\Sum\Current.mdb'), [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
$script:Elevated = $true
try { Save-Patterns -Locked -Patterns @('Users\*\AppData\Local\Google\Chrome\User Data\*\History', 'Windows\System32\LogFiles\Sum\*.mdb') }
finally { $script:Elevated = $false; $lockA.Dispose(); $lockB.Dispose(); ${function:Copy-LockedFile} = $realLocked }
$byMethod = @($script:Files | Where-Object { $_.Method -ceq 'esentutl-vss' } | ForEach-Object { $_.Path } | Sort-Object)
Check 'locked: open history and access logs go through the shadow copy' ($script:Files.Count -eq 4 -and ($byMethod -join '|') -ceq 'C/Users/alice/AppData/Local/Google/Chrome/User Data/Default/History|C/Windows/System32/LogFiles/Sum/Current.mdb')
Check 'hives: the note about shadow copies is there once, and only when one was used' ($quietNotes -eq 0 -and $hiveNotes.Count -eq 1 -and $hiveNotes[0] -like '*own shadow copy*')

# --- things that are missing ---------------------------------------------------
[System.IO.Directory]::Delete($script:Tree + 'Windows\Prefetch', $true)
[System.IO.File]::Delete($script:Tree + 'Windows\System32\config\SOFTWARE')
Start-TestCollection 'stage4' $false
$targets = @($script:Errors | ForEach-Object { $_.Target })
Check 'missing: a missing folder and a missing hive are reported, and nothing else' ($script:Errors.Count -eq 2 -and ($targets -ccontains ($script:Tree + 'Windows\Prefetch')) -and ($targets -ccontains ($script:Tree + 'Windows\System32\config\SOFTWARE')))
Check 'missing: the rest is still collected' ($script:Files.Count -eq $wanted.Count - 3)

# --- a machine with more on it: web servers, other browsers, strange places ---------
$script:Tree = $script:Base + '\tree2\'
$recent = [System.DateTime]::UtcNow.AddDays(-2)
$longAgo = [System.DateTime]::UtcNow.AddDays(-400)
New-TestFile 'Windows\System32\inetsrv\config\applicationHost.config' '<configuration><system.applicationHost><sites><site name="shop" id="7"><application path="/"><virtualDirectory path="/" physicalPath="C:\sites\shop" /></application><logFile directory="C:\weblogs" /></site></sites></system.applicationHost></configuration>'
New-TestFile 'xampp\apache\conf\httpd.conf' "ServerRoot `"C:/xampp/apache`"`r`nCustomLog `"D:/nowhere/access.log`" common`r`nErrorLog `"logs/error.log`"`r`n"
$more = @(
    'weblogs\W3SVC7\u_ex261201.log',
    'xampp\apache\logs\access.log',
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\History',
    'Users\alice\AppData\Roaming\Opera Software\Opera Stable\History',
    'Users\alice\AppData\Local\Vivaldi\User Data\Default\Bookmarks',
    'Program Files\ScreenConnect\App_Data\Session.db',
    'ProgramData\TightVNC\Server\Logs\tvnserver.log',
    'Users\Public\notes.ps1',
    'ProgramData\readme.txt'
)
$leave = @(
    'weblogs\W3SVC7\u_ex200101.log',                       # too old
    'Users\Public\my passwords.txt',                       # the name says what it holds
    'Users\Public\report.docx',                            # a document
    'Users\alice\AppData\Local\Temp\tool.exe',             # a program
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Login Data',
    'Users\alice\AppData\Local\BraveSoftware\Brave-Browser\User Data\Default\Network\Cookies',
    'Users\alice\AppData\Local\Microsoft\Terminal Server Client\Cache\bcache24.bmc'
)
foreach ($rel in ($more + $leave)) { New-TestFile $rel ('made up: ' + $rel); [System.IO.File]::SetLastWriteTimeUtc($script:Tree + $rel, $recent) }
[System.IO.File]::SetLastWriteTimeUtc($script:Tree + 'weblogs\W3SVC7\u_ex200101.log', $longAgo)
New-TestFile 'sites\shop\index.aspx' 'made up'
New-TestFile 'sites\shop\picture.png' 'made up'

Start-TestCollection 'stage5' $false
$got = @{}
foreach ($f in $script:Files) { $got[$f.Path] = $f }
$notGot = @($more | Where-Object { -not $got.ContainsKey('C/' + $_.Replace('\', '/')) })
Check ('more: web logs, other browsers, remote tools and strange files are taken (missing: {0})' -f ($notGot -join ' | ')) ($notGot.Count -eq 0)
$taken = @($leave | Where-Object { $got.ContainsKey('C/' + $_.Replace('\', '/')) })
Check ('more: old logs, secrets, documents, programs and passwords are not ({0})' -f ($taken -join ' | ')) ($taken.Count -eq 0)
Check 'more: the settings of the web servers are read and not taken' (-not $got.ContainsKey('C/Windows/System32/inetsrv/config/applicationHost.config') -and -not $got.ContainsKey('C/xampp/apache/conf/httpd.conf'))
Check 'more: the pages of a site with code in them are listed' ($got.ContainsKey('Live/web_pages.csv') -and @(Get-TestCsv ($script:LiveDir + '\web_pages.csv') | ForEach-Object { $_.Path }) -join '|' -like '*\sites\shop\index.aspx')
$said = @{}
foreach ($x in $script:NotCollected) { $said[$x.Source.Replace($script:Tree, '').Replace('C:\', '')] = $x.Reason }
Check 'more: a name that says password is named and not opened' ($said.ContainsKey('Users\Public\my passwords.txt'))
Check 'more: the pictures of other screens are named, with the switch' ([string]$said['Users\alice\AppData\Local\Microsoft\Terminal Server Client\Cache\bcache24.bmc'] -like '*-IncludeScreens*')
Check 'more: an old log is named, with the switch' ([string]$said['weblogs\W3SVC7\u_ex200101.log'] -like '*-WebDays*')

$looked = @(Get-Looked)
$byId = @{}
foreach ($l in $looked) { $byId[$l.Id] = $l }
$items = @(foreach ($g in (Get-Catalogue)) { foreach ($i in $g.items) { $i } })
Check 'looked: one line for every item of the catalogue' ($looked.Count -eq $items.Count -and $byId.Count -eq $items.Count)
Check 'looked: what was found is counted' ($byId['chromium-history'].Copied -eq 2 -and $byId['iis-logs'].Copied -eq 1 -and $byId['iis-logs'].Bytes -gt 0 -and $byId['anydesk'].Found -eq 0)
Check 'looked: what was left out says why' ($byId['mft'].Skipped -like 'only trawl-collect*' -and $byId['registry-secrets'].Skipped -like '*-IncludeSecrets' -and $byId['saved-rdp'].Skipped -like '*-IncludeToolSettings')
Check 'looked: the bytes add up to the files taken' (($looked | Where-Object { $byId[$_.Id].Bytes -gt 0 } | ForEach-Object { $_.Bytes } | Measure-Object -Sum).Sum -eq (($script:Files | ForEach-Object { $_.Size } | Measure-Object -Sum).Sum))
$summary = @(Get-Summary $looked)
Check 'summary: a line for every group' ($summary.Count -ge @(Get-Catalogue).Count -and ($summary -join "`n") -like '*Web servers*')

$script:SkipStrange = $true
Start-TestCollection 'stage6' $false
Check 'strange: -NoStrange leaves them, and says so' (@($script:Files | Where-Object { $_.Path -like 'C/Users/Public/*' }).Count -eq 0 -and @(Get-Looked | Where-Object { $_.Id -eq 'strange-files' })[0].Skipped -ceq '-NoStrange')
$script:SkipStrange = $false

# --- the list, and the live files -------------------------------------------------
$text = @(Write-Catalogue) -join "`n"
$absent = @($items | Where-Object { -not $text.Contains($_.name) })
Check ('list: every item is there (missing {0})' -f $absent.Count) ($absent.Count -eq 0)
$source = [System.IO.File]::ReadAllText([System.IO.Path]::Combine((Split-Path -Parent $here), 'Collect-Trawl.ps1'))
$known = @{}
foreach ($i in $items) { foreach ($w in $i.where) { if ($w.StartsWith('Live\')) { $known[$w.Substring(5)] = $true } } }
$made = @([regex]::Matches($source, '(?:Save-Table -File |Save-Text |Register-LiveFile )''([a-z_]+\.(?:csv|txt))''') | ForEach-Object { $_.Groups[1].Value } | Sort-Object -Unique)
$unlisted = @($made | Where-Object { -not $known.ContainsKey($_) })
$unmade = @($known.Keys | Where-Object { $made -notcontains $_ })
Check ('list: it has every live file the script writes, and no other ({0} | {1})' -f ($unlisted -join ', '), ($unmade -join ', ')) ($made.Count -gt 20 -and $unlisted.Count -eq 0 -and $unmade.Count -eq 0)

# --- what is still set to run: the same cases as the program's tests -------------------
# Commands an antivirus would react to are put together here, so that no file holds one.
$filling = @{
    '{window}' = '-w' + 'indowstyle hid' + 'den'; '{encoded}' = '-e' + 'nc ' + ('SQBFAFgA' * 6); '{word}' = 'hunter' + '2'; '{delete}' = 'r' + 'd /s /q'
    '{fetch}' = '(New-Object Net.Web' + 'Client).Down' + 'loadStr' + 'ing(''http://a.example/x'')'
}
function Expand-Case([string]$Text) { foreach ($k in $filling.Keys) { $Text = $Text.Replace($k, $filling[$k]) }; return $Text }
function New-CaseEntry($Case, [datetime]$At) {
    $e = New-Entry @{ Kind = [string]$Case.kind; Name = [string]$Case.entry; Runs = (Expand-Case ([string]$Case.runs)); Where = [string]$Case.where; Value = [string]$Case.value }
    foreach ($k in 'Program', 'Target', 'Exists', 'Signed') { $e[$k] = [string]$Case.$k }
    $e.SetUp = $At.AddDays(-[int]$Case.days)
    $e.Off = [bool]$Case.off
    $e.Hidden = [bool]$Case.hidden
    foreach ($s in @($Case.given)) { if ($s) { Add-Sign $e $s } }
    return $e
}
$cases = Get-TestJson ([System.IO.File]::ReadAllText([System.IO.Path]::Combine((Split-Path -Parent $here), 'testdata\persist-cases.json')))
$madeUpNow = New-Object System.DateTime(2026, 5, 1, 12, 0, 0, [System.DateTimeKind]::Utc)
foreach ($c in $cases.judge) {
    $e = New-CaseEntry $c $madeUpNow
    $since = $madeUpNow.AddYears(-3)
    if ($c.installed) { $since = $madeUpNow.AddDays(-[int]$c.installed) }
    Set-Rank $e $madeUpNow $since
    $want = @(@($c.signs) + @($c.alsoSigns) | Where-Object { $_ } | Sort-Object)
    Check ('persist: {0}: {1}, {2}' -f $c.name, $e.Rank, (@($e.Signs) -join ' ')) ($e.Rank -ceq $c.rank -and (@($e.Signs | Sort-Object) -join ' ') -ceq ($want -join ' '))
}
foreach ($c in $cases.hide) { $is = Hide-Secret (Expand-Case $c[0]); Check ('persist: hidden: ' + $is) ($is -ceq $c[1]) }
foreach ($c in $cases.off) { $is = Get-TurnOff (New-CaseEntry $c[0] $madeUpNow); Check ('persist: how to turn off: ' + $is) ($is -ceq $c[1]) }
foreach ($c in $cases.split) { $two = @(Split-Program $c[0]); Check ('persist: divided: ' + $c[0]) ($two[0] -ceq $c[1] -and $two[1] -ceq $c[2]) }
Check 'persist: a name cannot send codes to the console' ((Format-Plain ('a' + [char]27 + '[2J' + [char]0x202E + "b`r`nc")) -ceq 'a[2Jb  c')

# The list and the table, from made-up entries.
$r = Get-PersistRules
$some = New-Object System.Collections.ArrayList
foreach ($c in $cases.judge) { [void]$some.Add((New-CaseEntry $c $madeUpNow)) }
$app = New-Entry @{ Kind = 'service'; Name = 'AnyDesk'; Runs = 'x'; Program = 'C:\Program Files\AnyDesk\AnyDesk.exe'; Exists = 'yes'; Signed = 'yes'; Part = 'AnyDesk' }
[void]$some.Add($app)
$ranked = @(Get-Ranked $some $madeUpNow $madeUpNow.AddYears(-3))
Check 'persist: a part of a remote access program is said once, under the program' ($app.Rank -ceq 'ordinary' -and $app.Why -like '*AnyDesk*')
$ranks = @($ranked | ForEach-Object { $_.Rank })
Check 'persist: what to look at first comes first' (($ranks -join ' ') -match '^(first ?)+(look ?)+(ordinary ?)+$')
$madeUpPlace = @{ Step = 'services'; Where = 'HKLM\Made\Up'; Who = ''; Empty = ''; Away = $false; Items = (New-Object System.Collections.ArrayList) }
Set-Places @($madeUpPlace) $ranked
$screen = @(Get-Report $ranked @($madeUpPlace) @('tasks') $madeUpNow 119 | ForEach-Object { $_.Text })
$joined = (($screen -join ' ') -replace '\s+', ' ')
Check ('persist: at most {0} items on the screen in full' -f $r.Show) (@($screen | Where-Object { $_ -match '^[ \d]\d\. ' }).Count -eq $r.Show -and $joined.Contains('more, in the text file beside the zip'))
Check 'persist: the advice, the places and what could not be read are there' ($joined.Contains('keep the zip first') -and $joined.Contains('HKLM\Made\Up') -and $joined.Contains('Not everything could be read: tasks.'))
$whole = @(Get-Report $ranked @($madeUpPlace) @() $madeUpNow 0 | ForEach-Object { $_.Text })
Check 'persist: the file has everything that stands out' (@($whole | Where-Object { $_ -match '^[ \d]\d\. |^\d{3}\. ' }).Count -eq @($ranked | Where-Object { $_.Rank -ne 'ordinary' }).Count)
$none = ((Get-Report @() @() @() $madeUpNow 119 | ForEach-Object { $_.Text }) -join ' ') -replace '\s+', ' '
Check 'persist: when nothing stands out it says so, and not that the machine is clean' ($none.Contains($r.words.none) -and $none -notmatch '\bclean\b')

# The program writes this made-up machine the same, line for line.
$made = Get-TestJson ([System.IO.File]::ReadAllText([System.IO.Path]::Combine((Split-Path -Parent $here), 'testdata\report.json')))
function ConvertTo-MadeTime($When) {
    if ($When -is [datetime]) { return $When.ToUniversalTime() }     # PowerShell 7 has already read it
    return [datetime]::Parse([string]$When, $script:Inv, [System.Globalization.DateTimeStyles]'AssumeUniversal, AdjustToUniversal')
}
$madePlaces = @(foreach ($p in $made.places) { @{ Step = [string]$p.step; Where = [string]$p.where; Who = [string]$p.who; Empty = [string]$p.empty; Away = [bool]$p.away; Items = (New-Object System.Collections.ArrayList) } })
$madeList = @(foreach ($x in $made.entries) {
        $e = New-Entry @{}
        foreach ($k in 'Kind', 'Name', 'Runs', 'Where', 'Program', 'Target', 'Exists', 'Signed', 'Signer', 'Why') { $e[$k] = [string]$x.$k }
        if ($x.rank) { $e.Rank = [string]$x.rank }
        if ($x.setUp) { $e.SetUp = ConvertTo-MadeTime $x.setUp }
        $e.Off = [bool]$x.off
        Set-Places @($madePlaces | Where-Object { $_.Step -ceq $x.step }) @(, $e)
        $e
    })
$got = @(foreach ($width in 0, 79, 119) { foreach ($l in (Get-Report $madeList $madePlaces @($made.away) (ConvertTo-MadeTime $made.now) $width)) { '{0}|{1}|{2}' -f $width, $l.Tone, $l.Text } })
$want = @([System.IO.File]::ReadAllLines([System.IO.Path]::Combine((Split-Path -Parent $here), 'testdata\report.txt')))
$off = ''
for ($i = 0; $i -lt [math]::Max($got.Count, $want.Count); $i++) { if ([string]$got[$i] -cne [string]$want[$i]) { $off = 'line {0} is "{1}", not "{2}"' -f ($i + 1), $got[$i], $want[$i]; break } }
Check ('persist: the list is the one the program writes: ' + $off) ($off -eq '' -and $want.Count -gt 100)
$columns = ($script:PersistColumns -join ',')
Check 'persist: the columns are the ones the website reads' ($columns -ceq 'Rank,Kind,Name,Runs,Where,Account,SetUpUtc,Signed,Running,Why,TurnOff')
# Nothing in the check may change the machine.
$from = $source.IndexOf('# What is still set to run' + $(if ($source.Contains("`r`n")) { "`r`n" } else { "`n" }) + '# ---')
$part = $source.Substring($from, $source.IndexOf('# collection.json and the zip', $from) - $from)
$changes = @([regex]::Matches($part, '(?i)\b(?:Set-(?:Service|ItemProperty|Item|MpPreference|Content|Acl)|Remove-[A-Z]\w+|Stop-\w+|Disable-\w+|Start-Process|New-(?:Service|ItemProperty|Item)|Invoke-Expression|SetValue|DeleteSubKey|DeleteValue|CreateSubKey|Unregister-\w+|WriteAll\w+)\b') | ForEach-Object { $_.Value })
Check ('persist: nothing in the check changes anything ({0})' -f ($changes -join ', ')) ($from -gt 0 -and $changes.Count -eq 0)

# --- the ways of an older Windows ---------------------------------------------------
if (Get-Command ConvertFrom-Json -ErrorAction SilentlyContinue) {
    function Test-Same($A, $B) {
        if ($null -eq $A -or $null -eq $B) { return $null -eq $A -and $null -eq $B }
        if ($A -is [array] -or $B -is [array]) {
            if (-not ($A -is [array] -and $B -is [array]) -or $A.Length -ne $B.Length) { return $false }
            for ($i = 0; $i -lt $A.Length; $i++) { if (-not (Test-Same $A[$i] $B[$i])) { return $false } }
            return $true
        }
        if ($A -is [System.Management.Automation.PSCustomObject]) {
            $names = @($A.PSObject.Properties | ForEach-Object { $_.Name })
            if (@($B.PSObject.Properties).Length -ne $names.Length) { return $false }
            foreach ($n in $names) { if (-not (Test-Same $A.$n $B.$n)) { return $false } }
            return $true
        }
        return $A -ceq $B -and ($A -is [string]) -eq ($B -is [string])
    }
    Check 'old: the catalogue is read as ConvertFrom-Json reads it' (Test-Same ($script:CatalogueJson | ConvertFrom-Json) (Read-Json $script:CatalogueJson))
    Check 'old: the signs are read as ConvertFrom-Json reads them' (Test-Same ($script:PersistJson | ConvertFrom-Json) (Read-Json $script:PersistJson))
}
$j = Read-Json '{"a": [], "b": [[1, -2], ["x"]], "c": {"d": "q\"\\\u00e9\n"}, "e": true, "f": null, "g": [{"h": 1.5}]}'
Check 'old: JSON: lists in lists, an empty one, signs and numbers' ($j.a.Length -eq 0 -and $j.b[0][1] -eq -2 -and $j.b[1][0] -ceq 'x' -and $j.c.d -ceq ('q"\' + [char]0xE9 + "`n") -and $j.e -eq $true -and $null -eq $j.f -and $j.g[0].h -eq 1.5)

$csv = $script:Base + '\back.csv'
[System.IO.File]::WriteAllText($csv, "A,B,C`r`n1,`"two, `"`"2`"`"`",`r`n`"a`r`nb`",,3`r`n", $script:Utf8)
$back = Read-Csv $csv
Check 'old: a table is read back, quotes and line breaks and all' ($back.Length -eq 2 -and $back[0].B -ceq 'two, "2"' -and $back[0].C -ceq '' -and $back[1].A -ceq "a`r`nb" -and $back[1].C -ceq '3')
[System.IO.File]::WriteAllText($csv, "A,B`r`n", $script:Utf8)
Check 'old: a table with nothing in it has no rows' ((Read-Csv $csv).Length -eq 0)

$script:ProcNames = @{ '4' = 'System'; '900' = 'svchost.exe' }
$net = Read-Netstat ("`r`nActive Connections`r`n`r`n  Proto  Local Address          Foreign Address        State           PID`r`n" +
    "  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       900`r`n  TCP    10.0.0.5:50000         203.0.113.9:443        ESTABLISHED     77`r`n" +
    "  TCP    10.0.0.5:50001         203.0.113.9:443        TIME_WAIT       0`r`n  TCP    [::]:445               [::]:0                 LISTENING       4`r`n" +
    "  UDP    0.0.0.0:123            *:*                                    900`r`n  UDP    [fe80::1%5]:546        *:*                                    900`r`n") @{}
Check 'old: netstat: every connection' ($net.Tcp.Count -eq 4 -and $net.Udp.Count -eq 2)
$c = $net.Tcp[1]
Check 'old: netstat: a connection, in the words of the newer command' ($c.LocalAddress -ceq '10.0.0.5' -and $c.LocalPort -eq 50000 -and $c.RemoteAddress -ceq '203.0.113.9' -and $c.RemotePort -ceq '443' -and $c.State -ceq 'Established' -and $c.OwningProcess -ceq '77')
Check 'old: netstat: listening, the program and IPv6' ($net.Tcp[0].State -ceq 'Listen' -and $net.Tcp[0].ProcessName -ceq 'svchost.exe' -and $net.Tcp[2].State -ceq 'TimeWait' -and $net.Tcp[3].LocalAddress -ceq '::' -and $net.Udp[1].LocalAddress -ceq 'fe80::1%5' -and $net.Udp[1].LocalPort -eq 546)
$net = Read-Netstat ("  TCP    0.0.0.0:135            0.0.0.0:0              ABH" + [char]0xD6 + "REN         900`r`n  TCP    10.0.0.5:50000         203.0.113.9:443        HERGESTELLT     77`r`n  TCP    10.0.0.5:50001         203.0.113.9:443        ZWEI WORTE      77`r`n") @{ '10.0.0.5:50000|203.0.113.9:443' = 'Established' }
Check 'old: netstat: in another language' ($net.Tcp.Count -eq 3 -and $net.Tcp[0].State -ceq 'Listen' -and $net.Tcp[1].State -ceq 'Established' -and $net.Tcp[2].State -ceq 'ZWEI WORTE')

$bits = @(Read-Bitsadmin ("`r`nBITSADMIN version 3.0`r`n`r`nGUID: {AAAAAAAA-1111-2222-3333-444444444444} DISPLAY: 'Font's Download'`r`nTYPE: DOWNLOAD STATE: TRANSIENT_ERROR OWNER: PC\pat smith`r`nPRIORITY: NORMAL FILES: 0 / 2 BYTES: 0 / UNKNOWN`r`n" +
        "CREATION TIME: " + (New-Object System.DateTime(2026, 4, 20, 9, 8, 7)).ToString() + " MODIFICATION TIME: UNKNOWN`r`nJOB FILES: `r`n`t0 / UNKNOWN WORKING https://a.example/one two.bin -> C:\Users\pat\one two.bin`r`n`t5 / 5 WORKING https://a.example/b -> C:\b`r`nNOTIFICATION COMMAND LINE: C:\x.exe -y`r`n`r`n" +
        "GUID: {BBBBBBBB-1111-2222-3333-444444444444} DISPLAY: ''`r`nTYPE: DOWNLOAD STATE: SUSPENDED OWNER: PC\pat`r`nJOB FILES: `r`nNOTIFICATION COMMAND LINE: none`r`n`r`nListed 2 job(s).`r`n"))
Check 'old: bitsadmin: every job' ($bits.Length -eq 2 -and $bits[0].JobId -ceq '{aaaaaaaa-1111-2222-3333-444444444444}' -and $bits[0].DisplayName -ceq "Font's Download" -and $bits[0].State -ceq 'TransientError' -and $bits[0].Owner -ceq 'PC\pat smith')
Check 'old: bitsadmin: files, time and command' (($bits[0].RemoteName -join '|') -ceq 'https://a.example/one two.bin|https://a.example/b' -and ($bits[0].LocalName -join '|') -ceq 'C:\Users\pat\one two.bin|C:\b' -and $bits[0].Created -eq (New-Object System.DateTime(2026, 4, 20, 9, 8, 7)) -and $bits[0].NotifyCommand -ceq 'C:\x.exe -y')
Check 'old: bitsadmin: a job with nothing in it' ($bits[1].State -ceq 'Suspended' -and $bits[1].RemoteName.Length -eq 0 -and $bits[1].NotifyCommand -ceq '' -and $null -eq $bits[1].Created)
Check 'old: bitsadmin: no jobs' (@(Read-Bitsadmin "BITSADMIN version 3.0`r`nListed 0 job(s).`r`n").Length -eq 0)

$xml = '<?xml version="1.0" encoding="UTF-16"?><Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task"><RegistrationInfo><Date>2024-07-01T12:00:00Z</Date><Author>PC\pat</Author></RegistrationInfo>' +
    '<Principals><Principal id="A"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals><Settings><Enabled>false</Enabled></Settings>' +
    '<Actions Context="A"><Exec><Command>C:\a b\x.exe</Command><Arguments>-go "1 &amp; 2"</Arguments></Exec><!-- not an action --><ComHandler><ClassId>{1}</ClassId></ComHandler></Actions></Task>'
$task = Get-TaskRow '\Folder\Sync' ([char]0xFEFF + $xml) '' $null
Check 'old: a task from its file' ($task.TaskName -ceq 'Sync' -and $task.TaskPath -ceq '\Folder\' -and $task.Actions -ceq 'C:\a b\x.exe -go "1 & 2" | COM handler {1}' -and $task.RunLevel -ceq 'Highest' -and $task.State -ceq 'Disabled' -and $task.Author -ceq 'PC\pat' -and $task.Registered -ceq '2024-07-01T12:00:00.0000000Z' -and $null -eq $task.LastRunTime)
Check 'old: the account of a task, without the part every Windows has' ($task.RunAs -ne '' -and -not $task.RunAs.Contains('\') -and -not $task.RunAs.StartsWith('S-1-'))
$task = Get-TaskRow '\Top' $xml 'Ready' (New-Object PSObject -Property @{ LastRunTime = (New-Object System.DateTime(1999, 11, 30)); LastTaskResult = -2147024894; NextRunTime = $stamp })
Check 'old: a task from the Task Scheduler' ($task.TaskPath -ceq '\' -and $task.State -ceq 'Ready' -and $task.LastRunTime -ceq '' -and $task.LastTaskResult -eq 2147942402 -and $task.NextRunTime -ceq '2021-03-04T05:06:07.1234567Z')

$realHas = $script:Has.Cim
$script:Has.Cim = $false
[void][System.Reflection.Assembly]::LoadWithPartialName('System.Management')
Check 'old: a time from WMI' ((Format-Utc (Get-WmiTime '20240701120000.500000+120')) -ceq '2024-07-01T10:00:00.5000000Z' -and $null -eq (Get-WmiTime '') -and $null -eq (Get-WmiTime 'x') -and (Get-WmiTime $stamp) -eq $stamp)
$ref = Get-WmiReference '\\PC\root\cimv2:Win32_UserAccount.Domain="PC",Name="o\"b\\c"'
Check 'old: a reference from WMI' ($ref.Class -ceq 'Win32_UserAccount' -and $ref.Domain -ceq 'PC' -and $ref.Name -ceq 'o"b\c')
Check 'old: a reference with no machine in it' ((Get-WmiReference '__EventFilter.Name="SCM Event Log Filter"').Name -ceq 'SCM Event Log Filter')
$script:Has.Cim = $realHas

Check 'old: another way to list the services finds them' (@(Get-PlainServices | Where-Object { $_.Name -eq 'RpcSs' -and $_.State -ceq 'Running' -and $_.StartMode -ceq 'Auto' -and $_.PathName -ne '' }).Length -eq 1)
Check 'old: another way to list the programs finds this one' (@(Get-PlainProcesses | Where-Object { $_.ProcessId -eq $PID -and $_.ExecutablePath -ne '' -and $_.StartTime -is [datetime] }).Length -eq 1)
$plain = Get-PlainSystem
Check 'old: another way to say what the system is' ($plain.Caption -like 'Windows*' -and $plain.BuildNumber -match '^\d+$' -and $plain.InstallDate -is [datetime])
$zone = Get-Zone $stamp
Check 'old: the time zone' ($zone.Id -ne '' -and $zone.Offset -eq [int][System.TimeZone]::CurrentTimeZone.GetUtcOffset($stamp).TotalMinutes)
if ($haveJunction) { Check 'old: a junction is a link to fsutil too' ((Get-ReparseTag $junction) -ceq 'link') }
$realHas = $script:Has.Views
$script:Has.Views = $false
Check 'old: the 32-bit half of the registry is found by its name' ((Get-SoftwarePath 'Registry32') -ceq 'SOFTWARE\WOW6432Node' -and (Get-SoftwarePath 'Registry64') -ceq 'SOFTWARE' -and (Get-SoftwarePath 'Default') -ceq 'SOFTWARE')
$script:Has.Views = $realHas

# PowerShell 2.0 cannot even read a file with some newer words in it, and the
# commands have to be asked for in the few places that have another way.
$words = @{
    '\[pscustomobject\]|\[ordered\]|::new\(|\$PSItem\b|\s-(?:not)?in\s|\.(?:Where|ForEach)\(\{|\b[3-6]>|\*>|#requires' = 0
    '\bConvert(?:From|To)-Json\s|\|\s*ConvertFrom-Json|\bImport-Csv\s|\bGet-Content\s+-Raw|\bInvoke-WebRequest\b|\bExpand-Archive\b|\bGet-ItemPropertyValue\b' = 0
    '\bGet-CimInstance\s+-' = 1; '\bGet-WmiObject\s+-' = 1; '\bGet-AuthenticodeSignature\s+-LiteralPath' = 1; '(?<!function )\bGet-ScheduledTask\s+-' = 1
}
$code = [regex]::Replace($source, '(?m)^\s*[#"].*$', '')            # without what is said about them, and the lists
$newer = @(foreach ($w in $words.Keys) { $n = [regex]::Matches($code, $w).Count; if ($n -ne $words[$w]) { '{0}: {1}' -f $w, $n } })
Check ('old: nothing in the script that PowerShell 2.0 lacks ({0})' -f ($newer -join ' ; ')) ($newer.Length -eq 0)

# --- Safe Mode ------------------------------------------------------------------------
Check 'safe: the kinds of it' ((Get-SafeModeName 0 0) -ceq '' -and (Get-SafeModeName 1 1) -ceq 'Safe Mode' -and (Get-SafeModeName 1 0) -ceq 'Safe Mode' -and (Get-SafeModeName 2 0) -ceq 'Safe Mode with Networking' -and (Get-SafeModeName 0 2) -ceq 'Safe Mode with Networking' -and (Get-SafeModeName 1 3) -ceq 'Directory Services Restore Mode')
if ([string]$env:SAFEBOOT_OPTION -eq '') { Check 'safe: this machine is not in it' ((Get-SafeMode) -ceq '') }
Reset-Collection
$script:Stage = $script:Base + '\safe'
$script:LiveDir = $script:Stage + '\Live'
[void][System.IO.Directory]::CreateDirectory($script:LiveDir)
$realStill = @{}
foreach ($f in 'Read-LiveTable', 'Read-Key') { $realStill[$f] = (Get-Item ('function:' + $f)).ScriptBlock }
function Read-LiveTable([string]$File) { if ($File -eq 'defender_status.csv') { return , @(@{ RealTimeProtectionEnabled = 'False'; AMRunningMode = 'Normal' }) }; return $null }
function Read-Key { return $null }
$signs = foreach ($mode in '', 'Safe Mode') {
    $script:SafeMode = $mode
    foreach ($name in 'Still', 'Unseen', 'Places') { Set-Variable -Scope Script -Name $name -Value (New-Object System.Collections.ArrayList) }
    $script:NoRead = @{}
    Find-StillSettings
    foreach ($e in $script:Still) { if ($e.Name -eq 'Real-time protection') { '{0}/{1}/{2}' -f $e.Runs, (@($e.Signs) -join ' '), $e.Extra } }
}
Check ('safe: Defender being off is no sign of anything there ({0})' -f ($signs -join ' | ')) (@($signs).Length -eq 2 -and $signs[0] -like 'off/defenderoff/*' -and $signs[1] -like 'off//*Safe Mode*')
foreach ($f in 'Read-LiveTable', 'Read-Key') { Set-Item ('function:' + $f) $realStill[$f] }
Save-Table -File 'nothing.csv' -Columns ('A', 'B') -Rows @() -Source 'made up'
Check 'safe: an empty table says that the service may not run' ($script:Errors.Count -eq 1 -and $script:Errors[0].Step -ceq 'nothing.csv' -and $script:Errors[0].Message -like '*Safe Mode*')
$script:SafeMode = ''

# --- drives --------------------------------------------------------------------
function New-MadeDrive([string]$Letter, [string]$Kind, [string]$FileSystem = '', [string]$At = '') { $d = New-Drive $Letter $Kind $At; $d.FileSystem = $FileSystem; return $d }
$madeDrives = @((New-MadeDrive 'C' 'fixed' 'NTFS'), (New-MadeDrive 'D' 'fixed' 'ReFS'), (New-MadeDrive 'E' 'usb' 'NTFS'), (New-MadeDrive 'F' 'removable' 'FAT32'), (New-MadeDrive 'G' 'cd'),
    (New-MadeDrive 'H' 'network'), (New-MadeDrive 'I' 'fixed'), (New-MadeDrive 'J' 'alias' '' 'D:\x'), (New-MadeDrive '' 'folder' 'NTFS' 'C:\Mounts\x'), (New-MadeDrive '' 'hidden' 'NTFS'))
foreach ($c in @('C', 'C'), @(' d:', 'D'), @('z:\', 'Z'), @('H', 'H'), @('all', 'C D'), @('ALL ', 'C D'), @('C,D', 'C D'), @('d;c', 'C D'), @('E D', 'E D'), @('F,E,f:,C', 'C F E')) {
    Check ('drives: "' + $c[0] + '" is ' + $c[1]) ((@(Resolve-Drives $c[0] 'C' $madeDrives) -join ' ') -ceq $c[1])
}
foreach ($c in @('', 'not a drive letter'), @('CD', 'not a drive letter'), @('C,DE', 'not a drive letter'), @('C,Z', 'has no drive Z:'), @('C,G', 'CD'), @('C,H', 'network'), @('C,I', 'BitLocker'), @('C,J', 'D:\x'), @('all,C', 'not a drive letter')) {
    $why = ''
    try { [void]@(Resolve-Drives $c[0] 'C' $madeDrives) } catch { $why = [string]$_.Exception.Message }
    Check ('drives: "' + $c[0] + '" is refused (' + $why + ')') ($why.Contains($c[1]))
}
Check 'drives: the one Windows is on comes first' ((@(Resolve-Drives 'all' 'D' $madeDrives) -join ' ') -ceq 'D C')
Set-DriveMarks $madeDrives @('C', 'D') 'PC_1Z' '.zip'
Check 'drives: each has a zip or a reason' ($madeDrives[0].Zip -ceq 'PC_1Z.zip' -and $madeDrives[1].Zip -ceq 'PC_1Z_D.zip' -and $madeDrives[0].Left -ceq '' -and $madeDrives[2].Left -like '*USB*')
Reset-Collection
Add-DrivesLeft $madeDrives
Check 'drives: those that are left are named, hidden partitions are not' ($script:NotCollected.Count -eq 7 -and $script:NotCollected[0].Source -ceq 'E:\' -and $script:NotCollected[6].Source -ceq 'C:\Mounts\x' -and $script:NotCollected[0].Reason -like 'this whole drive: *')
$new = { param($p) New-Object PSObject -Property $p }
$disks = @((& $new @{ Index = 0; InterfaceType = 'SCSI'; PNPDeviceID = 'SCSI\DISK' }), (& $new @{ Index = 1; InterfaceType = 'USB'; PNPDeviceID = 'USBSTOR\DISK' }), (& $new @{ Index = 12; InterfaceType = 'SCSI'; PNPDeviceID = 'SCSI\DISK' }))
$links = @(foreach ($l in @('#0, Partition #1', 'C'), @('#1, Partition #0', 'E'), @('Nr. 12, Partition 0', 'K')) {
        & $new @{ Antecedent = '\\HOST\root\cimv2:Win32_DiskPartition.DeviceID="Disk ' + $l[0] + '"'; Dependent = '\\HOST\root\cimv2:Win32_LogicalDisk.DeviceID="' + $l[1] + ':"' }
    })
$links += & $new @{ Antecedent = (& $new @{ DeviceID = 'Disk #1, Partition #1' }); Dependent = (& $new @{ DeviceID = 'L:' }) }
Check 'drives: what is connected by USB is known' ((@(Select-CableLetters $disks @(& $new @{ Number = 12; BusType = 7 }) $links) -join ' ') -ceq 'E K L')
Check 'drives: and it needs no newer Windows for that' ((@(Select-CableLetters $disks @() $links) -join ' ') -ceq 'E L' -and @(Select-CableLetters @() @() @()).Length -eq 0)
$alias = Read-Subst ("X:\: => C:\made up`r`ny:\: => UNC\nas\x`r`n")
Check 'drives: subst is read' ($alias.Count -eq 2 -and $alias['X'] -ceq 'C:\made up' -and $alias['Y'] -ceq 'UNC\nas\x')
$real = @(Get-Drives)
$mine = Find-Drive $real ([string]$env:SystemDrive).Substring(0, 1)
Check 'drives: the drive of this Windows is found, with its size' ($null -ne $mine -and $mine.Kind -ceq 'fixed' -and $mine.FileSystem -ne '' -and $mine.Size -gt 1000000000 -and $mine.Free -gt 0)

$realRoot = @($script:Root, $script:IsLiveRoot)
$script:Root = $script:Base + '\no windows\'
$script:IsLiveRoot = $false
$noted = foreach ($no in $true, $false) {
    Reset-Collection
    $script:NoWindows = $no
    foreach ($group in @(Get-Catalogue)) { foreach ($item in $group.items) { if (@('amcache', 'registry-system', 'prefetch', 'srum') -contains $item.id) { Save-Item $item } } }
    $script:Errors.Count
}
Check ('drives: one without Windows is not missing anything, one with it is ({0})' -f ($noted -join ', ')) ($noted[0] -eq 0 -and $noted[1] -ge 4)
$script:NoWindows = $false
$script:Root = $realRoot[0]
$script:IsLiveRoot = $realRoot[1]

# --- the questions, which have to be the same as the program's -----------------------
$testdata = [System.IO.Path]::Combine((Split-Path -Parent $here), 'testdata')
$asks = Read-Json ([System.IO.File]::ReadAllText([System.IO.Path]::Combine($testdata, 'menu.json')))
$shown = New-Object System.Text.StringBuilder
foreach ($c in $asks.cases) {
    $drives = @(foreach ($d in $asks.drives) {
            if ($c.only -and (-not $d.letter -or -not $c.only.Contains($d.letter))) { continue }
            $r = New-Drive ([string]$d.letter) $d.kind ([string]$d.at)
            $r.Name = [string]$d.name
            $r.FileSystem = [string]$d.fileSystem
            $r.Size = [long]$d.size
            $r.Free = [long]$d.free
            $r
        })
    $left = New-Object System.Collections.Queue
    foreach ($x in $c.answers) { $left.Enqueue($x) }
    $system = 'C'
    if ($c.system) { $system = $c.system }
    [void]$shown.Append('=== ' + $c.name + "`n")
    $a = Invoke-Ask @{
        Admin = $c.admin; NoAdmin = @('(what this tool misses then)'); Safe = [string]$c.safe; System = $system; Drives = $drives; Folder = 'C:\Users\pat\Downloads'
        Look = {
            param($p)
            foreach ($f in $asks.folders) {
                if ($f.typed -ne $p) { continue }
                if ($f.path) { $p = $f.path }
                return @{ Path = $p; Drive = [string]$f.drive; Free = [long]$f.free; Problem = [string]$f.problem }
            }
            return @{ Path = $p; Drive = ''; Free = [long]-1; Problem = 'not in menu.json: ' + $p }
        }
        Command = { '(the switches)' }
        Thor = [string]$c.thor; NoThor = [string]$c.noThor
        Read = { if ($left.Count -gt 0) { $x = $left.Dequeue(); [void]$shown.Append($x + "`n"); $x } }
        Write = { param($t) [void]$shown.Append($t) }
    }
    $line = ''
    if ($a.Do -eq 'collect') { $line = Get-SwitchLine $a }
    Check ('questions: ' + $c.name + ' (' + $a.Do + ' ' + $line + ')') ($a.Do -ceq $c.do -and $left.Count -eq 0 -and $line -ceq [string]$c.script)
}
$want = [System.IO.File]::ReadAllText([System.IO.Path]::Combine($testdata, 'menu.txt')).Replace("`r`n", "`n")
Check 'questions: word for word what testdata\menu.txt says, like the program' ($shown.ToString() -ceq $want)
if ($shown.ToString() -cne $want) {
    $x = $shown.ToString().Split("`n"); $y = $want.Split("`n")
    for ($i = 0; $i -lt $x.Length; $i++) { if ($x[$i] -cne $y[$i]) { Write-Host ('  line {0}: {1}' -f ($i + 1), $x[$i]); break } }
}
foreach ($c in @('E:\', 'E:\'), @('E:\case\host-1', 'E:\case\host-1'), @('E:\my case\', '"E:\my case"'), @('\\nas\c$', '"\\nas\c$"')) { Check ('questions: ' + $c[0] + ' in a command') ((Format-Argument $c[0]) -ceq $c[1]) }
$folder = $script:Base + '\tree'
$f = Get-FolderFacts ($folder + '\new one\') $real
Check 'questions: a new folder is fine, and is not made yet' ($f.Problem -ceq '' -and $f.Path -ceq ($folder + '\new one') -and $f.Free -gt 0 -and $f.Drive -ne '' -and -not [System.IO.Directory]::Exists($f.Path))
$f = Get-FolderFacts ($MyInvocation.MyCommand.Path + '\x') $real
Check 'questions: a file is no folder' ($f.Problem -like '*is a file, not a folder.')
Check 'questions: nor is a name Windows does not take' ((Get-FolderFacts 'C:\a|b' $real).Problem -ne '' -and (Get-FolderFacts 'C:\a?b' $real).Problem -ne '')

# --- the whole run, with stand-ins for the parts that collect or zip ----------------
$realLive = ${function:Invoke-LiveCollection}
$realZip = ${function:Write-Zip}
function Invoke-LiveCollection { Save-Text 'made-up.txt' 'made up' 'made up' }
$script:LiveOnly = $true
$script:Quiet = $true
function Get-Still { return @{ List = $ranked; Away = @(); Screen = @(Get-Report $ranked @($madeUpPlace) @() $madeUpNow 119); File = @(Get-Report $ranked @($madeUpPlace) @() $madeUpNow 0) } }     # not this machine
function Get-Drives { return $twoDrives }
$twoDrives = @(New-MadeDrive 'C' 'fixed' 'NTFS')
$script:Out = $script:Base + '\run1'
$code = @(Invoke-Main)
Check 'run: a good run returns 0 and leaves only the zip' ($code[$code.Count - 1] -eq 0 -and [System.IO.Directory]::GetFiles($script:Out, '*.zip').Count -eq 1 -and [System.IO.Directory]::GetDirectories($script:Out).Count -eq 0)
$beside = @([System.IO.Directory]::GetFiles($script:Out, '*-still-running.txt'))
$zipName = [System.IO.Path]::GetFileNameWithoutExtension([System.IO.Directory]::GetFiles($script:Out, '*.zip')[0])
Check 'run: the list of what is still set to run is beside the zip, named like it' ($beside.Count -eq 1 -and [System.IO.Path]::GetFileName($beside[0]) -ceq ($zipName + '-still-running.txt') -and [System.IO.File]::ReadAllText($beside[0]).Contains('LOOK AT FIRST'))
$sheet = @(Get-TestCsv ($script:Out + '\' + $zipName + '-still-running.csv'))
$bytes = [System.IO.File]::ReadAllBytes($script:Out + '\' + $zipName + '-still-running.csv')
Check 'run: the same list is beside the zip as a CSV, marked as UTF-8' ($sheet.Count -eq $ranked.Count -and $sheet[0].Rank -ceq 'first' -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF)
$script:SheetTest = $script:Base + '\sheet.csv'
Save-Sheet $script:SheetTest @(@{ Rank = 'first'; Kind = 'Service'; Name = '=cmd|calc'; Runs = '-enc AAAA'; Where = 'a "b", c'; Account = ''; SetUpUtc = ''; Signed = ''; Running = ''; Why = ''; TurnOff = '' })
$row = Get-TestCsv $script:SheetTest
Check 'sheet: nothing in it runs as a formula' ($row.Name -ceq "'=cmd|calc" -and $row.Runs -ceq "'-enc AAAA" -and $row.Where -ceq 'a "b", c' -and $row.Rank -ceq 'first')
$table = @(Get-TestZip ([System.IO.Directory]::GetFiles($script:Out, '*.zip')[0]) | Where-Object { $_.FullName -ceq 'Live/persistence.csv' })
$table = @($script:Utf8.GetString($table[0].Bytes) | ConvertFrom-Csv)
Check 'run: the table in the zip has every entry, the ordinary ones too' ($table.Count -eq $ranked.Count -and $table[0].Rank -ceq 'first' -and $table[$table.Count - 1].Rank -ceq 'ordinary' -and $table[0].TurnOff -ne '')
$script:NoPersist = $true
$script:Out = $script:Base + '\run1b'
$realSafe = ${function:Get-SafeMode}
function Get-SafeMode { return 'Safe Mode' }
$WarningPreference = 'SilentlyContinue'
$code = @(Invoke-Main)
$WarningPreference = 'Continue'
${function:Get-SafeMode} = $realSafe
$script:SafeMode = ''
Check 'run: -NoPersist leaves the list out' ($code[$code.Count - 1] -eq 0 -and [System.IO.Directory]::GetFiles($script:Out).Count -eq 1)
$said = $script:Utf8.GetString(@(Get-TestZip ([System.IO.Directory]::GetFiles($script:Out)[0]))[0].Bytes)
Check 'run: Safe Mode is noted in collection.json' ($said.Contains('This machine is in Safe Mode.'))
function Write-Zip([string]$Folder, [string]$ZipPath) { throw 'made-up failure' }
$script:Out = $script:Base + '\run2'
$WarningPreference = 'SilentlyContinue'
$code = @(Invoke-Main)
$WarningPreference = 'Continue'
Check 'run: a failed zip returns 1 and keeps the folder' ($code[$code.Count - 1] -eq 1 -and [System.IO.Directory]::GetDirectories($script:Out).Count -eq 1)
$script:Out = 'HKLM:\SOFTWARE'
$code = @(Invoke-Main)
Check 'run: an output path that is not a folder returns 1' ($code[$code.Count - 1] -eq 1)
${function:Write-Zip} = $realZip
$script:NoPersist = $false
$script:LiveOnly = $false
$twoDrives = @((New-MadeDrive 'C' 'fixed' 'NTFS'), (New-MadeDrive 'D' 'fixed' 'NTFS'), (New-MadeDrive 'E' 'usb' 'NTFS'), (New-MadeDrive '' 'hidden' 'NTFS'))
$twoDrives[1].Name = 'Data'; $twoDrives[1].Size = [long]4000000000000
$system = ([string]$env:SystemDrive).Substring(0, 1)
$other = 'D'
if ($system -eq 'D') { $other = 'C' }
$realListing = ${function:Write-FileListing}
$realFiles = ${function:Invoke-FileCollection}
function Write-FileListing([string]$RootPath, [string]$OutFile, [bool]$SkipCloud) {
    [System.IO.File]::WriteAllText($OutFile, 'files of ' + $RootPath)
    return @{ Files = 1; Links = 0; Cloud = 0; Unknown = 0; Unreadable = 0; FilesFailed = 0; FolderPaths = @(); FilePaths = @() }
}
function Invoke-FileCollection { Save-Text 'copied.txt' ('copied from ' + $script:Root + ' must=' + (-not $script:NoWindows)) 'made up' }
function Get-Entry([string]$Zip, [string]$Name) { foreach ($e in @(Get-TestZip $Zip)) { if ($e.FullName -ceq $Name) { return $script:Utf8.GetString($e.Bytes) } }; return '' }
$script:Drive = @('All')
$script:Out = $script:Base + '\run3'
$code = @(Invoke-Main)
$zips = @([System.IO.Directory]::GetFiles($script:Out, '*.zip') | Sort-Object { $_.Length })
Check 'two drives: 0, and a zip for each' ($code[$code.Count - 1] -eq 0 -and $zips.Length -eq 2 -and $zips[1] -ceq $zips[0].Replace('.zip', '_' + $other + '.zip') -and [System.IO.Directory]::GetDirectories($script:Out).Length -eq 0)
Check 'two drives: each has its own list of files' ((Get-Entry $zips[0] 'Live/files.csv') -like ('files of ' + $system + ':\*') -and (Get-Entry $zips[1] 'Live/files.csv') -like ('files of ' + $other + ':\*'))
Check 'two drives: the live data and what is set to run are only in the first' ((Get-Entry $zips[0] 'Live/made-up.txt') -ne '' -and (Get-Entry $zips[0] 'Live/persistence.csv') -ne '' -and (Get-Entry $zips[1] 'Live/made-up.txt') -ceq '' -and (Get-Entry $zips[1] 'Live/persistence.csv') -ceq '')
$one = Read-Json (Get-Entry $zips[0] 'collection.json').TrimStart([char]0xFEFF)
$two = Read-Json (Get-Entry $zips[1] 'collection.json').TrimStart([char]0xFEFF)
Check 'two drives: collection.json lists the drives and where each went' ($one.drives.Count -eq 4 -and $one.drives[1].name -ceq 'Data' -and $one.drives[1].size -eq 4000000000000 -and $one.drives[1].zip -like ('*Z*.zip') -and $one.drives[2].left -like '*USB*' -and $two.parameters.drive -ceq $other -and $two.parameters.drives -ceq ($system + ',' + $other))
$why = @($one.notCollected | Where-Object { $_.source -ceq 'E:\' })
Check 'two drives: the one that was left is among what was left out, once' ($why.Length -eq 1 -and $why[0].reason -like 'this whole drive: *USB*' -and @($two.notCollected | Where-Object { $_.reason -like 'this whole drive*' }).Length -eq 0)
$here2 = @($two.looked | Where-Object { $_.skipped -ceq ('it is in the zip of drive ' + $system + ':') })
Check 'two drives: the second says where the live data is' ($here2.Length -gt 5 -and @($two.notes | Where-Object { $_ -like ('This is drive ' + $other + ': only.*') }).Length -eq 1)
$script:NoZip = $true
$script:Out = $script:Base + '\run4'
$code = @(Invoke-Main)
$dirs = @([System.IO.Directory]::GetDirectories($script:Out) | Sort-Object { $_.Length })
Check 'two drives: -NoZip leaves a folder for each' ($code[$code.Count - 1] -eq 0 -and $dirs.Length -eq 2 -and $dirs[1] -ceq ($dirs[0] + '_' + $other) -and [System.IO.Directory]::GetFiles($script:Out, '*.zip').Length -eq 0)
$script:NoZip = $false
$script:Drive = @('C', 'Q')
$script:Out = $script:Base + '\run5'
$code = @(Invoke-Main)
Check 'two drives: one that is not there is an error, before anything is made' ($code[$code.Count - 1] -eq 2 -and -not [System.IO.Directory]::Exists($script:Out))
$script:Drive = @('C')

# --- a whole run after the questions ----------------------------------------------
$realAnswers = ${function:Get-Answers}
$script:Menu = $true
$script:Given = 1
function Get-Answers([string]$System, $Drives) { return @{ Do = 'stop' } }
$code = @(Invoke-Main)
Check 'questions: stopping returns 2, makes nothing and does not wait for a key' ($code[$code.Count - 1] -eq 2 -and $script:Stopped -and -not [System.IO.Directory]::Exists($script:Out))
function Get-Answers([string]$System, $Drives) {
    return @{ Do = 'collect'; What = 'your own choice'; Drives = ($system + ',' + $other); Out = ($script:Base + '\run6'); LiveOnly = $false; Secrets = $false; Settings = $true; Screens = $false; Content = $false; WebDays = 7; WebMaxMB = 100 }
}
$code = @(Invoke-Main)
$zips = @([System.IO.Directory]::GetFiles($script:Base + '\run6', '*.zip') | Sort-Object { $_.Length })
$one = Read-Json (Get-Entry $zips[0] 'collection.json').TrimStart([char]0xFEFF)
$p = $one.parameters
Check 'questions: the answers are what is collected, and are in collection.json' ($code[$code.Count - 1] -eq 0 -and $zips.Length -eq 2 -and $p.menu -eq $true -and $p.includeToolSettings -eq $true -and $p.includeSecrets -eq $false -and $p.webDays -eq 7 -and $p.webMaxMb -eq 100 -and $p.commandLine -like '*-IncludeToolSettings -WebDays 7 -WebMaxMB 100 -Out *')
$script:Given = 2
$code = @(Invoke-Main)
Check 'questions: -Menu goes alone' ($code[$code.Count - 1] -eq 2)
$script:Menu = $false
$script:Given = 0
function Test-SomeoneThere { return $false }
function Get-Answers([string]$System, $Drives) { throw 'it asked' }
$script:Out = $script:Base + '\run7'
$code = @(Invoke-Main)
Check 'questions: none when nobody could answer' ($code[$code.Count - 1] -eq 0 -and [System.IO.Directory]::GetFiles($script:Out, '*.zip').Length -eq 1)
$script:LiveOnly = $true

# --- THOR ---------------------------------------------------------------------------
# What both collectors have to do and say alike.
$cases = Read-Json ([System.IO.File]::ReadAllText([System.IO.Path]::Combine($testdata, 'thor-cases.json')))
$n = 0
foreach ($c in $cases.find) {
    $n++
    $dir = '{0}\find{1}' -f $script:Base, $n
    foreach ($f in $c.files) {
        $p = $dir + '\' + $f.Replace('/', '\')
        [void][System.IO.Directory]::CreateDirectory([System.IO.Path]::GetDirectoryName($p))
        [System.IO.File]::WriteAllText($p, 'made up')
    }
    $r = Find-Thor $dir (-not $c.narrow)
    $got = $r.Path.Replace($dir + '\', '').Replace('\', '/')
    $why = $r.Why.Replace($dir, '{here}').Replace('\', '/')
    Check ('THOR: found or not, {0} ({1}{2})' -f $c.name, $got, $why) ($got -ceq [string]$c.want -and $why -ceq [string]$c.why -and $r.None -eq $why.StartsWith('there is no THOR'))
}
Check 'THOR: none in a folder that is not there' ((Find-Thor ($script:Base + '\gone') $true).None)
foreach ($c in $cases.versions) { Check ('THOR: version {0} ({1})' -f $c.is, (Get-ThorVersion $c.said)) ((Get-ThorVersion $c.said) -ceq $c.is) }
foreach ($c in $cases.told) { Check ('THOR: what version "{0}" is told' -f $c.version) ((@(Get-ThorArguments $c.version 'C:\out dir') -join '|') -ceq $c.args) }
$ran = $cases.run
foreach ($c in $cases.ends) {
    $r = @{ Path = $ran.path; Version = $c.version; Sha256 = $ran.sha256; Signer = $ran.signer; Args = @(Get-ThorArguments $c.version 'E:\x-thor'); Code = [int]$c.code; Stopped = [bool]$c.stopped
        Said = [string]$c.said; Err = [string]$c.error; Malware = $false; Elsewhere = [string]$c.elsewhere; Began = ([datetime]$ran.began).ToUniversalTime(); Ended = ([datetime]$ran.ended).ToUniversalTime() }
    $noted = @(Get-ThorNotes $r $c.logs)
    $trouble = Get-ThorTrouble $r $c.logs
    Check ('THOR: what is said of it, {0} ({1})' -f $c.name, $trouble) ($trouble -ceq $c.trouble -and ($noted -join "`n") -ceq (@($c.notes) -join "`n"))
}
foreach ($c in @(0, '0s'), @(59.6, '1m0s'), @(3723, '1h2m3s'), @(90000, '25h0m0s')) { Check ('THOR: it took ' + $c[1]) ((Format-Took ([timespan]::FromSeconds($c[0]))) -ceq $c[1]) }

# Adding to a finished zip, whichever way it was written.
$realHas = $script:Has.Zip
$script:ZipWait = 10
$box = $script:Base + '\box'
$noise = New-Object byte[] 5000
(New-Object System.Random(7)).NextBytes($noise)
[void][System.IO.Directory]::CreateDirectory($box + '\in\C\x')
[System.IO.File]::WriteAllText($box + '\in\collection.json', '{"old": true}')
[System.IO.File]::WriteAllBytes($box + '\in\C\x\noise.bin', $noise)
[System.IO.File]::WriteAllText($box + '\in\C\x\' + $accent + '.txt', 'made up')
[System.IO.File]::WriteAllText($box + '\in\C\x\empty', '')
[System.IO.File]::WriteAllText($box + '\in\last.txt', ('and so on ' * 500))
[System.IO.File]::WriteAllText($box + '\log.txt', ('a line of a log' + "`r`n") * 300)
[System.IO.File]::WriteAllText($box + '\nothing.csv', '')
[System.IO.File]::WriteAllText($box + '\new.json', '{"new": true}')
$more = @(@{ Path = $box + '\log.txt'; Name = 'THOR/log.txt'; When = $stamp }, @{ Path = $box + '\nothing.csv'; Name = 'THOR/nothing.csv'; When = $stamp }, @{ Path = $box + '\new.json'; Name = 'collection.json'; When = $stamp })
function Get-Bytes($Entry) { return $Entry.FullName + ' ' + (Get-Sha256Text $Entry.Bytes) }
$n = 0
foreach ($c in @($realHas, 4294967295, 4294967295), @($false, 4294967295, 4294967295), @($false, 2000, 2000), @($false, 2000, 4294967295), @($realHas, 4294967295, 2000)) {
    $n++
    $zip = '{0}\{1}.zip' -f $box, $n
    $script:Has.Zip = $c[0]; $script:ZipBig = [long]$c[1]
    [void](Write-Zip ($box + '\in') $zip)
    $was = @(Get-TestZip $zip)
    $script:ZipBig = [long]$c[2]
    $at = Add-ToZip $zip $more
    $script:ZipBig = [long]4294967295
    $is = @(Get-TestZip $zip)
    $want = @(@($was | Where-Object { $_.FullName -cne 'collection.json' }) + @(foreach ($m in $more) { @{ FullName = $m.Name; Bytes = [System.IO.File]::ReadAllBytes($m.Path) } }) | ForEach-Object { Get-Bytes $_ })
    $got = @($is | ForEach-Object { Get-Bytes $_ })
    Check ('zip: adding to a finished one, {0}' -f ($c -join ' ')) ($at -ceq $zip -and $was[0].FullName -ceq 'collection.json' -and $got.Length -eq 7 -and ($got -join "`n") -ceq ($want -join "`n"))
    Check 'zip: and nothing else is left beside it' (@([System.IO.Directory]::GetFiles($box, '*.zip*')).Length -eq $n)
    if ($null -ne ('System.IO.Compression.ZipFile' -as [type])) {
        $net = [System.IO.Compression.ZipFile]::OpenRead($zip)
        try {
            $got = @(foreach ($e in $net.Entries) {
                    $s = $e.Open(); $ms = New-Object System.IO.MemoryStream
                    try { $s.CopyTo($ms) } finally { $s.Dispose() }
                    Get-Bytes @{ FullName = $e.FullName; Bytes = $ms.ToArray() }
                })
            Check 'zip: .NET reads the same from it' (($got -join "`n") -ceq ($want -join "`n"))
        } finally { $net.Dispose() }
    }
}
$script:Has.Zip = $realHas
$before = Get-Sha256Text ([System.IO.File]::ReadAllBytes($zip))
$hold = New-Object System.IO.FileStream($zip, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::Read)
try { $at = Add-ToZip $zip $more } finally { $hold.Dispose() }
Check 'zip: when something has it open the new one gets a name of its own' ($at -ceq $zip.Replace('.zip', '-with-thor.zip') -and @(Get-TestZip $at).Length -eq 9 -and (Get-Sha256Text ([System.IO.File]::ReadAllBytes($zip))) -ceq $before)
$count = @([System.IO.Directory]::GetFiles($box, '*.zip*')).Length
$threw = ''
try { [void](Add-ToZip $zip @($more[0], @{ Path = $box + '\gone.txt'; Name = 'THOR/gone.txt'; When = $stamp })) } catch { $threw = Get-ErrText $_ }
Check 'zip: when adding fails it is as it was' ($threw -ne '' -and @([System.IO.Directory]::GetFiles($box, '*.zip*')).Length -eq $count -and (Get-Sha256Text ([System.IO.File]::ReadAllBytes($zip))) -ceq $before)
$bytes = [System.IO.File]::ReadAllBytes($zip)
foreach ($c in @('with something behind it', [byte[]]($bytes + [byte]0)), @('cut off', [byte[]]$bytes[0..($bytes.Length - 40)]), @('of a few bytes', [byte[]](80, 75))) {
    [System.IO.File]::WriteAllBytes($box + '\odd.zip', $c[1])
    $threw = ''
    try { [void](Add-ToZip ($box + '\odd.zip') $more) } catch { $threw = Get-ErrText $_ }
    Check ('zip: nothing is added to one ' + $c[0]) ($threw -ceq 'the zip is not as it was written' -and [System.IO.File]::ReadAllBytes($box + '\odd.zip').Length -eq $c[1].Length -and -not [System.IO.File]::Exists($box + '\odd.zip.part'))
}

# Which one is run, and whole runs with a made-up one.
$realSignature = ${function:Get-Signature}
$script:ThorDir = $script:Base + '\find2'
function Get-ThorFolder { return $script:ThorDir }
$r = Open-Thor
Check ('THOR: one that nobody signed is not run ({0})' -f $r.Why) ($r.Path -ceq '' -and -not $r.None -and $r.Why.StartsWith('Windows does not confirm that ' + $script:ThorDir + '\thor\thor64-lite.exe is signed by Nextron Systems'))
$script:Signed = @('Valid', 'Nextron Systems GmbH')
function Get-Signature([string]$Path) {
    $who = New-Object PSObject
    $who | Add-Member -MemberType ScriptMethod -Name GetNameInfo -Value { param($a, $b) return $script:Signed[1] }
    return New-Object PSObject -Property @{ Status = $script:Signed[0]; SignerCertificate = $who }
}
foreach ($c in @('HashMismatch', 'Nextron Systems GmbH'), @('Valid', 'Somebody Else'), @('Valid', 'Not Nextron Systems'), @('NotSigned', '')) {
    $script:Signed = $c
    Check ('THOR: nor is one that is ' + ($c -join ', ')) ((Open-Thor).Path -ceq '')
}
$script:Signed = @('Valid', 'Nextron Systems GmbH')
$r = Open-Thor
$threw = $false
try { [System.IO.File]::WriteAllText($r.Path, 'another') } catch { $threw = $true }
Check 'THOR: the one that will run is known by its hash, and nobody can change it' ($r.Path -ceq ($script:ThorDir + '\thor\thor64-lite.exe') -and $r.Signer -ceq 'Nextron Systems GmbH' -and $r.Sha256 -ceq (Get-Sha256Text $script:Utf8.GetBytes('made up')) -and $threw)
$r.Held.Dispose()
$hold = New-Object System.IO.FileStream($r.Path, [System.IO.FileMode]::Open, [System.IO.FileAccess]::Read, [System.IO.FileShare]::None)
try { $r = Open-Thor } finally { $hold.Dispose() }
Check ('THOR: one that cannot be opened ({0})' -f $r.Why) ($r.Path -ceq '' -and $r.Why -like '*\thor64-lite.exe could not be opened: *' -and -not $r.Why.EndsWith('.'))

$realRedirected = ${function:Test-Redirected}
$script:NoWindow = $true
function Test-Redirected { return $script:NoWindow }
$script:Printed = New-Object System.Text.StringBuilder
function Write-Host($Object, $ForegroundColor, [switch]$NoNewline) { [void]$script:Printed.Append([string]$Object + "`n") }
# What a run opened and did not close is only closed when .NET next cleans up, at a
# time nobody knows. So it is the handle that is asked, after every run.
$realOpen = ${function:Open-Thor}
function Open-Thor { $script:Opened = & $realOpen; return $script:Opened }
$script:LeftOpen = @()
# Runs the script with -Thor on the parts above: @{ Code; Said; Zips; Names; Is; Out }, and Is is collection.json.
function Start-ThorRun([string]$Name, [string]$How = '', [string]$Version = '') {
    $script:Out = $script:Base + '\' + $Name
    $env:MADE_UP_THOR = $How
    $env:MADE_UP_THOR_VERSION = $Version
    $script:Printed.Length = 0
    $script:Opened = $null
    $code = @(Invoke-Main)
    if ($null -ne $script:Opened -and $null -ne $script:Opened.Held -and $script:Opened.Held.CanRead) { $script:LeftOpen += $Name }
    $r = @{ Code = $code[$code.Count - 1]; Said = $script:Printed.ToString(); Zips = @(); Names = ''; Is = $null; Out = $script:Out }
    if ([System.IO.Directory]::Exists($script:Out)) { $r.Zips = @([System.IO.Directory]::GetFiles($script:Out, '*.zip') | Sort-Object { $_.Length }) }
    if ($r.Zips.Length -gt 0) {
        $all = @(Get-TestZip $r.Zips[0])
        $r.Names = @($all | ForEach-Object { $_.FullName }) -join ' '
        foreach ($e in $all) { if ($e.FullName -ceq 'collection.json') { $r.Is = Read-Json $script:Utf8.GetString($e.Bytes).TrimStart([char]0xFEFF) } }
        $r.Wrong = @($r.Is.files | Where-Object { $f = $_; @($all | Where-Object { $_.FullName -ceq $f.path -and (Get-Sha256Text $_.Bytes) -ceq $f.sha256 }).Length -ne 1 }).Length + [math]::Abs($r.Is.files.Length + 1 - $all.Length)
    }
    return $r
}
$script:Menu = $false
$script:Given = 1
$script:NoPersist = $true
$script:Thor = $true
$script:Drive = @('C')
$script:ThorDir = $script:Base + '\find1'
$r = Start-ThorRun 'thor-none'
Check 'THOR: without one -Thor returns 2, before anything is collected' ($r.Code -eq 2 -and $r.Said.StartsWith('-Thor: there is no THOR here. Unpack your own copy into a folder in ' + $script:ThorDir) -and -not [System.IO.Directory]::Exists($r.Out))
$script:NoZip = $true
$r = Start-ThorRun 'thor-nozip'
Check 'THOR: -Thor does not go with -NoZip' ($r.Code -eq 2 -and $r.Said.StartsWith('-Thor does not go with -NoZip') -and -not [System.IO.Directory]::Exists($r.Out))
$script:NoZip = $false

$script:ThorDir = $script:Base + '\made up'
$go = @(Get-Command go -CommandType Application -ErrorAction SilentlyContinue)
if ($go.Length -gt 0) {
    Push-Location (Split-Path -Parent $here)
    try { & $go[0].Definition build -o ($script:ThorDir + '\thor\thor64-lite.exe') ./testdata/thor } finally { Pop-Location }
}
if (-not [System.IO.File]::Exists($script:ThorDir + '\thor\thor64-lite.exe')) { [System.Console]::WriteLine('Not tested: running THOR. There is no Go here to build a made-up one with.') }
else {
    $txt = 'THOR/WKS-7_files_md5s.csv THOR/WKS-7_thor_2026-03-07_0800.html THOR/WKS-7_thor_2026-03-07_0800.txt collection.json'
    foreach ($c in @(
            @('', '', 0, $txt, 'THOR             3 files, in the folder THOR of that zip', 'with --utc --rfc3339 --nothordb and ended with code 0. What'),
            @('', '11.0.1', 0, $txt.Replace('.txt', '.jsonl'), 'THOR             3 files, in the folder THOR of that zip', 'with --timestamp-utc --no-thordb and ended with code 0. What'),
            @('odd', '', 0, $txt, 'THOR also wrote what is not a log. It was left in ', 'and ended with code 0. What'),
            @('knows little', '', 0, $txt, 'THOR ended at once. It may not know what it was told, so once more with less:', 'Z and ended with code 0. What'),
            @('no licence', '', 1, '', 'THOR ended with code 1 and wrote nothing. That is what it does without a valid licence in its folder.', 'Z and ended with code 1.'),
            @('nothing', '', 1, '', 'THOR wrote nothing into the folder it was given.', 'and ended with code 0.'),
            @('cut off', '', 1, 'THOR/WKS-7_thor_2026-03-07_0800.txt collection.json', 'THOR ended with code 3, so its scan may not be whole.', 'and ended with code 3. What'))) {
        foreach ($no in $true, $false) {
            $script:NoWindow = $no
            $r = Start-ThorRun ('thor-{0}-{1}-{2}' -f $c[0], $c[1], $script:NoWindow) $c[0] $c[1]
            $noted = @($r.Is.notes) -join ' '
            $ok = $r.Code -eq $c[2] -and $r.Zips.Length -eq 1 -and $r.Wrong -eq 0 -and $r.Names -ceq ('Live/made-up.txt ' + $c[3] + $(if ($c[3] -ceq '') { 'collection.json' })) -and $r.Said.Contains($c[4]) -and
                @($r.Said -split "`nSAVED`n").Length -eq 3 -and $noted.Contains('After the collection THOR ran: ' + $script:ThorDir + '\thor\thor64-lite.exe') -and $noted.Contains($c[5]) -and -not $noted.Contains($script:ThorLater) -and
                $r.Is.parameters.thor -eq $true -and @($r.Is.errors | Where-Object { $_.step -ceq 'thor' }).Length -eq $c[2] -and $r.Said.Contains(' SCANID: ') -eq $false
            $left = @([System.IO.Directory]::GetDirectories($r.Out))
            if ($c[0] -ceq 'odd') { $ok = $ok -and $left.Length -eq 1 -and [System.IO.Directory]::GetFiles($left[0]).Length -eq 1 -and @($r.Is.notCollected | Where-Object { $_.source -like '*-thor\powershell.exe-4711.dmp' }).Length -eq 1 }
            else { $ok = $ok -and $left.Length -eq 0 }
            Check ('THOR: a run that is "{0}" {1}, no window {2} (ended with {3}, {4})' -f $c[0], $c[1], $script:NoWindow, $r.Code, $r.Names) $ok
            if (-not $ok) { [System.Console]::WriteLine($r.Said); [System.Console]::WriteLine($noted) }
        }
    }
    $script:NoWindow = $true
    $r = Start-ThorRun 'thor-said' 'no licence'
    Check 'THOR: without a window its own last words are shown' ($r.Said.Contains('It said: MADE-UP THOR, which looks at nothing | Error: no valid license file found'))

    # With several drives the first zip gets it, whatever drive that is of.
    $script:LiveOnly = $false
    $script:Drive = @('All')
    $r = Start-ThorRun 'thor-two'
    $two = @(Get-TestZip $r.Zips[1] | ForEach-Object { $_.FullName }) -join ' '
    $second = Get-Entry $r.Zips[1] 'collection.json'
    Check 'THOR: of two drives the first zip gets it' ($r.Code -eq 0 -and $r.Zips.Length -eq 2 -and $r.Wrong -eq 0 -and $r.Names.EndsWith($txt) -and $r.Names.Contains('Live/files.csv') -and -not $two.Contains('THOR/') -and $r.Is.parameters.drive -ceq $system -and $r.Is.listing.files -eq 1 -and -not $second.Contains('THOR'))
    $script:Drive = @($other)
    $r = Start-ThorRun 'thor-other'
    Check 'THOR: of another drive alone it is said that THOR looked elsewhere' ($r.Code -eq 0 -and $r.Names.EndsWith($txt) -and (@($r.Is.notes) -join ' ').Contains('It looked at the machine this ran on, not at drive ' + $other + ':.'))
    $script:Drive = @('C')
    $script:LiveOnly = $true

    function Write-Zip([string]$Folder, [string]$ZipPath) { throw 'made-up failure' }
    $WarningPreference = 'SilentlyContinue'
    $r = Start-ThorRun 'thor-nozipmade'
    $WarningPreference = 'Continue'
    ${function:Write-Zip} = $realZip
    Check 'THOR: it is not started when the collection is not whole' ($r.Code -eq 1 -and $r.Said.Contains('THOR was not started, because the collection is not whole.') -and -not $r.Said.Contains('THOR runs now'))
    $realAdd = ${function:Add-ToZip}
    function Add-ToZip([string]$ZipPath, $Entries) { throw 'The disk is full.' }
    $r = Start-ThorRun 'thor-full'
    ${function:Add-ToZip} = $realAdd
    $left = @([System.IO.Directory]::GetDirectories($r.Out))
    Check 'THOR: when the zip cannot take it, zip and log are both there' ($r.Code -eq 1 -and $r.Said.Contains("What THOR wrote could not be added to the zip: The disk is full.`nDrop it on the website too: " + $left[0]) -and [System.IO.Directory]::GetFiles($left[0]).Length -eq 3 -and
        $r.Names -ceq 'collection.json Live/made-up.txt' -and (@($r.Is.notes) -join ' ').Contains($script:ThorLater) -and @([System.IO.Directory]::GetFiles($r.Out)).Length -eq 1)

    $script:Thor = $false
    $script:Menu = $true
    foreach ($yes in $true, $false) {
        $script:Asked = $yes
        function Get-Answers([string]$System, $Drives, $Scanner) {
            $script:Shown = $Scanner.Path
            return @{ Do = 'collect'; What = 'everything'; Drives = $system; Out = $script:Out; LiveOnly = $false; Secrets = $false; Settings = $false; Screens = $false; Content = $false; WebDays = 60; WebMaxMB = 2048; Thor = $script:Asked }
        }
        $r = Start-ThorRun ('thor-asked-' + $yes)
        Check ('THOR: the questions offer it, and it runs only after a yes ({0})' -f $yes) ($r.Code -eq 0 -and $script:Shown -ceq ($script:ThorDir + '\thor\thor64-lite.exe') -and $r.Names.Contains('THOR/') -eq $yes -and $r.Is.parameters.commandLine.Contains(' -Thor') -eq $yes -and ($r.Is.parameters.thor -eq $true) -eq $yes)
        $free = $true
        try { [System.IO.File]::Open($script:Shown, [System.IO.FileMode]::Open, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None).Dispose() } catch { $free = $false }
        Check 'THOR: and it is let go of' $free
    }
    function Get-Answers([string]$System, $Drives, $Scanner) { return @{ Do = 'stop' } }
    $r = Start-ThorRun 'thor-stopped'
    $script:Stopped = $false
    Check 'THOR: nor does it run when nothing was chosen' ($r.Code -eq 2 -and $script:Opened.Path -ne '' -and -not [System.IO.Directory]::Exists($r.Out))
    $script:Menu = $false
    Check ('THOR: none of these runs left its file open (these did: {0})' -f ($script:LeftOpen -join ', ')) ($script:LeftOpen.Length -eq 0)

    # Ctrl+C, in hidden windows of their own.
    foreach ($c in @('window', 'ctrl+c', $txt, 'THOR             3 files, in the folder THOR of that zip', 'and ended with code 0. What it wrote is in the folder THOR. Somebody pressed Ctrl+C while it ran.'),
        @('no window', 'ctrl+c there', 'THOR/WKS-7_thor_2026-03-07_0800.txt collection.json', 'THOR was stopped with Ctrl+C, so its scan is not whole.', 'Somebody pressed Ctrl+C while it ran.')) {
        $env:MADE_UP_THOR = $c[1]
        $env:MADE_UP_THOR_VERSION = ''
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = (Get-Process -Id $PID).Path
        $psi.Arguments = '{0}-NoProfile -ExecutionPolicy Bypass -File "{1}" -Work "{2}" -CtrlC "{3}"{4}' -f $(if ($PSVersionTable.PSVersion.Major -eq 2) { '-Version 2 ' }), $script:TestFile, $script:Base, $c[0], $(if ($Old) { ' -Old' })
        $psi.UseShellExecute = $true
        $psi.WindowStyle = [System.Diagnostics.ProcessWindowStyle]::Hidden
        $p = [System.Diagnostics.Process]::Start($psi)
        $over = $p.WaitForExit(90000)
        if (-not $over) { $p.Kill() }
        $dir = $script:Base + '\' + $c[0]
        $zips = @()
        if ([System.IO.Directory]::Exists($dir)) { $zips = @([System.IO.Directory]::GetFiles($dir, '*.zip*')) }
        $names = ''; $noted = ''; $said = ''
        if ($zips.Length -gt 0) {
            $names = @(Get-TestZip $zips[0] | ForEach-Object { $_.FullName }) -join ' '
            $noted = @((Read-Json (Get-Entry $zips[0] 'collection.json').TrimStart([char]0xFEFF)).notes) -join ' '
        }
        if ([System.IO.File]::Exists($dir + '.txt')) { $said = [System.IO.File]::ReadAllText($dir + '.txt') }
        $ok = $over -and $zips.Length -eq 1 -and $names -ceq ('Live/made-up.txt ' + $c[2]) -and $noted.Contains($c[4]) -and $said.Contains($c[3]) -and @($said -split "`nSAVED`n").Length -eq 3 -and [System.IO.Directory]::GetDirectories($dir).Length -eq 0 -and -not $said.Contains('it went on')
        Check ('THOR: Ctrl+C, {0} (ended {1}, {2})' -f $c[0], $over, $names) $ok
        if (-not $ok) { [System.Console]::WriteLine($said); [System.Console]::WriteLine($noted) }
    }
}
Remove-Item function:Write-Host
$env:MADE_UP_THOR = ''
$env:MADE_UP_THOR_VERSION = ''
$script:Thor = $false
$script:NoPersist = $false
$script:LiveOnly = $false
${function:Test-Redirected} = $realRedirected
${function:Get-Signature} = $realSignature
${function:Open-Thor} = $realOpen

$script:Given = 1
${function:Get-Answers} = $realAnswers
${function:Write-FileListing} = $realListing
${function:Invoke-FileCollection} = $realFiles
${function:Invoke-LiveCollection} = $realLive

# --- tidy up -------------------------------------------------------------------
Clear-TestFolder

Write-Host ('{0} passed, {1} failed' -f $script:Passed, $script:Failed)
if ($script:Failed -gt 0) { exit 1 }
exit 0
