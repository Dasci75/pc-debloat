<#
.SYNOPSIS
    Safe, config-driven Windows debloat script.

.DESCRIPTION
    1. Run with -Scan to get a report of what is installed, what starts with Windows,
       which services run in the background and which folders are the biggest.
    2. Copy debloat.example.json to debloat.json and turn on only what you want removed.
    3. Run without -Apply: a dry run that only shows what WOULD happen.
    4. Run with -Apply (as Administrator) to actually do it. A System Restore point is
       created first and everything is logged.

.PARAMETER Scan
    Write a read-only report (scan-report.txt) and exit.

.PARAMETER Config
    Path to the JSON config. Default: debloat.json next to this script.

.PARAMETER Apply
    Actually make changes. Without it the script only prints the plan.

.PARAMETER NoFolderSizes
    With -Scan: skip measuring folder sizes (much faster).

.PARAMETER Select
    Open checklists (installed programs, startup apps, services, Store apps, cleanup
    options) and save what you tick to the config file. Changes nothing on the PC.

.PARAMETER Advanced
    Also show (and allow) risky items: drivers, runtimes and Microsoft/Windows services.
    Core Windows parts (storage/chipset/firmware drivers, Defender, Windows Update,
    the Store, system folders) stay blocked even then.

.PARAMETER Force
    Skip the "type YES" confirmation when using -Apply.

.EXAMPLE
    .\debloat.ps1 -Scan
    .\debloat.ps1 -Select             # tick what to remove
    .\debloat.ps1                     # dry run with debloat.json
    .\debloat.ps1 -Apply              # do it (run as Administrator)
#>
[CmdletBinding()]
param(
    [switch]$Scan,
    [string]$Config,
    [switch]$Apply,
    [switch]$Force,
    [switch]$NoFolderSizes,
    [switch]$Select,
    [switch]$Advanced
)

$ErrorActionPreference = 'Continue'
$ConfirmPreference = 'None'
$Root = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
if (-not $Config) { $Config = Join-Path $Root 'debloat.json' }

# ------------------------------------------------------------------ output helpers
function Write-Section([string]$Text) { Write-Host "`n==== $Text ====" -ForegroundColor Cyan }
function Write-Item([string]$Text) { Write-Host "  $Text" }
function Write-Plan([string]$Text) {
    if ($Apply) { Write-Host "  $Text" } else { Write-Host "  [dry run] would: $Text" -ForegroundColor Yellow }
}
function Write-Warn([string]$Text) { Write-Host "  ! $Text" -ForegroundColor DarkYellow }

function Expand-PathText([string]$Path) {
    # Supports %ENV% style and $env:NAME style variables in config paths.
    $p = [Environment]::ExpandEnvironmentVariables($Path)
    return [regex]::Replace($p, '\$env:([A-Za-z_][A-Za-z0-9_()]*)', { param($m) [Environment]::GetEnvironmentVariable($m.Groups[1].Value) })
}

function Test-IsAdmin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    return (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

# ------------------------------------------------------------------ installed programs
$UninstallKeys = @(
    'HKLM:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKLM:\Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
    'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
function Get-InstalledProgram {
    Get-ItemProperty $UninstallKeys -ErrorAction SilentlyContinue |
        Where-Object { $_.DisplayName -and -not $_.SystemComponent -and -not $_.ParentKeyName }
}

function Split-CommandLine([string]$CommandLine) {
    if ($CommandLine -match '^\s*"([^"]+)"\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    if ($CommandLine -match '^\s*(.+?\.exe)\s*(.*)$') { return @($Matches[1], $Matches[2]) }
    return @($null, $null)
}

function Get-SilentUninstallCommand($Program) {
    $u = $Program.UninstallString
    if ($u -match '(?i)msiexec' -and $u -match '(\{[0-9A-Fa-f\-]{36}\})') {
        return @('msiexec.exe', "/x $($Matches[1]) /qn /norestart")
    }
    if ($Program.QuietUninstallString) { return (Split-CommandLine $Program.QuietUninstallString) }
    if (-not $u) { return @($null, $null) }
    $exe, $argList = Split-CommandLine $u
    if (-not $exe) { return @($null, $null) }
    if ($exe -match '(?i)unins\d*\.exe$') { $argList += ' /VERYSILENT /SUPPRESSMSGBOXES /NORESTART' }       # Inno Setup
    elseif ($exe -match '(?i)\\Package Cache\\') { $argList += ' /uninstall /quiet /norestart' }          # WiX bundles
    elseif ($exe -match '(?i)OfficeClickToRun') { $argList += ' DisplayLevel=False' }                     # Office language packs
    elseif ($exe -match '(?i)\\Update\.exe$') { $argList += ' --uninstall -s' }                           # Squirrel
    else { $argList += ' /S' }                                                                            # NSIS and most others
    return @($exe, $argList.Trim())
}

function Invoke-ProgramUninstall($Program) {
    $exe, $argList = Get-SilentUninstallCommand $Program
    if (-not $exe) { Write-Warn "no uninstaller found for '$($Program.DisplayName)'"; return }
    Write-Plan "uninstall '$($Program.DisplayName)'"
    if (-not $Apply) { return }
    try {
        $p = if ($argList) { Start-Process -FilePath $exe -ArgumentList $argList -PassThru -ErrorAction Stop }
             else { Start-Process -FilePath $exe -PassThru -ErrorAction Stop }
        if ($p.WaitForExit(900000)) { Write-Item "    exit code $($p.ExitCode)" } else { Write-Warn 'still running after 15 minutes, moving on' }
    } catch { Write-Warn "failed: $($_.Exception.Message)" }
}

# ------------------------------------------------------------------ protection rules
# ALWAYS blocked, even with -Advanced: removing these can stop Windows from booting,
# or removes security, updates or the ability to install apps again.
$CoreProgramRx = '(?i)rapid storage|optane|\bRST\b|storage controller|\bNVMe\b|\bAHCI\b|\bRAID\b|chipset|management engine|\bMEI\b|serial io|\bBIOS\b|\bUEFI\b|firmware|thunderbolt|Windows Defender|Microsoft Defender|Windows Update|Update Health Tools|Microsoft Edge WebView2|Microsoft Visual C\+\+ .*Redistributable|\.NET Framework|Windows Subsystem for Linux|Windows App Runtime'
# Hidden unless -Advanced: removing them is possible but can break hardware or other apps.
$RiskyProgramRx = '(?i)driver|redistributable|\bruntime\b|graphics|\baudio\b|wi-?fi|wireless|bluetooth|ethernet|touchpad|nvidia|realtek|\bintel\b|\bamd\b|radeon|dolby|synaptics'
$CoreServiceNames = @(
    'WinDefend', 'WdNisSvc', 'WdBoot', 'WdFilter', 'Sense', 'SecurityHealthService', 'wscsvc', 'mpssvc', 'BFE', 'SgrmBroker',
    'wuauserv', 'UsoSvc', 'WaaSMedicSvc', 'TrustedInstaller', 'BITS', 'CryptSvc', 'msiserver', 'AppXSvc', 'ClipSVC', 'InstallService',
    'RpcSs', 'RpcEptMapper', 'DcomLaunch', 'LSM', 'SamSs', 'KeyIso', 'VaultSvc', 'EventLog', 'Winmgmt', 'Schedule', 'ProfSvc',
    'Power', 'PlugPlay', 'gpsvc', 'CoreMessagingRegistrar', 'SystemEventsBroker', 'StateRepository', 'TimeBrokerSvc', 'BrokerInfrastructure',
    'Dhcp', 'Dnscache', 'nsi', 'NlaSvc', 'netprofm', 'WlanSvc', 'LanmanWorkstation', 'AudioSrv', 'AudioEndpointBuilder', 'Themes',
    'iaStorAfsService', 'iaStorAVC', 'iaStorV', 'RstMwService', 'stornvme', 'storahci', 'VSS', 'swprv', 'Appinfo', 'TokenBroker', 'wlidsvc'
)
$CoreStoreAppRx = '(?i)^(Microsoft\.WindowsStore|Microsoft\.StorePurchaseApp|Microsoft\.DesktopAppInstaller|Microsoft\.SecHealthUI|Microsoft\.VCLibs.*|Microsoft\.UI\.Xaml.*|Microsoft\.NET\.Native.*|Microsoft\.WindowsAppRuntime.*|MicrosoftCorporationII\.WinAppRuntime.*|Microsoft\.Windows\..*|MicrosoftWindows\..*|Microsoft\.AAD\.BrokerPlugin|Microsoft\.AccountsControl|Microsoft\.LockApp|Microsoft\.Win32WebViewHost|windows\..*)$'

function Get-ProgramProtection($Program) {
    if ($Program.DisplayName -match $CoreProgramRx) { return 'core' }
    if ($Program.DisplayName -match $RiskyProgramRx -or $Program.Publisher -match '(?i)^(Intel|NVIDIA|Realtek|Advanced Micro Devices|AMD)\b') { return 'risky' }
    return ''
}
function Get-ServiceProtection($Service) {
    if ($CoreServiceNames -contains $Service.Name) { return 'core' }
    $path = [string]$Service.PathName
    if ($path -match '(?i)\\Windows Defender\\|\\Microsoft\\Windows Defender') { return 'core' }
    if ($path -match '(?i)\\Windows\\' -and $path -notmatch '(?i)\\DriverStore\\') { return 'risky' }
    if ($path -match '(?i)Microsoft') { return 'risky' }
    return ''
}
function Test-ProtectedPath([string]$Path) {
    $full = $Path.TrimEnd('\')
    try { $full = [IO.Path]::GetFullPath($full).TrimEnd('\') } catch { return $true }
    $roots = @($env:SystemDrive, $env:WINDIR, $env:USERPROFILE, ${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData, $env:APPDATA, $env:LOCALAPPDATA, "$env:USERPROFILE\Documents", "$env:USERPROFILE\Desktop") |
        Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') }
    if ($roots -contains $full) { return $true }
    $neverInside = @($env:WINDIR, "${env:ProgramFiles}\WindowsApps", "${env:ProgramFiles}\Windows Defender", "${env:ProgramFiles}\Common Files\microsoft shared",
        "$env:ProgramData\Microsoft", "$env:SystemDrive\Boot", "$env:SystemDrive\Recovery", "$env:SystemDrive\System Volume Information", "$env:SystemDrive\EFI") |
        Where-Object { $_ } | ForEach-Object { $_.TrimEnd('\') + '\' }
    foreach ($n in $neverInside) { if (($full + '\').StartsWith($n, [StringComparison]::OrdinalIgnoreCase)) { return $true } }
    if ($full -match '(?i)^[A-Z]:\\(pagefile|hiberfil|swapfile)\.sys$|^[A-Z]:\\bootmgr') { return $true }
    return $false
}

# ------------------------------------------------------------------ file helpers
function Get-FolderSizeGB([string]$Path) {
    $sum = (Get-ChildItem -LiteralPath $Path -Recurse -Force -File -ErrorAction SilentlyContinue | Measure-Object Length -Sum).Sum
    return [math]::Round(($sum / 1GB), 2)
}

function Remove-PathSafely([string]$Path) {
    $p = Expand-PathText $Path
    if (-not (Test-Path -LiteralPath $p)) { return }
    if (Test-ProtectedPath $p) { Write-Warn "refusing: $p is a protected Windows/system location"; return }
    Write-Plan "delete $p"
    if (-not $Apply) { return }
    if (Test-Path -LiteralPath $p -PathType Container) { cmd.exe /c "rd /s /q `"$p`"" 2>$null }
    else { Remove-Item -LiteralPath $p -Force -ErrorAction SilentlyContinue }
    if (Test-Path -LiteralPath $p) { Write-Warn "partly deleted (files in use): $p" }
}

function Clear-FolderContent([string]$Path) {
    $p = Expand-PathText $Path
    if (-not (Test-Path -LiteralPath $p)) { return }
    Write-Plan "empty $p"
    if ($Apply) { Get-ChildItem -LiteralPath $p -Force -ErrorAction SilentlyContinue | Remove-Item -Recurse -Force -ErrorAction SilentlyContinue }
}

# ================================================================== SELECT MODE
$CleanupOptions = [ordered]@{
    tempFiles            = 'Empty the Temp folders'
    recycleBin           = 'Empty the Recycle Bin'
    devCaches            = 'Developer caches: npm, NuGet, Gradle, Maven, pip, Yarn (rebuild automatically)'
    dockerPrune          = 'Docker: remove unused images, stopped containers, build cache (volumes kept)'
    downloadsInstallers  = 'Downloads: delete .exe / .msi installers and unfinished downloads'
    downloadsDuplicates  = 'Downloads: delete "file (1).pdf" copies of identical files'
    disableHibernation   = 'Turn off hibernation (frees hiberfil.sys, often 10+ GB)'
    windowsUpdateCleanup = 'Remove old Windows update files (DISM cleanup)'
}

function Select-FromList($Items, [string]$Title) {
    # PCDEBLOAT_AUTOSELECT=first is used by the automated tests (no GUI there).
    if ($env:PCDEBLOAT_AUTOSELECT -eq 'first') { return @($Items | Select-Object -First 1) }
    if ($env:PCDEBLOAT_AUTOSELECT -eq 'none') { return @() }
    return @($Items | Out-GridView -Title $Title -PassThru)
}


if ($Select) {
    if (-not $env:PCDEBLOAT_AUTOSELECT -and -not (Get-Command Out-GridView -ErrorAction SilentlyContinue)) {
        Write-Host 'Checklists need Windows PowerShell (powershell.exe). Use RUN.cmd, or edit debloat.json by hand.' -ForegroundColor Red
        exit 1
    }
    # Start from the existing config, otherwise from the example, otherwise empty.
    $example = Join-Path $Root 'debloat.example.json'
    $cfg = $null
    foreach ($f in @($Config, $example)) {
        if (-not $cfg -and (Test-Path $f)) { try { $cfg = Get-Content $f -Raw | ConvertFrom-Json } catch { $cfg = $null } }
    }
    $new = [ordered]@{
        createRestorePoint    = $true
        closeProcesses        = @()
        disableStartup        = @()
        disableServices       = @()
        disableScheduledTasks = @()
        uninstallPrograms     = @()
        removeStoreApps       = @()
        deletePaths           = @()
        cleanup               = [ordered]@{}
        wslConfig             = [ordered]@{ memory = ''; processors = '' }
    }
    if ($cfg) {
        foreach ($k in 'createRestorePoint', 'closeProcesses', 'disableScheduledTasks', 'deletePaths') { if ($null -ne $cfg.$k) { $new[$k] = $cfg.$k } }
        if ($cfg.wslConfig) { $new.wslConfig = $cfg.wslConfig }
    }

    Write-Host "`nA window opens for each step. Tick what you want gone (Ctrl+click for several, or use the filter box), then click OK." -ForegroundColor Cyan
    Write-Host 'Want nothing from a step? Click Cancel. Nothing is changed on your PC now; your old choices are replaced by these.' -ForegroundColor Cyan

    # 1. Programs
    Write-Section 'Step 1/5: programs to uninstall'
    $progs = Get-InstalledProgram | Sort-Object DisplayName -Unique | Where-Object {
        $prot = Get-ProgramProtection $_
        $prot -ne 'core' -and ($Advanced -or $prot -ne 'risky')
    } | ForEach-Object {
        [pscustomobject]@{
            Name      = $_.DisplayName
            SizeMB    = [int]($_.EstimatedSize / 1KB)
            Publisher = $_.Publisher
            Installed = $_.InstallDate
            Warning   = $(if ((Get-ProgramProtection $_) -eq 'risky') { 'Careful: driver/runtime/system vendor - only remove if you are sure' } else { '' })
        }
    } | Sort-Object SizeMB -Descending
    $picked = Select-FromList $progs 'Step 1/5 - Tick the PROGRAMS to uninstall'
    $new.uninstallPrograms = @($picked | ForEach-Object { '^' + [regex]::Escape($_.Name) + '$' })
    Write-Item "$($new.uninstallPrograms.Count) program(s) selected"

    # 2. Startup apps
    Write-Section 'Step 2/5: startup apps to turn off'
    $startup = @(Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | ForEach-Object {
        [pscustomobject]@{ Name = $_.Name; Command = $_.Command; Location = $_.Location }
    } | Sort-Object Name -Unique)
    $picked = Select-FromList $startup 'Step 2/5 - Tick the STARTUP APPS that should not start with Windows (they stay installed)'
    $new.disableStartup = @($picked | ForEach-Object { [Management.Automation.WildcardPattern]::Escape($_.Name) })
    Write-Item "$($new.disableStartup.Count) startup app(s) selected"

    # 3. Services (only third-party, auto-start)
    Write-Section 'Step 3/5: background services to disable'
    $svcs = @(Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object {
        $prot = Get-ServiceProtection $_
        $_.StartMode -eq 'Auto' -and $_.PathName -and $prot -ne 'core' -and ($Advanced -or $prot -ne 'risky')
    } | ForEach-Object {
        [pscustomobject]@{ DisplayName = $_.DisplayName; Name = $_.Name; State = $_.State
            Warning = $(if ((Get-ServiceProtection $_) -eq 'risky') { 'Careful: part of Windows/Microsoft' } else { '' })
            Program = $_.PathName }
    } | Sort-Object DisplayName)
    $picked = Select-FromList $svcs 'Step 3/5 - Tick the BACKGROUND SERVICES to disable (third-party services that start with Windows)'
    $new.disableServices = @($picked | ForEach-Object { $_.Name })
    Write-Item "$($new.disableServices.Count) service(s) selected"

    # 4. Store apps
    Write-Section 'Step 4/5: Store apps to remove'
    $appx = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' -and $_.Name -notmatch $CoreStoreAppRx } |
        Sort-Object Name -Unique | ForEach-Object { [pscustomobject]@{ Name = $_.Name; Publisher = $_.PublisherId } })
    $picked = Select-FromList $appx 'Step 4/5 - Tick the STORE APPS to remove'
    $new.removeStoreApps = @($picked | ForEach-Object { $_.Name })
    Write-Item "$($new.removeStoreApps.Count) Store app(s) selected"

    # 5. Cleanup options
    Write-Section 'Step 5/5: cleanup options'
    $opts = $CleanupOptions.GetEnumerator() | ForEach-Object { [pscustomobject]@{ Option = $_.Value; Key = $_.Key } }
    $picked = Select-FromList $opts 'Step 5/5 - Tick the CLEANUP options you want'
    foreach ($k in $CleanupOptions.Keys) { $new.cleanup[$k] = [bool]($picked | Where-Object Key -eq $k) }
    Write-Item "$(@($picked).Count) cleanup option(s) selected"

    $new | ConvertTo-Json -Depth 5 | Set-Content -Path $Config -Encoding UTF8
    Write-Host "`nSaved your choices to $Config" -ForegroundColor Green
    Write-Host 'Next: run the dry run to see exactly what will happen.' -ForegroundColor Green
    return
}

# ================================================================== SCAN MODE
if ($Scan) {
    $out = Join-Path $Root 'scan-report.txt'
    Write-Host "Scanning (read-only)... this can take a few minutes." -ForegroundColor Cyan
    & {
        Write-Output '===== SYSTEM ====='
        Get-CimInstance Win32_OperatingSystem | Select-Object Caption, Version, LastBootUpTime,
            @{ n = 'RAM_GB'; e = { [math]::Round($_.TotalVisibleMemorySize / 1MB, 1) } } | Format-List
        Get-PSDrive -PSProvider FileSystem | Where-Object Used | Select-Object Name,
            @{ n = 'UsedGB'; e = { [math]::Round($_.Used / 1GB) } }, @{ n = 'FreeGB'; e = { [math]::Round($_.Free / 1GB) } } | Format-Table -AutoSize

        Write-Output '===== INSTALLED PROGRAMS (biggest first) ====='
        Get-InstalledProgram | Select-Object DisplayName, Publisher, InstallDate,
            @{ n = 'MB'; e = { [int]($_.EstimatedSize / 1KB) } } | Sort-Object MB -Descending | Format-Table -AutoSize

        Write-Output '===== STORE APPS ====='
        Get-AppxPackage | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' } | Select-Object Name | Sort-Object Name | Format-Table -AutoSize

        Write-Output '===== STARTUP ITEMS ====='
        Get-CimInstance Win32_StartupCommand | Select-Object Name, Command, Location | Format-Table -AutoSize -Wrap

        Write-Output '===== AUTO-START SERVICES (non-Microsoft) ====='
        Get-CimInstance Win32_Service | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName -notmatch '(?i)\\Windows\\(system32|SysWOW64)\\svchost' } |
            Select-Object Name, DisplayName, State | Sort-Object DisplayName | Format-Table -AutoSize

        Write-Output '===== TOP PROCESSES BY RAM ====='
        Get-Process | Sort-Object WorkingSet64 -Descending | Select-Object -First 25 Name, @{ n = 'RAM_MB'; e = { [int]($_.WorkingSet64 / 1MB) } } | Format-Table -AutoSize

        if ($NoFolderSizes) { return }
        Write-Output '===== BIGGEST FOLDERS ====='
        $roots = @($env:USERPROFILE, $env:LOCALAPPDATA, $env:APPDATA, ${env:ProgramFiles}, ${env:ProgramFiles(x86)}, $env:ProgramData) | Where-Object { $_ -and (Test-Path $_) }
        $rows = foreach ($r in $roots) {
            Get-ChildItem -LiteralPath $r -Directory -Force -ErrorAction SilentlyContinue | ForEach-Object {
                [pscustomobject]@{ GB = (Get-FolderSizeGB $_.FullName); Path = $_.FullName }
            }
        }
        $rows | Where-Object GB -ge 0.5 | Sort-Object GB -Descending | Format-Table -AutoSize
    } *>&1 | Out-String -Width 300 | Set-Content -Encoding UTF8 $out
    Write-Host "Report saved to $out" -ForegroundColor Green
    return
}

# ================================================================== PLAN / APPLY MODE
if (-not (Test-Path $Config)) {
    Write-Host "No config found at $Config" -ForegroundColor Red
    Write-Host "Copy debloat.example.json to debloat.json, edit it, and run again. Tip: run with -Scan first."
    exit 1
}
try { $cfg = Get-Content $Config -Raw | ConvertFrom-Json } catch { Write-Host "Config is not valid JSON: $($_.Exception.Message)" -ForegroundColor Red; exit 1 }

if ($Apply) {
    if (-not (Test-IsAdmin)) { Write-Host 'Run PowerShell as Administrator to use -Apply.' -ForegroundColor Red; exit 1 }
    if (-not $Force) {
        Write-Host "This will make the changes in $Config. Type YES to continue" -ForegroundColor Yellow
        if ((Read-Host) -ne 'YES') { Write-Host 'Cancelled.'; exit 0 }
    }
    Start-Transcript -Path (Join-Path $Root ("debloat-log-{0:yyyyMMdd-HHmm}.txt" -f (Get-Date))) | Out-Null
} else {
    Write-Host 'DRY RUN - nothing will be changed. Add -Apply to make the changes.' -ForegroundColor Yellow
}
$freeBefore = (Get-PSDrive ($env:SystemDrive.TrimEnd(':'))).Free

if ($Apply -and $cfg.createRestorePoint -ne $false) {
    Write-Section 'Restore point'
    try {
        Enable-ComputerRestore -Drive "$env:SystemDrive\" -ErrorAction SilentlyContinue
        Checkpoint-Computer -Description 'Before pc-debloat' -RestorePointType MODIFY_SETTINGS -ErrorAction Stop
        Write-Item 'restore point created'
    } catch { Write-Warn "no new restore point: $($_.Exception.Message)" }
}

# ---------------------------------------------------------------- close processes
if ($cfg.closeProcesses) {
    Write-Section 'Close running apps'
    foreach ($n in $cfg.closeProcesses) {
        $procs = Get-Process -Name $n -ErrorAction SilentlyContinue
        if ($procs) { Write-Plan "close $n"; if ($Apply) { $procs | Stop-Process -Force -ErrorAction SilentlyContinue } }
    }
}

# ---------------------------------------------------------------- startup items
if ($cfg.disableStartup) {
    Write-Section 'Startup items -> disabled'
    $approved = @(
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run',
        'HKLM:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\Run32',
        'HKCU:\Software\Microsoft\Windows\CurrentVersion\Explorer\StartupApproved\StartupFolder'
    )
    $disabledValue = [byte[]](3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0)
    foreach ($name in $cfg.disableStartup) {
        $found = $false
        foreach ($k in $approved) {
            $item = Get-Item $k -ErrorAction SilentlyContinue
            if ($item -and ($item.GetValueNames() | Where-Object { $_ -like $name })) {
                foreach ($v in ($item.GetValueNames() | Where-Object { $_ -like $name })) {
                    $found = $true; Write-Plan "disable startup '$v'"
                    if ($Apply) { Set-ItemProperty $k -Name $v -Value $disabledValue }
                }
            }
        }
        if (-not $found) { Write-Item "(no startup item named '$name')" }
    }
}

# ---------------------------------------------------------------- services
if ($cfg.disableServices) {
    Write-Section 'Background services -> disabled'
    foreach ($pattern in $cfg.disableServices) {
        $svcs = Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.Name -like $pattern -or $_.DisplayName -like $pattern }
        if (-not $svcs) { Write-Item "(no service matching '$pattern')" }
        foreach ($s in $svcs) {
            $prot = Get-ServiceProtection $s
            if ($prot -eq 'core') { Write-Warn "refusing: '$($s.DisplayName)' is a core Windows service"; continue }
            if ($prot -eq 'risky' -and -not $Advanced) { Write-Warn "skipped: '$($s.DisplayName)' is a Windows/Microsoft service (use -Advanced to allow)"; continue }
            Write-Plan "disable service '$($s.DisplayName)'"
            if ($Apply) { Stop-Service $s.Name -Force -ErrorAction SilentlyContinue; Set-Service $s.Name -StartupType Disabled -ErrorAction SilentlyContinue }
        }
    }
}
if ($cfg.disableScheduledTasks) {
    Write-Section 'Scheduled tasks -> disabled'
    foreach ($pattern in $cfg.disableScheduledTasks) {
        $tasks = Get-ScheduledTask -ErrorAction SilentlyContinue | Where-Object { $_.TaskName -like $pattern -and $_.State -ne 'Disabled' }
        foreach ($t in $tasks) { Write-Plan "disable task '$($t.TaskName)'"; if ($Apply) { $t | Disable-ScheduledTask -ErrorAction SilentlyContinue | Out-Null } }
    }
}

# ---------------------------------------------------------------- programs
if ($cfg.uninstallPrograms) {
    Write-Section 'Uninstall programs'
    $installed = @(Get-InstalledProgram)
    foreach ($rx in $cfg.uninstallPrograms) {
        $hits = @($installed | Where-Object { $_.DisplayName -match $rx })
        if (-not $hits) { Write-Item "(nothing installed matching '$rx')"; continue }
        foreach ($h in $hits) {
            $prot = Get-ProgramProtection $h
            if ($prot -eq 'core') { Write-Warn "refusing: '$($h.DisplayName)' is needed by Windows or your hardware"; continue }
            if ($prot -eq 'risky' -and -not $Advanced) { Write-Warn "skipped: '$($h.DisplayName)' looks like a driver/runtime (use -Advanced to allow)"; continue }
            Invoke-ProgramUninstall $h
        }
    }
}
if ($cfg.removeStoreApps) {
    Write-Section 'Remove Store apps'
    foreach ($pattern in $cfg.removeStoreApps) {
        $pkgs = Get-AppxPackage -Name $pattern -ErrorAction SilentlyContinue
        if (-not $pkgs) { Write-Item "(no Store app matching '$pattern')" }
        foreach ($p in $pkgs) {
            if ($p.Name -match $CoreStoreAppRx -or $p.SignatureKind -eq 'System') { Write-Warn "refusing: $($p.Name) is part of Windows"; continue }
            Write-Plan "remove Store app $($p.Name)"; if ($Apply) { Remove-AppxPackage -Package $p.PackageFullName -ErrorAction SilentlyContinue }
        }
    }
}

# ---------------------------------------------------------------- paths
if ($cfg.deletePaths) {
    Write-Section 'Delete folders and files'
    foreach ($p in $cfg.deletePaths) { Remove-PathSafely $p }
}

# ---------------------------------------------------------------- cleanup
$c = $cfg.cleanup
if ($c) {
    Write-Section 'Cleanup'
    if ($c.tempFiles) { Clear-FolderContent $env:TEMP; Clear-FolderContent "$env:WINDIR\Temp" }
    if ($c.recycleBin) { Write-Plan 'empty the Recycle Bin'; if ($Apply) { Clear-RecycleBin -Force -ErrorAction SilentlyContinue } }
    if ($c.devCaches) {
        if (Get-Command npm -ErrorAction SilentlyContinue) { Write-Plan 'npm cache clean'; if ($Apply) { npm cache clean --force 2>$null | Out-Null } }
        if (Get-Command dotnet -ErrorAction SilentlyContinue) { Write-Plan 'clear NuGet caches'; if ($Apply) { dotnet nuget locals all --clear 2>$null | Out-Null } }
        foreach ($p in "$env:LOCALAPPDATA\npm-cache", "$env:USERPROFILE\.gradle\caches", "$env:USERPROFILE\.m2\repository", "$env:LOCALAPPDATA\pip\Cache", "$env:LOCALAPPDATA\Yarn\Cache") { Remove-PathSafely $p }
    }
    if ($c.dockerPrune) {
        $docker = Get-Command docker -ErrorAction SilentlyContinue
        if ($docker) {
            & docker info *> $null
            if ($LASTEXITCODE -eq 0) {
                Write-Plan 'docker: remove stopped containers, unused images and build cache (volumes are kept)'
                if ($Apply) { docker container prune -f | Out-Null; docker image prune -a -f | Out-Null; docker builder prune -a -f | Out-Null }
            } else { Write-Warn 'Docker is not running - start Docker Desktop to prune it' }
        }
    }
    if ($c.downloadsInstallers) {
        $dl = Join-Path $env:USERPROFILE 'Downloads'
        Get-ChildItem $dl -File -Force -ErrorAction SilentlyContinue | Where-Object { $_.Extension -in '.exe', '.msi', '.crdownload' -or $_.Name -like '~$*' } |
            ForEach-Object { Remove-PathSafely $_.FullName }
    }
    if ($c.downloadsDuplicates) {
        $dl = Join-Path $env:USERPROFILE 'Downloads'
        foreach ($f in Get-ChildItem $dl -File -ErrorAction SilentlyContinue | Where-Object { $_.BaseName -match ' \(\d+\)$' }) {
            $orig = Join-Path $dl (($f.BaseName -replace ' \(\d+\)$', '') + $f.Extension)
            if ((Test-Path $orig) -and (Get-Item $orig).Length -eq $f.Length) { Remove-PathSafely $f.FullName }
        }
    }
    if ($c.disableHibernation) { Write-Plan 'turn off hibernation (removes hiberfil.sys)'; if ($Apply) { powercfg.exe /h off } }
    if ($c.windowsUpdateCleanup) {
        Remove-PathSafely "$env:SystemDrive\`$WinREAgent"
        Write-Plan 'clean up the Windows component store (DISM, can take 10+ minutes)'
        if ($Apply) { Dism.exe /Online /Cleanup-Image /StartComponentCleanup /Quiet }
    }
}

# ---------------------------------------------------------------- WSL limits
if ($cfg.wslConfig -and $cfg.wslConfig.memory) {
    Write-Section 'WSL / Docker resource limit'
    $wc = Join-Path $env:USERPROFILE '.wslconfig'
    Write-Plan "write $wc (memory=$($cfg.wslConfig.memory), processors=$($cfg.wslConfig.processors))"
    if ($Apply) {
        if (Test-Path $wc) { Copy-Item $wc "$wc.bak" -Force }
        $lines = @('[wsl2]', "memory=$($cfg.wslConfig.memory)")
        if ($cfg.wslConfig.processors) { $lines += "processors=$($cfg.wslConfig.processors)" }
        $lines | Set-Content $wc -Encoding ascii
    }
}

# ---------------------------------------------------------------- summary
Write-Section 'Done'
if ($Apply) {
    $freeAfter = (Get-PSDrive ($env:SystemDrive.TrimEnd(':'))).Free
    Write-Item ('Free space: {0:N0} GB -> {1:N0} GB (+{2:N0} GB)' -f ($freeBefore / 1GB), ($freeAfter / 1GB), (($freeAfter - $freeBefore) / 1GB))
    Write-Item 'Restart Windows to finish.'
    Stop-Transcript | Out-Null
} else {
    Write-Item 'That was a dry run. Check the list above, then run again with -Apply as Administrator.'
}
