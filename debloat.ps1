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

.PARAMETER UnusedDays
    With -Select: programs not started for this many days are pre-ticked (default 180).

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
    [switch]$Advanced,
    [int]$UnusedDays = 180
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
    tempFiles            = @{ Text = 'Temporary files';           What = 'Leftover files apps and Windows no longer need (Temp folders).';                       Default = $true }
    windowsUpdateCleanup = @{ Text = 'Old Windows update files';  What = 'Backups of updates that are already installed (DISM cleanup). Can take 10+ minutes.'; Default = $true }
    recycleBin           = @{ Text = 'Recycle Bin';               What = 'Permanently empties the Recycle Bin.';                                                 Default = $false }
    downloadsInstallers  = @{ Text = 'Installers in Downloads';   What = '.exe / .msi setup files and unfinished downloads in your Downloads folder.';           Default = $false }
    downloadsDuplicates  = @{ Text = 'Duplicate downloads';       What = '"file (1).pdf" copies that are identical to the original file.';                       Default = $true }
    devCaches            = @{ Text = 'Developer caches';          What = 'npm, NuGet, Gradle, Maven, pip and Yarn caches. They download again when needed.';     Default = $false }
    dockerPrune          = @{ Text = 'Docker leftovers';          What = 'Unused images, stopped containers and build cache. Your volumes (data) are kept.';     Default = $false }
    disableHibernation   = @{ Text = 'Hibernation file';          What = 'Turns off Hibernate and removes hiberfil.sys (often 10+ GB). Sleep still works.';      Default = $false }
}

# Windows / OEM bloatware (Store apps). Pre-ticked.
$BloatStoreApps = [ordered]@{
    'Microsoft.BingNews'                    = 'Microsoft News app (ads and news feed)'
    'Microsoft.BingWeather'                 = 'MSN Weather app'
    'Microsoft.BingSearch'                  = 'Bing search integration'
    'Microsoft.GetHelp'                     = 'Microsoft "Get Help" support app'
    'Microsoft.Getstarted'                  = 'Windows "Tips" app'
    'Microsoft.MicrosoftSolitaireCollection'= 'Solitaire with ads'
    'Microsoft.MicrosoftOfficeHub'          = '"Microsoft 365 / Office" promo hub (not Office itself)'
    'Microsoft.People'                      = 'Old People (contacts) app'
    'Microsoft.WindowsFeedbackHub'          = 'Feedback Hub (send feedback to Microsoft)'
    'Microsoft.WindowsMaps'                 = 'Windows Maps app'
    'Microsoft.ZuneVideo'                   = 'Old "Movies & TV" app'
    'Microsoft.MixedReality.Portal'         = 'Mixed Reality Portal (VR headsets only)'
    'Microsoft.Microsoft3DViewer'           = '3D Viewer'
    'Microsoft.3DBuilder'                   = '3D Builder'
    'Microsoft.SkypeApp'                    = 'Skype (discontinued)'
    'Microsoft.MicrosoftStickyNotes'        = $null
    'Microsoft.PowerAutomateDesktop'        = 'Power Automate Desktop (automation tool)'
    'Microsoft.Todos'                       = $null
    'Microsoft.549981C3F5F10'               = 'Cortana (discontinued)'
    'Clipchamp.Clipchamp'                   = 'Clipchamp video editor'
    'MicrosoftTeams'                        = 'Teams (free/personal) chat app'
    'MicrosoftCorporationII.MicrosoftFamily'= 'Microsoft Family Safety'
    'MicrosoftCorporationII.QuickAssist'    = $null
    'Microsoft.OutlookForWindows'           = $null
    'Microsoft.Windows.DevHome'             = 'Dev Home (developer dashboard)'
    'Microsoft.BingTranslator'              = 'Bing Translator'
    'king.com.*'                            = 'Candy Crush and other King games (preinstalled ads)'
    '*Disney*'                              = 'Disney+ promo app'
    '*SpotifyMusic*'                        = $null
    '*TikTok*'                              = 'TikTok promo app'
    '*Facebook*'                            = 'Facebook promo app'
    '*Instagram*'                           = 'Instagram promo app'
    '*AmazonPrimeVideo*'                    = 'Prime Video promo app'
    '*LinkedIn*'                            = 'LinkedIn promo app'
    '*McAfee*'                              = 'McAfee trial (preinstalled)'
    '*ExpressVPN*'                          = 'ExpressVPN trial (preinstalled)'
    '*Booking*'                             = 'Booking.com promo app'
}

# Short explanations for well-known programs. Key = regex on the name.
$KnownPrograms = [ordered]@{
    'BlueStacks|MSI App Player'         = 'Android emulator (runs phone apps/games on PC)'
    'VirtualBox'                        = 'Runs virtual machines (other operating systems in a window)'
    'VMware'                            = 'Runs virtual machines'
    'Steam$|^Steam '                    = 'Steam game store and launcher'
    'Epic Games'                        = 'Epic Games launcher (Fortnite etc.)'
    'Ubisoft Connect'                   = 'Ubisoft game launcher'
    'Battle\.net'                       = 'Blizzard game launcher'
    'EA app|Origin'                     = 'EA game launcher'
    'Riot'                              = 'Riot Games launcher (League, VALORANT)'
    'Discord'                           = 'Chat app for gamers and communities'
    'Spotify'                           = 'Music streaming app'
    'Zoom'                              = 'Video meetings'
    'Skype'                             = 'Video calls (discontinued by Microsoft)'
    'Silverlight'                       = 'Old browser plugin, dead since 2021'
    'Adobe Acrobat|Adobe Reader'        = 'PDF reader'
    'Adobe Flash'                       = 'Old browser plugin, dead since 2020'
    'Java|JDK|JRE'                      = 'Java runtime/development kit (needed by Java programs)'
    'Python'                            = 'Python programming language'
    'Node\.js'                          = 'JavaScript runtime for developers'
    'Git$|^Git '                        = 'Version control tool for developers'
    'Docker'                            = 'Runs containers (developer tool)'
    'Visual Studio Code'                = 'Code editor'
    'Visual Studio'                     = 'Microsoft IDE for developers'
    'SQL Server'                        = 'Microsoft database server (developers)'
    'SQL Server Management Studio|SSMS' = 'Tool to manage SQL Server databases'
    'MySQL'                             = 'Database server/tools (developers)'
    'MongoDB'                           = 'Database server/tools (developers)'
    'Wireshark|Npcap|USBPcap'           = 'Network traffic analyzer (networking courses)'
    'Nmap'                              = 'Network scanner'
    'Packet Tracer'                     = 'Cisco network simulator (networking courses)'
    'National Instruments|^NI |LabVIEW|Multisim' = 'National Instruments lab/electronics software (school courses)'
    'Unity'                             = 'Game engine'
    'Blender'                           = '3D modelling software'
    'OBS'                               = 'Screen recording and streaming'
    'WinRAR|7-Zip'                      = 'Archive (zip/rar) tool'
    'CCleaner'                          = 'Cleanup tool (not needed with this script)'
    'McAfee'                            = 'Antivirus trial, often preinstalled'
    'Norton'                            = 'Antivirus (Windows Defender is already built in)'
    'Avast|AVG'                         = 'Antivirus (Windows Defender is already built in)'
    'Malwarebytes'                      = 'Anti-malware scanner'
    'WildTangent'                       = 'Preinstalled games/ads'
    'Teams Machine-Wide'                = 'Old Teams installer, replaced by the new Teams'
    'OneDrive'                          = 'Microsoft cloud storage sync'
    'Office|Microsoft 365'              = 'Microsoft Office (Word, Excel, ...)'
    'Chrome'                            = 'Google Chrome browser'
    'Firefox'                           = 'Firefox browser'
    'Opera'                             = 'Opera browser'
    'Overwolf'                          = 'In-game overlay platform'
    'Medal'                             = 'Game clip recorder'
    'Logitech|LGHUB|G HUB'              = 'Logitech mouse/keyboard software'
    'Razer'                             = 'Razer device software'
    'Corsair|iCUE'                      = 'Corsair device software'
    'TeamViewer|AnyDesk|RustDesk|Remote Desktop' = 'Remote access - others can control this PC. Remove if you do not use it'
}

# Groups of installer entries that belong to one product.
$ProgramFamilies = [ordered]@{
    '^(Microsoft )?SQL Server (\d{4})|^Microsoft SQL Server (\d{4})|^SQL Server Management Studio|^SSMS |Visual Studio 2017 Isolated Shell for SSMS|^Integration Services$|^Browser for SQL Server' = 'Microsoft SQL Server + tools'
    '^MySQL'                                   = 'MySQL'
    '^MongoDB'                                 = 'MongoDB'
    '^NI[ -]|National Instruments|LabVIEW|^Reset NI Config|^Math Kernel Libraries' = 'National Instruments software'
    '^Microsoft (\.NET|ASP\.NET Core|Windows Desktop) .*\b(\d+)\.0\.\d+'          = '.NET'
    '^Windows Software Development Kit|^Windows App Certification Kit|^WPTx64|^Kits Configuration|^Windows SDK' = 'Windows SDK (developer kit)'
    '^Epic (Games|Online)|^Launcher Prerequisites'                                = 'Epic Games launcher'
    '^Microsoft Network Monitor'               = 'Microsoft Network Monitor'
    '^NVIDIA'                                  = 'NVIDIA graphics driver and tools'
    '^Intel\(R\)'                              = 'Intel drivers and tools'
    '^Realtek'                                 = 'Realtek drivers'
    '^GDR \d+ for SQL Server'                  = 'Microsoft SQL Server + tools'
}

function Get-FamilyName($Program) {
    foreach ($rx in $ProgramFamilies.Keys) {
        if ($Program.DisplayName -match $rx) {
            $fam = $ProgramFamilies[$rx]
            if ($fam -eq '.NET' -and $Program.DisplayName -match '\b(\d+)\.0\.\d+') { return ".NET $($Matches[1]) (runtimes, SDKs and packs)" }
            return $fam
        }
    }
    if ($Program.Publisher -and $Program.Publisher -notmatch '(?i)^Microsoft') { return "$($Program.Publisher) (all products)" }
    return $Program.DisplayName
}

function Get-ProgramDescription([string]$Name, [string]$Publisher) {
    foreach ($rx in $KnownPrograms.Keys) { if ($Name -match "(?i)$rx") { return $KnownPrograms[$rx] } }
    if ($Publisher) { return "Program by $Publisher" }
    return 'Program (no publisher listed)'
}

function Get-PrefetchIndex {
    # Windows records when each .exe last ran in C:\Windows\Prefetch (needs Administrator).
    $idx = @{}
    Get-ChildItem "$env:WINDIR\Prefetch\*.pf" -ErrorAction SilentlyContinue | ForEach-Object {
        $exe = ($_.Name -replace '-[0-9A-F]{8}\.pf$', '').ToUpperInvariant()
        if (-not $idx.ContainsKey($exe) -or $idx[$exe] -lt $_.LastWriteTime) { $idx[$exe] = $_.LastWriteTime }
    }
    return $idx
}

function Get-ProgramFolder($Program) {
    $cands = @($Program.InstallLocation)
    if ($Program.DisplayIcon) { $cands += (($Program.DisplayIcon -replace '"', '') -replace ',\s*-?\d+$', '') }
    if ($Program.UninstallString -and $Program.UninstallString -notmatch '(?i)msiexec|Package Cache') {
        $exe, $null = Split-CommandLine $Program.UninstallString
        if ($exe) { $cands += $exe }
    }
    foreach ($c in $cands) {
        if (-not $c) { continue }
        $c = $c.Trim()
        if (Test-Path -LiteralPath $c -PathType Leaf) { $c = Split-Path $c -Parent }
        if ($c -match '(?i)InstallShield Installation Information|Package Cache|\\Installer\\|\\Uninstall') { continue }
        if ((Test-Path -LiteralPath $c -PathType Container) -and -not (Test-ProtectedPath $c)) { return $c }
    }
    return $null
}

function Get-ProgramLastUsed($Program, $Prefetch) {
    # Returns @{ Date = <datetime or $null>; HasExe = <bool> }
    $folder = Get-ProgramFolder $Program
    if (-not $folder) { return @{ Date = $null; HasExe = $false } }
    $exes = @(Get-ChildItem -LiteralPath $folder -Filter *.exe -Recurse -Depth 2 -File -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -notmatch '(?i)^(unins|uninst|setup|install|update|crash|helper|elevat)' } | Select-Object -First 300)
    $last = $null
    foreach ($e in $exes) {
        $k = $e.Name.ToUpperInvariant()
        if ($Prefetch.ContainsKey($k) -and ($null -eq $last -or $Prefetch[$k] -gt $last)) { $last = $Prefetch[$k] }
    }
    return @{ Date = $last; HasExe = ($exes.Count -gt 0) }
}

function Format-Age($Date) {
    if (-not $Date) { return 'no record' }
    $d = ((Get-Date) - $Date).TotalDays
    if ($d -lt 1) { return 'today' }
    if ($d -lt 14) { return "$([int]$d) days ago" }
    if ($d -lt 60) { return "$([int]($d / 7)) weeks ago" }
    if ($d -lt 730) { return "$([int]($d / 30)) months ago" }
    return "$([math]::Round($d / 365, 1)) years ago"
}

function ConvertTo-InstallDate($Text) {
    if ($Text -match '^(\d{4})(\d{2})(\d{2})$') { try { return [datetime]::new([int]$Matches[1], [int]$Matches[2], [int]$Matches[3]) } catch { return $null } }
    return $null
}

function Get-SelectionRows {
    # Builds every row shown in the selection window, with a recommendation and a reason.
    $rows = New-Object System.Collections.Generic.List[object]
    $prefetch = Get-PrefetchIndex
    $haveUsage = $prefetch.Count -gt 0
    $cutoff = (Get-Date).AddDays(-$UnusedDays)

    # ---- programs, grouped per product
    $progs = Get-InstalledProgram | Sort-Object DisplayName -Unique | Where-Object {
        $prot = Get-ProgramProtection $_
        $prot -ne 'core' -and ($Advanced -or $prot -ne 'risky')
    }
    foreach ($fam in ($progs | Group-Object { Get-FamilyName $_ })) {
        $members = @($fam.Group)
        $sizeMB = [int](($members | ForEach-Object { [double]$_.EstimatedSize } | Measure-Object -Sum).Sum / 1KB)
        $last = $null; $anyExe = $false
        foreach ($m in $members) {
            $u = Get-ProgramLastUsed $m $prefetch
            if ($u.HasExe) { $anyExe = $true }
            if ($u.Date -and ($null -eq $last -or $u.Date -gt $last)) { $last = $u.Date }
        }
        $installed = ($members | ForEach-Object { ConvertTo-InstallDate $_.InstallDate } | Where-Object { $_ } | Sort-Object | Select-Object -First 1)
        $name = if ($members.Count -gt 1) { "$($fam.Name)  ($($members.Count) parts)" } else { $members[0].DisplayName }
        $what = Get-ProgramDescription $members[0].DisplayName $members[0].Publisher
        if ($members.Count -gt 1) { $what = "$what. Includes: " + (($members.DisplayName | Select-Object -First 4) -join ', ') + $(if ($members.Count -gt 4) { ', ...' } else { '' }) }
        $risky = ($members | Where-Object { (Get-ProgramProtection $_) -eq 'risky' })

        $rec = $false; $why = ''
        if ($what -match 'Preinstalled|trial|dead since|discontinued|replaced by') { $rec = $true; $why = 'Bloatware / outdated' }
        elseif ($haveUsage -and $anyExe -and $last -and $last -lt $cutoff) { $rec = $true; $why = "Not used for $((Format-Age $last) -replace ' ago', '')" }
        elseif ($haveUsage -and $anyExe -and -not $last -and $installed -and $installed -lt $cutoff) { $rec = $true; $why = "No use recorded, installed $(Format-Age $installed)" }
        if ($risky) { $rec = $false; $why = 'Careful: driver/runtime - only if you are sure' }

        $rows.Add([pscustomobject]@{
            Group = 'Programs'; Name = $name; SizeMB = $sizeMB
            LastUsed = $(if (-not $haveUsage) { 'unknown (run as admin)' } elseif ($anyExe) { Format-Age $last } else { '-' })
            What = $what; Why = $why; Recommended = $rec
            Kind = 'program'; Values = @($members | ForEach-Object { '^' + [regex]::Escape($_.DisplayName) + '$' })
        })
    }

    # ---- Store apps
    $appx = @(Get-AppxPackage -ErrorAction SilentlyContinue | Where-Object { -not $_.IsFramework -and $_.SignatureKind -ne 'System' -and $_.Name -notmatch $CoreStoreAppRx } | Sort-Object Name -Unique)
    foreach ($a in $appx) {
        $desc = $null; $bloat = $false
        foreach ($k in $BloatStoreApps.Keys) { if ($a.Name -like $k) { $bloat = $null -ne $BloatStoreApps[$k]; $desc = $BloatStoreApps[$k]; break } }
        if (-not $desc) { $desc = "Store app by $(($a.Publisher -replace '^CN=([^,]+).*$', '$1'))" }
        $rows.Add([pscustomobject]@{
            Group = 'Store apps'; Name = $a.Name; SizeMB = $null; LastUsed = '-'
            What = $desc; Why = $(if ($bloat) { 'Windows bloatware' } else { '' }); Recommended = $bloat
            Kind = 'appx'; Values = @($a.Name)
        })
    }

    # ---- startup apps
    foreach ($s in (Get-CimInstance Win32_StartupCommand -ErrorAction SilentlyContinue | Sort-Object Name -Unique)) {
        if ($s.Name -match '(?i)SecurityHealth|Windows Defender|RtkAud|Vanguard') { continue }
        $rec = $s.Name -match '(?i)update|updater|EdgeAutoLaunch|Acrobat Synchronizer|RegistrationWizard|EpicGamesLauncher|Battle\.net|Ubisoft|EADM|RiotClient|Overwolf|Medal'
        $rows.Add([pscustomobject]@{
            Group = 'Start with Windows'; Name = $s.Name; SizeMB = $null; LastUsed = '-'
            What = "Starts automatically at login: $($s.Command)"; Why = $(if ($rec) { 'Not needed at startup (opens when you start it)' } else { '' })
            Recommended = [bool]$rec; Kind = 'startup'; Values = @([Management.Automation.WildcardPattern]::Escape($s.Name))
        })
    }

    # ---- services
    foreach ($s in (Get-CimInstance Win32_Service -ErrorAction SilentlyContinue | Where-Object { $_.StartMode -eq 'Auto' -and $_.PathName } | Sort-Object DisplayName)) {
        $prot = Get-ServiceProtection $s
        if ($prot -eq 'core' -or ($prot -eq 'risky' -and -not $Advanced)) { continue }
        $rec = ($prot -eq '' -and $s.Name -match '(?i)update|updater|telemetry|ceip|crashhandler|bonjour|chromoting|AdobeARM')
        $rows.Add([pscustomobject]@{
            Group = 'Background services'; Name = $s.DisplayName; SizeMB = $null; LastUsed = $s.State
            What = $(if ($s.Description) { ($s.Description -split '(?<=\.)\s')[0] } else { "Runs: $($s.PathName)" })
            Why = $(if ($prot -eq 'risky') { 'Careful: part of Windows/Microsoft' } elseif ($rec) { 'Updater/telemetry - not needed all the time' } else { '' })
            Recommended = [bool]$rec; Kind = 'service'; Values = @($s.Name)
        })
    }

    # ---- cleanup
    foreach ($k in $CleanupOptions.Keys) {
        $o = $CleanupOptions[$k]
        $rows.Add([pscustomobject]@{
            Group = 'Cleanup'; Name = $o.Text; SizeMB = $null; LastUsed = '-'
            What = $o.What; Why = $(if ($o.Default) { 'Safe to clean' } else { '' }); Recommended = [bool]$o.Default
            Kind = 'cleanup'; Values = @($k)
        })
    }
    return $rows
}

function Show-SelectionWindow($Rows, [switch]$BuildOnly) {
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    [System.Windows.Forms.Application]::EnableVisualStyles()
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'pc-debloat - choose what to remove'
    $form.Size = New-Object System.Drawing.Size(1250, 780)
    $form.StartPosition = 'CenterScreen'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)

    $info = New-Object System.Windows.Forms.Label
    $info.Dock = 'Top'; $info.Height = 58; $info.Padding = New-Object System.Windows.Forms.Padding(8)
    $info.Text = "Ticked = will be removed or turned off. We pre-ticked Windows bloatware, programs you have not used for $UnusedDays+ days, and safe cleanups.`r`n" +
        "Untick anything you still want. Hover a row to see what it is. Nothing happens yet: after saving you get a dry run first."

    $list = New-Object System.Windows.Forms.ListView
    $list.Dock = 'Fill'; $list.View = 'Details'; $list.CheckBoxes = $true; $list.FullRowSelect = $true
    $list.ShowItemToolTips = $true; $list.ShowGroups = $true
    foreach ($c in @(@('Name', 330), @('Size', 70), @('Last used', 110), @('What is this?', 460), @('Why ticked', 240))) { [void]$list.Columns.Add($c[0], $c[1]) }

    $groups = @{}
    foreach ($g in 'Programs', 'Store apps', 'Start with Windows', 'Background services', 'Cleanup') {
        $groups[$g] = New-Object System.Windows.Forms.ListViewGroup($g, $g); [void]$list.Groups.Add($groups[$g])
    }
    foreach ($r in ($Rows | Sort-Object @{ e = { -not $_.Recommended } }, Name)) {
        $size = if ($r.SizeMB) { if ($r.SizeMB -ge 1024) { '{0:N1} GB' -f ($r.SizeMB / 1024) } else { "$($r.SizeMB) MB" } } else { '' }
        $item = New-Object System.Windows.Forms.ListViewItem -ArgumentList (, [string[]]@($r.Name, $size, $r.LastUsed, $r.What, $r.Why))
        $item.Group = $groups[$r.Group]; $item.Checked = [bool]$r.Recommended; $item.Tag = $r
        $item.ToolTipText = "$($r.Name)`n$($r.What)"
        if ($r.Why -like 'Careful*') { $item.ForeColor = [System.Drawing.Color]::DarkOrange }
        [void]$list.Items.Add($item)
    }

    $panel = New-Object System.Windows.Forms.FlowLayoutPanel
    $panel.Dock = 'Bottom'; $panel.Height = 46; $panel.FlowDirection = 'RightToLeft'; $panel.Padding = New-Object System.Windows.Forms.Padding(6)
    $btnSave = New-Object System.Windows.Forms.Button; $btnSave.Text = 'Save selection'; $btnSave.Width = 140; $btnSave.DialogResult = 'OK'
    $btnCancel = New-Object System.Windows.Forms.Button; $btnCancel.Text = 'Cancel'; $btnCancel.Width = 100; $btnCancel.DialogResult = 'Cancel'
    $btnNone = New-Object System.Windows.Forms.Button; $btnNone.Text = 'Untick all'; $btnNone.Width = 100
    $btnRec = New-Object System.Windows.Forms.Button; $btnRec.Text = 'Recommended only'; $btnRec.Width = 140
    $btnNone.Add_Click({ foreach ($i in $list.Items) { $i.Checked = $false } })
    $btnRec.Add_Click({ foreach ($i in $list.Items) { $i.Checked = [bool]$i.Tag.Recommended } })
    $panel.Controls.AddRange(@($btnSave, $btnCancel, $btnNone, $btnRec))
    $form.AcceptButton = $btnSave; $form.CancelButton = $btnCancel

    $form.Controls.Add($list); $form.Controls.Add($panel); $form.Controls.Add($info)
    if (-not $BuildOnly -and $form.ShowDialog() -ne 'OK') { $form.Dispose(); return $null }   # -BuildOnly is used by the tests
    $checked = @($list.Items | Where-Object Checked | ForEach-Object { $_.Tag })
    $form.Dispose()
    return , $checked
}

if ($Select) {
    if (-not (Test-IsAdmin)) { Write-Warn 'Not running as Administrator: "last used" dates are unknown, so nothing is pre-ticked as unused. Use RUN.cmd.' }
    Write-Host 'Looking at your programs, apps, startup items and services... (about a minute)' -ForegroundColor Cyan
    $rows = Get-SelectionRows

    # PCDEBLOAT_AUTOSELECT is used by the automated tests (there is no screen there).
    $picked = switch ($env:PCDEBLOAT_AUTOSELECT) {
        'recommended' { , @($rows | Where-Object Recommended) }
        'window'      { Show-SelectionWindow $rows -BuildOnly }
        'none'        { , @() }
        default       { Show-SelectionWindow $rows }
    }
    if ($null -eq $picked) { Write-Host 'Cancelled - nothing saved.' -ForegroundColor Yellow; return }

    $old = $null
    if (Test-Path $Config) { try { $old = Get-Content $Config -Raw | ConvertFrom-Json } catch { $old = $null } }
    $new = [ordered]@{
        createRestorePoint    = $true
        closeProcesses        = @()
        disableStartup        = @($picked | Where-Object Kind -eq 'startup' | ForEach-Object { $_.Values })
        disableServices       = @($picked | Where-Object Kind -eq 'service' | ForEach-Object { $_.Values })
        disableScheduledTasks = @()
        uninstallPrograms     = @($picked | Where-Object Kind -eq 'program' | ForEach-Object { $_.Values })
        removeStoreApps       = @($picked | Where-Object Kind -eq 'appx'    | ForEach-Object { $_.Values })
        deletePaths           = @()
        cleanup               = [ordered]@{}
        wslConfig             = [ordered]@{ memory = ''; processors = '' }
    }
    foreach ($k in $CleanupOptions.Keys) { $new.cleanup[$k] = [bool]($picked | Where-Object { $_.Kind -eq 'cleanup' -and $_.Values -contains $k }) }
    if ($old) {
        # Keep the hand-written parts of an existing config.
        foreach ($k in 'createRestorePoint', 'closeProcesses', 'disableScheduledTasks', 'deletePaths') { if ($null -ne $old.$k) { $new[$k] = $old.$k } }
        if ($old.wslConfig) { $new.wslConfig = $old.wslConfig }
    }
    $new | ConvertTo-Json -Depth 5 | Set-Content -Path $Config -Encoding UTF8

    Write-Section 'Your selection'
    foreach ($g in ($picked | Group-Object Group)) { Write-Item ("{0,-22} {1} item(s)" -f $g.Name, $g.Count) }
    $gb = [math]::Round((($picked | ForEach-Object { [double]$_.SizeMB } | Measure-Object -Sum).Sum / 1024), 1)
    if ($gb) { Write-Item "Programs selected: about $gb GB" }
    Write-Host "`nSaved to $Config. Next: run the dry run to see exactly what will happen." -ForegroundColor Green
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
