# pc-debloat

A **safe, config-driven** PowerShell script to clean up a slow or full Windows PC.

> **Windows 10 / 11 only.** Scans your whole PC, then removes only what you choose.

It was written after cleaning up a real laptop (free space went from 118 GB to 456 GB), but unlike most debloat scripts it **removes nothing you didn't explicitly list**.

- **Scan first:** `-Scan` writes a read-only report of installed programs (with size), startup items, background services, RAM hogs and the biggest folders.
- **Dry run by default:** without `-Apply` the script only prints what it *would* do.
- **You choose:** everything is driven by your own `debloat.json`. There is no built-in "remove all of this" list.
- **Safety nets:** a System Restore point before any change, a full log file and a "type YES" confirmation.
- **Windows stays bootable:** core parts of Windows are never shown and are refused even if you put them in the config by hand (see *What is protected*).

## Quick start (easiest)

1. Click the green **Code** button above → **Download ZIP**, and unzip it (for example to `C:\pc-debloat`).
2. Double-click **`RUN.cmd`** and click **Yes** when Windows asks for Administrator rights.
   If SmartScreen warns you, click *More info* → *Run anyway*.
3. In the menu, go through the options in order:
   - **1 Scan my PC**: makes a read-only report and opens it in Notepad.
   - **2 Choose what to remove**: opens one window with everything on your PC, grouped in *Programs*, *Store apps*, *Start with Windows*, *Background services* and *Cleanup*. For every row you see the size, when you **last used** it, **what it is** in plain words, and **why it is ticked**.
     - **Pre-ticked for you:** Windows bloatware (News, Solitaire, Tips, Candy Crush, trial antivirus…), programs you have **not started for 6+ months**, updaters that don't need to run at startup, and safe cleanups (Temp, old Windows updates).
     - **Bundled:** installer entries that belong to one product are shown as one row, e.g. *SQL Server (14 parts)*, *.NET 6 (runtimes, SDKs and packs)* or *National Instruments software (300 parts)*.
     - Untick whatever you still want, then click **Save selection**. Buttons *Recommended only* and *Untick all* reset the list.
   - **4 Dry run**: shows exactly what would happen. Nothing is changed.
   - **5 Apply**: makes the changes (restore point first, then type `YES` to confirm).

   Option **3 Edit config by hand** is for advanced users who want to write their own patterns (see *Config* below).
4. Restart Windows.

## Manual usage (PowerShell)

Prefer typing commands? Open **PowerShell as Administrator** in the unzipped folder:

```powershell
# 0. Allow the script for this window only, and unblock the downloaded files
Set-ExecutionPolicy -Scope Process Bypass
Get-ChildItem -Recurse | Unblock-File

# 1. See what's on your PC (writes scan-report.txt, changes nothing)
.\debloat.ps1 -Scan

# 2. Tick what you want removed (checklists, saves debloat.json)
.\debloat.ps1 -Select
#    ...or write the config by hand:
#    Copy-Item debloat.example.json debloat.json; notepad debloat.json

# 3. Dry run: shows the plan, changes nothing
.\debloat.ps1

# 4. Do it
.\debloat.ps1 -Apply
```

Restart Windows afterwards.

## What is protected

Three levels, checked both in the checklists **and** again right before anything is changed (so a hand-written config can't get around them):

| Level | What | Behaviour |
|---|---|---|
| **Always blocked** | Storage, chipset, firmware/BIOS, Thunderbolt and Intel ME drivers · Windows Defender · Windows Update · Visual C++ redistributables · .NET Framework · WebView2 · WSL · core Windows services (RPC, networking, audio, installer, security…) · Microsoft Store, App Installer and Windows framework apps · everything inside `C:\Windows`, `WindowsApps`, `ProgramData\Microsoft`, `Boot`, `Recovery`, `EFI` · `pagefile.sys` / `hiberfil.sys` · the root of `C:`, Program Files, your profile, Desktop and Documents | Never shown, never touched (`refusing: …`). Not even with `-Advanced`. |
| **Advanced only** | Other drivers and runtimes (graphics, audio, Wi-Fi, Bluetooth, .NET runtimes, NVIDIA/Intel/Realtek/AMD software) · Windows/Microsoft services that are not core | Hidden by default (`skipped: …`). Run with `-Advanced` to see and remove them; they are marked *Careful*. |
| **Normal** | Everything else: your apps, games, launchers, tray tools, third-party services | Shown in the checklists. |

How "last used" works: Windows keeps a record of when each program last started (`C:\Windows\Prefetch`). The script matches each program's `.exe` files against it. That needs Administrator rights, which `RUN.cmd` asks for. Change the 6 months with `-UnusedDays 90` (or any number).

```powershell
.\debloat.ps1 -Select -UnusedDays 90   # pre-tick programs unused for 3+ months
.\debloat.ps1 -Select -Advanced   # also show drivers/runtimes and Microsoft services
.\debloat.ps1 -Apply  -Advanced   # and allow removing them
```

## Config (`debloat.json`)

| Key | What it does |
|---|---|
| `createRestorePoint` | Create a System Restore point first (default `true`). |
| `closeProcesses` | Process names to close before uninstalling (e.g. `"Overwolf"`). |
| `disableStartup` | Startup entries to turn off, as shown in Task Manager → Startup apps. Wildcards allowed. The app stays installed. |
| `disableServices` | Services to stop and set to *Disabled* (name or display name, wildcards allowed). |
| `disableScheduledTasks` | Scheduled tasks to disable (task name, wildcards allowed). |
| `uninstallPrograms` | **Regular expressions** matched against the program name in *Installed apps*. Uninstalled silently (MSI, Inno Setup, NSIS, WiX bundles, Squirrel, Office language packs). Use `^` to anchor, e.g. `"^Wireshark"`. |
| `removeStoreApps` | Store/AppX package names (wildcards allowed), e.g. `"Microsoft.BingNews"`. |
| `deletePaths` | Folders or files to delete. `%LOCALAPPDATA%` and `$env:USERPROFILE` style variables work. |
| `cleanup.tempFiles` | Empty your Temp folder and `C:\Windows\Temp`. |
| `cleanup.recycleBin` | Empty the Recycle Bin. |
| `cleanup.devCaches` | npm, NuGet, Gradle, Maven, pip and Yarn caches (they rebuild automatically). |
| `cleanup.dockerPrune` | Remove stopped containers, unused images and build cache. **Volumes are kept.** Docker Desktop must be running. |
| `cleanup.downloadsInstallers` | Delete `.exe`, `.msi` and unfinished downloads in your Downloads folder. |
| `cleanup.downloadsDuplicates` | Delete `file (1).pdf` style copies when the original exists with the same size. |
| `cleanup.disableHibernation` | Turn off hibernation (frees the size of `hiberfil.sys`, often 10+ GB). Only if you never use Hibernate. |
| `cleanup.windowsUpdateCleanup` | Remove old Windows update files (DISM component cleanup). |
| `wslConfig` | Set `memory` (e.g. `"8GB"`) and optionally `processors` to limit WSL2 and Docker Desktop. An existing `.wslconfig` is backed up. |

## Tips

- Check `scan-report.txt` for **big programs you forgot about**: old VMs, game launchers, course software, duplicate runtimes.
- Turning off startup apps and background services usually helps speed more than uninstalling.
- Some uninstallers ignore silent flags and still show a window: just click through it.
- Something went wrong? *Control Panel → Recovery → Open System Restore* and pick the "Before pc-debloat" point.

## Disclaimer

Use at your own risk. Read the dry-run output before you add `-Apply`. MIT licensed.
