# USB Guard

**USB Guard** protects a Windows PC from viruses that spread through USB flash drives: autorun viruses, shortcut (`.lnk`) worms, hidden-folder worms and disguised programs.

It is a single small `.exe` (about 70 KB) with no installation and no dependencies. It works on Windows 10 and Windows 11.

## Download

Get **USBGuard.exe** from the [Releases](../../releases/latest) page.

## Features

### Protection layers
| Layer | What it does |
|---|---|
| **Block programs from running on USB drives** | Windows itself refuses to run `.exe` / `.dll` / `.com` files from USB flash drives and CD/DVD (Removable Storage *Deny Execute* policy). |
| **Disable AutoRun and AutoPlay** | `autorun.inf` files are ignored and nothing opens or runs automatically when a drive is plugged in. |
| **Block VBScript / JScript virus scripts** | Turns off Windows Script Host, so `.vbs`, `.vbe`, `.js` and `.wsf` worms cannot run. |
| **Microsoft Defender USB rule** | Enables the Defender attack surface reduction rule *"Block untrusted and unsigned processes that run from USB"*. |
| **Always show file extensions** | Shows `Photos.exe` instead of `Photos`, so a virus can't pretend to be a folder or a picture. |

Each layer can be turned on or off on its own. **Restore Windows defaults** puts back the original settings.

### Real-time USB monitor
Every time a USB drive is inserted, USB Guard:
- finds and **quarantines** dangerous files: `autorun.inf`, malicious shortcuts, programs disguised as folders, double extensions (`report.pdf.exe`), right-to-left name tricks, hidden programs and virus scripts. Files are moved to quarantine, not deleted.
- **restores hidden folders and files** that the virus hid.
- **vaccinates** the drive with a protected `autorun.inf` folder, so no virus can create an autorun file on it.
- runs a **Microsoft Defender** quick scan of the drive.
- shows a notification with the result.

USB Guard runs from the notification area and can start automatically with Windows.

## How to use
1. Copy `USBGuard.exe` to the PC. Don't run it from a USB drive.
2. Run it and accept the administrator prompt.
3. Click **Yes** to turn on all recommended protection.
4. Restart the PC once, so the program block applies to every drive.

> Because the exe isn't digitally signed, Windows SmartScreen may show a warning. Click **More info**, then **Run anyway**.

Quarantine and log are stored in `C:\ProgramData\USBGuard\`.

## Build from source
No Visual Studio needed. Run this in PowerShell:

```powershell
powershell -ExecutionPolicy Bypass -File src\build.ps1
```

It uses the C# compiler included in .NET Framework 4.x and produces `USBGuard.exe` in the project folder.

## License
Copyright © 2026 mohammadhaqqi. Released under the [MIT License](LICENSE).
