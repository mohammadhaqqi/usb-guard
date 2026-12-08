// USB Guard - protects a Windows PC from USB / autorun / shortcut viruses.
// Copyright (c) 2026 mohammadhaqqi
// Licensed under the MIT License. See the LICENSE file in the project root.
// Build: see build.ps1 (uses the C# compiler that ships with .NET Framework 4.x).

using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Management;
using System.Runtime.InteropServices;
using System.Security;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;
using Microsoft.Win32;

[assembly: System.Reflection.AssemblyTitle("USB Guard")]
[assembly: System.Reflection.AssemblyProduct("USB Guard")]
[assembly: System.Reflection.AssemblyDescription("Protects Windows from USB, autorun and shortcut viruses")]
[assembly: System.Reflection.AssemblyCompany("mohammadhaqqi")]
[assembly: System.Reflection.AssemblyCopyright("Copyright © 2026 mohammadhaqqi. MIT License.")]
[assembly: System.Reflection.AssemblyVersion("1.0.0.0")]
[assembly: System.Reflection.AssemblyFileVersion("1.0.0.0")]

namespace UsbGuard
{
    // ------------------------------------------------------------------ paths, log, settings

    static class Paths
    {
        public static string Data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "USBGuard");
        public static string Quarantine { get { return Path.Combine(Data, "Quarantine"); } }
        public static string LogFile { get { return Path.Combine(Data, "log.txt"); } }
        public static string SettingsFile { get { return Path.Combine(Data, "settings.ini"); } }
        public static string BackupFile { get { return Path.Combine(Data, "backup.ini"); } }
        public static void Ensure() { Directory.CreateDirectory(Data); Directory.CreateDirectory(Quarantine); }
    }

    static class Logger
    {
        static readonly object Sync = new object();
        public static event Action<string> Logged;

        public static void Write(string message)
        {
            string line = DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message;
            lock (Sync)
            {
                try
                {
                    var fi = new FileInfo(Paths.LogFile);
                    if (fi.Exists && fi.Length > 5 * 1024 * 1024)
                    {
                        File.Delete(Paths.LogFile + ".old");
                        File.Move(Paths.LogFile, Paths.LogFile + ".old");
                    }
                    File.AppendAllText(Paths.LogFile, line + Environment.NewLine, Encoding.UTF8);
                }
                catch { }
            }
            var h = Logged;
            if (h != null) { try { h(line); } catch { } }
        }
    }

    class IniStore
    {
        readonly string path;
        readonly Dictionary<string, string> data = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        readonly object sync = new object();

        public IniStore(string path)
        {
            this.path = path;
            if (File.Exists(path))
            {
                foreach (var line in File.ReadAllLines(path, Encoding.UTF8))
                {
                    int i = line.IndexOf('=');
                    if (i > 0) data[line.Substring(0, i)] = line.Substring(i + 1);
                }
            }
        }

        public bool Has(string key) { lock (sync) return data.ContainsKey(key); }
        public string Get(string key, string def) { lock (sync) { string v; return data.TryGetValue(key, out v) ? v : def; } }
        public bool GetBool(string key, bool def) { string v = Get(key, null); return v == null ? def : v == "1"; }
        public void Set(string key, string value) { lock (sync) { data[key] = value; Save(); } }
        public void SetBool(string key, bool value) { Set(key, value ? "1" : "0"); }
        public void Remove(string key) { lock (sync) { if (data.Remove(key)) Save(); } }

        void Save()
        {
            var sb = new StringBuilder();
            foreach (var kv in data) sb.AppendLine(kv.Key + "=" + kv.Value);
            File.WriteAllText(path, sb.ToString(), Encoding.UTF8);
        }
    }

    static class Proc
    {
        public static int Run(string file, string args, int timeoutMs, out string output)
        {
            output = "";
            try
            {
                var psi = new ProcessStartInfo(file, args)
                {
                    UseShellExecute = false,
                    CreateNoWindow = true,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true
                };
                var sb = new StringBuilder();
                using (var p = new Process())
                {
                    p.StartInfo = psi;
                    p.OutputDataReceived += (s, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                    p.ErrorDataReceived += (s, e) => { if (e.Data != null) lock (sb) sb.AppendLine(e.Data); };
                    p.Start();
                    p.BeginOutputReadLine();
                    p.BeginErrorReadLine();
                    if (!p.WaitForExit(timeoutMs))
                    {
                        try { p.Kill(); } catch { }
                        lock (sb) output = sb.ToString();
                        return -1;
                    }
                    p.WaitForExit();
                    lock (sb) output = sb.ToString();
                    return p.ExitCode;
                }
            }
            catch (Exception ex) { output = ex.Message; return -99; }
        }

        public static int Run(string file, string args, int timeoutMs)
        {
            string o; return Run(file, args, timeoutMs, out o);
        }

        public static int PowerShell(string script, int timeoutMs, out string output)
        {
            string enc = Convert.ToBase64String(Encoding.Unicode.GetBytes("$ProgressPreference='SilentlyContinue'; " + script));
            string ps = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
            return Run(ps, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -EncodedCommand " + enc, timeoutMs, out output);
        }
    }

    static class Native
    {
        [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
        public static extern bool CreateDirectoryW(string path, IntPtr securityAttributes);

        [DllImport("shell32.dll")]
        public static extern void SHChangeNotify(int eventId, int flags, IntPtr item1, IntPtr item2);

        public static void RefreshExplorer() { try { SHChangeNotify(0x08000000, 0, IntPtr.Zero, IntPtr.Zero); } catch { } }
    }

    // ------------------------------------------------------------------ registry settings with backup / restore

    class RegSetting
    {
        public readonly RegistryHive Hive;
        public readonly string KeyPath;
        public readonly string Name;
        public readonly RegistryValueKind Kind;
        public readonly object Value;

        public RegSetting(RegistryHive hive, string keyPath, string name, RegistryValueKind kind, object value)
        {
            Hive = hive; KeyPath = keyPath; Name = name; Kind = kind; Value = value;
        }

        RegistryView[] Views()
        {
            if (Hive == RegistryHive.LocalMachine && Environment.Is64BitOperatingSystem)
                return new[] { RegistryView.Registry64, RegistryView.Registry32 };
            return new[] { RegistryView.Default };
        }

        string Id(RegistryView v) { return "reg|" + Hive + "|" + v + "|" + KeyPath + "|" + Name; }

        public bool IsApplied()
        {
            foreach (var v in Views())
            {
                using (var b = RegistryKey.OpenBaseKey(Hive, v))
                using (var k = b.OpenSubKey(KeyPath))
                {
                    if (k == null) return false;
                    object cur = k.GetValue(Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (cur == null || !string.Equals(Convert.ToString(cur), Convert.ToString(Value), StringComparison.OrdinalIgnoreCase))
                        return false;
                }
            }
            return true;
        }

        public void Apply(IniStore backup)
        {
            var views = Views();
            // Record the original values of every view before writing any of them
            // (some keys are shared between the 32- and 64-bit views).
            foreach (var v in views)
            {
                string id = Id(v);
                if (backup.Has(id)) continue;
                using (var b = RegistryKey.OpenBaseKey(Hive, v))
                using (var k = b.OpenSubKey(KeyPath))
                {
                    object cur = k == null ? null : k.GetValue(Name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    backup.Set(id, cur == null ? "absent" : Encode(k.GetValueKind(Name), cur));
                }
            }
            foreach (var v in views)
            {
                using (var b = RegistryKey.OpenBaseKey(Hive, v))
                using (var k = b.CreateSubKey(KeyPath))
                    k.SetValue(Name, Value, Kind);
            }
        }

        public void Revert(IniStore backup)
        {
            foreach (var v in Views().Reverse())
            {
                string id = Id(v);
                string saved = backup.Get(id, "absent");
                using (var b = RegistryKey.OpenBaseKey(Hive, v))
                using (var k = b.OpenSubKey(KeyPath, true))
                {
                    if (k != null)
                    {
                        RegistryValueKind kind; object val;
                        if (saved != "absent" && Decode(saved, out kind, out val)) k.SetValue(Name, val, kind);
                        else k.DeleteValue(Name, false);
                    }
                }
                backup.Remove(id);
            }
        }

        static string Encode(RegistryValueKind kind, object v)
        {
            if (kind == RegistryValueKind.DWord) return "dword:" + Convert.ToString(v);
            if (kind == RegistryValueKind.String) return "sz:" + Convert.ToBase64String(Encoding.UTF8.GetBytes((string)v));
            if (kind == RegistryValueKind.ExpandString) return "esz:" + Convert.ToBase64String(Encoding.UTF8.GetBytes((string)v));
            return "absent";
        }

        static bool Decode(string s, out RegistryValueKind kind, out object value)
        {
            kind = RegistryValueKind.Unknown; value = null;
            try
            {
                if (s.StartsWith("dword:")) { kind = RegistryValueKind.DWord; value = int.Parse(s.Substring(6)); return true; }
                if (s.StartsWith("sz:")) { kind = RegistryValueKind.String; value = Encoding.UTF8.GetString(Convert.FromBase64String(s.Substring(3))); return true; }
                if (s.StartsWith("esz:")) { kind = RegistryValueKind.ExpandString; value = Encoding.UTF8.GetString(Convert.FromBase64String(s.Substring(4))); return true; }
            }
            catch { }
            return false;
        }
    }

    // ------------------------------------------------------------------ protection layers

    abstract class Protection
    {
        public string Title;
        public string Description;
        public bool Available = true;
        public abstract bool CheckActive();
        public abstract void Enable();
        public abstract void Disable();
    }

    class RegProtection : Protection
    {
        readonly RegSetting[] settings;
        readonly IniStore backup;
        readonly Action after;

        public RegProtection(string title, string description, IniStore backup, Action after, params RegSetting[] settings)
        {
            Title = title; Description = description; this.backup = backup; this.after = after; this.settings = settings;
        }

        public override bool CheckActive()
        {
            try { return settings.All(s => s.IsApplied()); } catch { return false; }
        }

        public override void Enable() { foreach (var s in settings) s.Apply(backup); if (after != null) after(); }
        public override void Disable() { foreach (var s in settings) s.Revert(backup); if (after != null) after(); }
    }

    class AsrProtection : Protection
    {
        const string RuleId = "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4"; // Block untrusted and unsigned processes that run from USB
        readonly IniStore backup;

        public AsrProtection(IniStore backup)
        {
            this.backup = backup;
            Title = "Microsoft Defender: block untrusted programs from USB";
            Description = "Turns on Defender's attack surface reduction rule that blocks unsigned and untrusted programs launched from USB drives.";
        }

        // -1 = Defender not active, otherwise the rule's action (0 off, 1 block, 2 audit, 6 warn)
        int QueryState()
        {
            string o;
            Proc.PowerShell(
                "try { $s = Get-MpComputerStatus -ErrorAction Stop; if ($s.AMRunningMode -and $s.AMRunningMode -ne 'Normal') { 'STATE=-1'; exit } " +
                "$p = Get-MpPreference -ErrorAction Stop; $ids = @($p.AttackSurfaceReductionRules_Ids); $act = @($p.AttackSurfaceReductionRules_Actions); $r = '0'; " +
                "for ($i = 0; $i -lt $ids.Count; $i++) { if ($ids[$i] -eq '" + RuleId + "') { $r = [string][int]$act[$i] } }; 'STATE=' + $r } catch { 'STATE=-1' }",
                60000, out o);
            int i = o.IndexOf("STATE=");
            if (i < 0) return -1;
            string v = new string(o.Substring(i + 6).TakeWhile(c => c == '-' || char.IsDigit(c)).ToArray());
            int n;
            return int.TryParse(v, out n) ? n : -1;
        }

        public override bool CheckActive()
        {
            int s = QueryState();
            Available = s >= 0;
            return s == 1;
        }

        public override void Enable()
        {
            int s = QueryState();
            if (s < 0) throw new InvalidOperationException("Microsoft Defender is not the active antivirus on this PC.");
            if (!backup.Has("asr_prev")) backup.Set("asr_prev", s.ToString());
            string o;
            int rc = Proc.PowerShell("Add-MpPreference -AttackSurfaceReductionRules_Ids '" + RuleId + "' -AttackSurfaceReductionRules_Actions Enabled -ErrorAction Stop", 60000, out o);
            if (rc != 0) throw new InvalidOperationException(o.Trim());
        }

        public override void Disable()
        {
            string prev = backup.Get("asr_prev", "0");
            string o;
            if (prev == "0" || prev == "-1")
                Proc.PowerShell("Remove-MpPreference -AttackSurfaceReductionRules_Ids '" + RuleId + "' -ErrorAction SilentlyContinue", 60000, out o);
            else
                Proc.PowerShell("Add-MpPreference -AttackSurfaceReductionRules_Ids '" + RuleId + "' -AttackSurfaceReductionRules_Actions " + prev, 60000, out o);
            backup.Remove("asr_prev");
        }
    }

    static class Layers
    {
        public static List<Protection> Build(IniStore backup)
        {
            var LM = RegistryHive.LocalMachine;
            var CU = RegistryHive.CurrentUser;
            var DW = RegistryValueKind.DWord;
            const string rsd = @"SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\";
            const string expl = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer";

            return new List<Protection>
            {
                new RegProtection(
                    "Block programs from running on USB drives",
                    "Windows itself refuses to run .exe, .dll and .com files from USB flash drives and CD/DVD. Applies to drives inserted after it is turned on.",
                    backup, null,
                    new RegSetting(LM, rsd + "{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}", "Deny_Execute", DW, 1),
                    new RegSetting(LM, rsd + "{53f56308-b6bf-11d0-94f2-00a0c91efb8b}", "Deny_Execute", DW, 1)),

                new RegProtection(
                    "Disable AutoRun and AutoPlay",
                    "Windows ignores autorun.inf files and never opens or runs anything automatically when a drive is plugged in.",
                    backup, null,
                    new RegSetting(LM, expl, "NoDriveTypeAutoRun", DW, 0xFF),
                    new RegSetting(LM, expl, "NoAutorun", DW, 1),
                    new RegSetting(CU, expl, "NoDriveTypeAutoRun", DW, 0xFF),
                    new RegSetting(LM, @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf", "", RegistryValueKind.String, "@SYS:DoesNotExist"),
                    new RegSetting(CU, @"Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers", "DisableAutoplay", DW, 1)),

                new RegProtection(
                    "Block VBScript / JScript virus scripts",
                    "Turns off Windows Script Host so .vbs, .vbe, .js and .wsf files cannot run. Most USB worms are written in these languages.",
                    backup, null,
                    new RegSetting(LM, @"SOFTWARE\Microsoft\Windows Script Host\Settings", "Enabled", DW, 0),
                    new RegSetting(CU, @"Software\Microsoft\Windows Script Host\Settings", "Enabled", DW, 0)),

                new AsrProtection(backup),

                new RegProtection(
                    "Always show file extensions",
                    "Shows .exe, .lnk, etc. at the end of file names so a virus named \"Photos.exe\" can't pretend to be a folder or a picture.",
                    backup, Native.RefreshExplorer,
                    new RegSetting(CU, @"Software\Microsoft\Windows\CurrentVersion\Explorer\Advanced", "HideFileExt", DW, 0)),
            };
        }
    }

    // ------------------------------------------------------------------ USB drive detection

    static class UsbDrives
    {
        public static string Label(string root)
        {
            try { return new DriveInfo(root).VolumeLabel ?? ""; } catch { return ""; }
        }

        public static bool IsUsb(string root)
        {
            try
            {
                var di = new DriveInfo(root);
                if (!di.IsReady) return false;
                string sys = Path.GetPathRoot(Environment.SystemDirectory);
                if (string.Equals(sys, di.RootDirectory.FullName, StringComparison.OrdinalIgnoreCase)) return false;
                if (di.DriveType == DriveType.Removable) return true;
                if (di.DriveType != DriveType.Fixed) return false;
                return IsOnUsbBus(di.Name[0]);
            }
            catch { return false; }
        }

        // External USB hard disks report as "Fixed": ask the storage stack which bus the disk is on.
        static bool IsOnUsbBus(char letter)
        {
            try
            {
                var scope = new ManagementScope(@"\\.\root\Microsoft\Windows\Storage");
                using (var parts = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT DriveLetter, DiskNumber FROM MSFT_Partition")))
                {
                    foreach (ManagementObject part in parts.Get())
                    {
                        object dl = part["DriveLetter"];
                        if (dl == null) continue;
                        char c = dl is char ? (char)dl : (char)Convert.ToUInt16(dl);
                        if (char.ToUpperInvariant(c) != char.ToUpperInvariant(letter)) continue;
                        uint disk = Convert.ToUInt32(part["DiskNumber"]);
                        using (var disks = new ManagementObjectSearcher(scope, new ObjectQuery("SELECT BusType FROM MSFT_Disk WHERE Number = " + disk)))
                            foreach (ManagementObject d in disks.Get())
                                if (Convert.ToInt32(d["BusType"]) == 7) return true; // 7 = USB
                    }
                }
            }
            catch { }
            return false;
        }

        public static List<string> All()
        {
            var list = new List<string>();
            foreach (var d in DriveInfo.GetDrives())
                if (IsUsb(d.Name)) list.Add(d.Name);
            return list;
        }
    }

    // ------------------------------------------------------------------ scanner / cleaner / vaccine

    class ScanResult
    {
        public int Quarantined, Unhidden, Failed, FilesChecked;
        public bool Truncated;
    }

    static class Scanner
    {
        static HashSet<string> Set(params string[] a) { return new HashSet<string>(a, StringComparer.OrdinalIgnoreCase); }

        // File types that are practically never legitimate on a flash drive.
        static readonly HashSet<string> AlwaysBad = Set(".scr", ".pif", ".vbs", ".vbe", ".jse", ".wsf", ".wsh", ".hta");
        static readonly HashSet<string> ProgramExt = Set(".exe", ".com", ".cpl");
        static readonly HashSet<string> ScriptExt = Set(".js", ".bat", ".cmd", ".ps1");
        static readonly HashSet<string> DocumentExt = Set(".pdf", ".doc", ".docx", ".xls", ".xlsx", ".xlsm", ".ppt", ".pptx", ".txt",
            ".jpg", ".jpeg", ".png", ".gif", ".bmp", ".mp3", ".mp4", ".avi", ".mkv", ".wav", ".zip", ".rar", ".7z", ".html", ".htm");
        static readonly HashSet<string> SkipDirs = Set("System Volume Information", "$RECYCLE.BIN", "RECYCLER", "RECYCLED");
        static readonly HashSet<string> KeepHidden = Set("desktop.ini", "thumbs.db");
        static readonly string[] BadShortcutTokens = { "cmd.exe", "cmd /c", "cmd.exe /c", "%comspec%", "wscript", "cscript", "rundll32",
            "powershell", "mshta", "regsvr32", ".vbs", ".vbe", ".jse", ".wsf", "javascript:" };
        const int MaxFiles = 100000;

        static string Normalize(string root)
        {
            root = Path.GetFullPath(root);
            return root.EndsWith("\\") ? root : root + "\\";
        }

        static bool IsHidden(FileSystemInfo f) { return (f.Attributes & FileAttributes.Hidden) != 0; }
        static bool IsSystem(FileSystemInfo f) { return (f.Attributes & FileAttributes.System) != 0; }

        public static ScanResult Clean(string root, string label)
        {
            root = Normalize(root);
            var result = new ScanResult();
            var files = new List<FileInfo>();
            var dirs = new List<DirectoryInfo>();
            Walk(new DirectoryInfo(root), root, files, dirs, result);
            result.FilesChecked = files.Count;

            string qDir = null;
            foreach (var f in files)
            {
                string reason;
                try { reason = Classify(f, root, label); } catch { reason = null; }
                if (reason == null) continue;
                if (qDir == null) qDir = Path.Combine(Paths.Quarantine, DateTime.Now.ToString("yyyyMMdd-HHmmss") + "_" + root.Substring(0, 1));
                Quarantine(f, root, qDir, reason, result);
            }

            // Bring back files and folders the virus hid (worms set Hidden+System on the real folders).
            var items = new List<FileSystemInfo>();
            items.AddRange(dirs);
            items.AddRange(files);
            foreach (var item in items)
            {
                try
                {
                    item.Refresh();
                    if (!item.Exists || !IsHidden(item)) continue;
                    if (KeepHidden.Contains(item.Name) || item.Name.StartsWith(".")) continue;
                    string parent = item is FileInfo ? ((FileInfo)item).DirectoryName : ((DirectoryInfo)item).Parent.FullName;
                    bool atRoot = string.Equals(Normalize(parent), root, StringComparison.OrdinalIgnoreCase);
                    if (!(IsSystem(item) || atRoot)) continue;
                    item.Attributes &= ~(FileAttributes.Hidden | FileAttributes.System);
                    result.Unhidden++;
                    Logger.Write("Restored hidden item: " + item.FullName);
                }
                catch (Exception ex) { Logger.Write("Could not unhide " + item.FullName + ": " + ex.Message); }
            }
            if (result.Unhidden > 0) Native.RefreshExplorer();

            Logger.Write(string.Format("Scan of {0} finished: {1} files checked, {2} quarantined, {3} hidden items restored{4}.",
                root, result.FilesChecked, result.Quarantined, result.Unhidden, result.Failed > 0 ? ", " + result.Failed + " could not be moved" : ""));
            return result;
        }

        static void Walk(DirectoryInfo start, string root, List<FileInfo> files, List<DirectoryInfo> dirs, ScanResult result)
        {
            var stack = new Stack<KeyValuePair<DirectoryInfo, int>>();
            stack.Push(new KeyValuePair<DirectoryInfo, int>(start, 0));
            while (stack.Count > 0)
            {
                var cur = stack.Pop();
                bool atRoot = cur.Value == 0;
                try
                {
                    foreach (var f in cur.Key.GetFiles())
                    {
                        if (files.Count >= MaxFiles) { result.Truncated = true; return; }
                        files.Add(f);
                    }
                    if (cur.Value >= 15) continue;
                    foreach (var d in cur.Key.GetDirectories())
                    {
                        if ((d.Attributes & FileAttributes.ReparsePoint) != 0) continue;
                        if (atRoot && (SkipDirs.Contains(d.Name) || d.Name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))) continue;
                        dirs.Add(d);
                        stack.Push(new KeyValuePair<DirectoryInfo, int>(d, cur.Value + 1));
                    }
                }
                catch (Exception ex) { Logger.Write("Skipped folder " + cur.Key.FullName + ": " + ex.Message); }
            }
        }

        // Returns why the file is dangerous, or null if it looks fine.
        public static string Classify(FileInfo f, string root, string label)
        {
            string name = f.Name;
            string ext = f.Extension;
            string stem = Path.GetFileNameWithoutExtension(name);
            string dir = f.DirectoryName;
            bool atRoot = string.Equals(Normalize(dir), root, StringComparison.OrdinalIgnoreCase);
            bool hidden = IsHidden(f) || IsSystem(f);
            bool runnable = ProgramExt.Contains(ext) || ScriptExt.Contains(ext) || AlwaysBad.Contains(ext) || ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase);
            bool namedLikeDrive = atRoot && label.Length > 0 && stem.Equals(label, StringComparison.OrdinalIgnoreCase);
            string sibling = Path.Combine(dir, stem);
            bool hasSiblingFolder = stem.Length > 0 && Directory.Exists(sibling);

            if (atRoot && name.Equals("autorun.inf", StringComparison.OrdinalIgnoreCase))
                return "AutoRun file (autorun.inf)";
            if (runnable && name.IndexOf('\u202E') >= 0)
                return "File name uses the right-to-left trick to hide its real type";
            if (AlwaysBad.Contains(ext))
                return "File type used by USB viruses (" + ext.ToLowerInvariant() + ")";

            if (ext.Equals(".lnk", StringComparison.OrdinalIgnoreCase))
            {
                string token = BadShortcutToken(f);
                if (token != null) return "Shortcut that secretly launches " + token;
                if (hasSiblingFolder) return "Fake shortcut pretending to be the folder \"" + stem + "\"";
                if (namedLikeDrive) return "Fake shortcut named like the drive";
                if (hidden) return "Hidden shortcut";
                return null;
            }

            if (ProgramExt.Contains(ext))
            {
                if (hidden) return "Hidden program";
                if (DocumentExt.Contains(Path.GetExtension(stem))) return "Program disguised with a double extension";
                if (hasSiblingFolder) return "Program pretending to be the folder \"" + stem + "\"";
                if (namedLikeDrive) return "Program named like the drive";
                return null;
            }

            if (ScriptExt.Contains(ext))
            {
                if (hidden) return "Hidden script";
                if (atRoot) return "Script file in the root of the drive";
                if (DocumentExt.Contains(Path.GetExtension(stem))) return "Script disguised with a double extension";
                return null;
            }
            return null;
        }

        static string BadShortcutToken(FileInfo f)
        {
            if (f.Length > 4 * 1024 * 1024) return "an oversized payload";
            byte[] bytes = File.ReadAllBytes(f.FullName);
            string ascii = Encoding.GetEncoding(28591).GetString(bytes).ToLowerInvariant();
            string wide = Encoding.Unicode.GetString(bytes).ToLowerInvariant();
            string wide2 = bytes.Length > 1 ? Encoding.Unicode.GetString(bytes, 1, bytes.Length - 1).ToLowerInvariant() : "";
            foreach (var t in BadShortcutTokens)
                if (ascii.Contains(t) || wide.Contains(t) || wide2.Contains(t)) return t;
            return null;
        }

        static void Quarantine(FileInfo f, string root, string qDir, string reason, ScanResult result)
        {
            try
            {
                string rel = f.FullName.Substring(root.Length);
                string dest = Path.Combine(qDir, rel + ".quarantine");
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                f.Attributes = FileAttributes.Normal;
                if (File.Exists(dest)) File.Delete(dest);
                File.Move(f.FullName, dest);
                File.AppendAllText(Path.Combine(Paths.Quarantine, "index.txt"),
                    DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " | " + f.FullName + " | " + reason + " | " + dest + Environment.NewLine, Encoding.UTF8);
                result.Quarantined++;
                Logger.Write("QUARANTINED: " + f.FullName + "  (" + reason + ")");
            }
            catch (Exception ex)
            {
                result.Failed++;
                Logger.Write("Could not quarantine " + f.FullName + " (" + reason + "): " + ex.Message);
            }
        }

        // Creates a protected folder named autorun.inf so no virus can create an autorun.inf file on the drive.
        public static bool Vaccinate(string root)
        {
            root = Normalize(root);
            string path = Path.Combine(root, "autorun.inf");
            try
            {
                if (File.Exists(path)) Clean(root, UsbDrives.Label(root));
                if (File.Exists(path)) return false;
                bool existed = Directory.Exists(path);
                Directory.CreateDirectory(path);
                // A sub-folder with a reserved device name cannot be deleted by normal means.
                Native.CreateDirectoryW(@"\\?\" + Path.Combine(path, "LPT3"), IntPtr.Zero);
                string note = Path.Combine(path, "USB Guard - protects this drive, do not delete.txt");
                if (!File.Exists(note))
                    File.WriteAllText(note, "This folder was created by USB Guard. It stops viruses from creating an autorun.inf file on this drive.");
                new DirectoryInfo(path).Attributes = FileAttributes.Directory | FileAttributes.Hidden | FileAttributes.System | FileAttributes.ReadOnly;
                if (!existed) Logger.Write("Vaccinated drive " + root + " against autorun viruses.");
                return true;
            }
            catch (Exception ex)
            {
                Logger.Write("Could not vaccinate " + root + ": " + ex.Message);
                return false;
            }
        }

        // 0 = clean, 2 = threats found (Defender removes them), other = error.
        public static int DefenderScan(string root)
        {
            string mp = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), @"Windows Defender\MpCmdRun.exe");
            if (!File.Exists(mp)) { Logger.Write("Microsoft Defender scanner not found; skipping antivirus scan."); return -2; }
            Logger.Write("Microsoft Defender scan started on " + root);
            string o;
            int rc = Proc.Run(mp, "-Scan -ScanType 3 -File " + Normalize(root), 30 * 60 * 1000, out o);
            if (rc == 0) Logger.Write("Microsoft Defender: no threats found on " + root);
            else if (rc == 2) Logger.Write("Microsoft Defender FOUND THREATS on " + root + " and handled them.");
            else Logger.Write("Microsoft Defender scan finished with code " + rc + ": " + o.Trim());
            return rc;
        }
    }

    // ------------------------------------------------------------------ startup with Windows (scheduled task, runs elevated without a UAC prompt)

    static class Startup
    {
        const string TaskName = "USB Guard";

        public static string InstalledExe
        {
            get { return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "USB Guard", "USBGuard.exe"); }
        }

        public static bool IsEnabled() { return Proc.Run("schtasks.exe", "/Query /TN \"" + TaskName + "\"", 15000) == 0; }

        public static void Enable()
        {
            string cur = Path.GetFullPath(Application.ExecutablePath);
            string dest = InstalledExe;
            if (!string.Equals(cur, dest, StringComparison.OrdinalIgnoreCase))
            {
                Directory.CreateDirectory(Path.GetDirectoryName(dest));
                File.Copy(cur, dest, true);
            }
            string user = SecurityElement.Escape(WindowsIdentity.GetCurrent().Name);
            string xml =
"<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n" +
"<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n" +
"  <RegistrationInfo><Description>USB Guard - protects this PC from USB viruses</Description></RegistrationInfo>\r\n" +
"  <Triggers><LogonTrigger><Enabled>true</Enabled><UserId>" + user + "</UserId><Delay>PT5S</Delay></LogonTrigger></Triggers>\r\n" +
"  <Principals><Principal id=\"Author\"><UserId>" + user + "</UserId><LogonType>InteractiveToken</LogonType><RunLevel>HighestAvailable</RunLevel></Principal></Principals>\r\n" +
"  <Settings>\r\n" +
"    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n" +
"    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n" +
"    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n" +
"    <AllowHardTerminate>true</AllowHardTerminate>\r\n" +
"    <StartWhenAvailable>false</StartWhenAvailable>\r\n" +
"    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>\r\n" +
"    <IdleSettings><StopOnIdleEnd>false</StopOnIdleEnd><RestartOnIdle>false</RestartOnIdle></IdleSettings>\r\n" +
"    <AllowStartOnDemand>true</AllowStartOnDemand>\r\n" +
"    <Enabled>true</Enabled>\r\n" +
"    <Hidden>false</Hidden>\r\n" +
"    <RunOnlyIfIdle>false</RunOnlyIfIdle>\r\n" +
"    <WakeToRun>false</WakeToRun>\r\n" +
"    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>\r\n" +
"    <Priority>7</Priority>\r\n" +
"  </Settings>\r\n" +
"  <Actions Context=\"Author\"><Exec><Command>\"" + SecurityElement.Escape(dest) + "\"</Command><Arguments>/tray</Arguments></Exec></Actions>\r\n" +
"</Task>\r\n";
            string tmp = Path.Combine(Path.GetTempPath(), "usbguard-task.xml");
            File.WriteAllText(tmp, xml, Encoding.Unicode);
            string o;
            int rc = Proc.Run("schtasks.exe", "/Create /TN \"" + TaskName + "\" /XML \"" + tmp + "\" /F", 30000, out o);
            try { File.Delete(tmp); } catch { }
            if (rc != 0) throw new InvalidOperationException(o.Trim());
            Logger.Write("USB Guard will start automatically with Windows (" + dest + ").");
        }

        public static void Disable()
        {
            Proc.Run("schtasks.exe", "/Delete /TN \"" + TaskName + "\" /F", 30000);
            Logger.Write("USB Guard will no longer start with Windows.");
        }
    }

    // ------------------------------------------------------------------ engine: real-time monitor

    class Engine : IDisposable
    {
        public readonly IniStore Settings;
        public readonly IniStore Backup;
        public readonly List<Protection> Protections;
        public event Action<string, string, ToolTipIcon> Notify;

        readonly object scanLock = new object();
        readonly Dictionary<string, DateTime> recent = new Dictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        ManagementEventWatcher watcher;

        public Engine()
        {
            Settings = new IniStore(Paths.SettingsFile);
            Backup = new IniStore(Paths.BackupFile);
            Protections = Layers.Build(Backup);
        }

        void Raise(string title, string text, ToolTipIcon icon)
        {
            var h = Notify;
            if (h != null) h(title, text, icon);
        }

        public void StartMonitor()
        {
            try
            {
                watcher = new ManagementEventWatcher(new WqlEventQuery("SELECT * FROM Win32_VolumeChangeEvent WHERE EventType = 2"));
                watcher.EventArrived += OnVolumeArrived;
                watcher.Start();
                Logger.Write("Real-time USB monitor started.");
            }
            catch (Exception ex) { Logger.Write("Could not start the USB monitor: " + ex.Message); }
        }

        void OnVolumeArrived(object sender, EventArrivedEventArgs e)
        {
            try
            {
                string d = Convert.ToString(e.NewEvent["DriveName"]);
                if (string.IsNullOrEmpty(d) || d.Length < 2) return;
                string root = d.Substring(0, 2) + "\\";
                ThreadPool.QueueUserWorkItem(_ => HandleInsert(root));
            }
            catch { }
        }

        void HandleInsert(string root)
        {
            lock (recent)
            {
                DateTime t;
                if (recent.TryGetValue(root, out t) && (DateTime.Now - t).TotalSeconds < 15) return;
                recent[root] = DateTime.Now;
            }
            for (int i = 0; i < 20; i++)
            {
                try { if (new DriveInfo(root).IsReady) break; } catch { }
                Thread.Sleep(500);
            }
            if (!UsbDrives.IsUsb(root)) return;
            ProcessDrive(root, Settings.GetBool("autoclean", true), Settings.GetBool("autovaccinate", true), Settings.GetBool("defender", true), false);
        }

        public void ProcessDrive(string root, bool clean, bool vaccinate, bool defender, bool manual)
        {
            lock (scanLock)
            {
                try
                {
                    string label = UsbDrives.Label(root);
                    string name = root.TrimEnd('\\') + (label.Length > 0 ? " (" + label + ")" : "");
                    Logger.Write("---- USB drive " + name + (manual ? ": manual scan" : " inserted") + " ----");

                    if (clean)
                    {
                        var r = Scanner.Clean(root, label);
                        if (r.Quarantined > 0)
                            Raise("USB Guard - threats removed",
                                name + ": " + r.Quarantined + " dangerous file(s) moved to quarantine" +
                                (r.Unhidden > 0 ? ", " + r.Unhidden + " hidden item(s) restored." : "."), ToolTipIcon.Warning);
                        else if (r.Unhidden > 0)
                            Raise("USB Guard", name + ": " + r.Unhidden + " hidden item(s) restored. No dangerous files found.", ToolTipIcon.Info);
                        else
                            Raise("USB Guard", name + " checked - no USB viruses found.", ToolTipIcon.Info);
                    }
                    if (vaccinate) Scanner.Vaccinate(root);
                    if (defender)
                    {
                        int rc = Scanner.DefenderScan(root);
                        if (rc == 2) Raise("USB Guard - Defender found threats", "Microsoft Defender found and removed threats on " + name + ".", ToolTipIcon.Warning);
                        else if (manual && rc == 0) Raise("USB Guard", "Microsoft Defender: " + name + " is clean.", ToolTipIcon.Info);
                    }
                }
                catch (Exception ex) { Logger.Write("Error while processing " + root + ": " + ex.Message); }
            }
        }

        public void Dispose()
        {
            try { if (watcher != null) { watcher.Stop(); watcher.Dispose(); } } catch { }
        }
    }

    // ------------------------------------------------------------------ user interface

    class MainForm : Form
    {
        readonly Engine engine;
        readonly NotifyIcon tray;
        readonly Panel header;
        readonly Label lblStatus;
        readonly List<CheckBox> layerBoxes = new List<CheckBox>();
        readonly List<Label> layerStates = new List<Label>();
        readonly CheckBox chkClean, chkVaccinate, chkDefender, chkStartup;
        readonly ListBox lstLog;
        readonly List<Button> actionButtons = new List<Button>();
        bool startHidden, reallyExit, updatingUi, trayHintShown;
        int busy;

        public MainForm(Engine engine, bool startHidden)
        {
            this.engine = engine;
            this.startHidden = startHidden;

            Text = "USB Guard";
            Font = new Font("Segoe UI", 9F);
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            FormBorderStyle = FormBorderStyle.FixedSingle;
            MaximizeBox = false;
            StartPosition = FormStartPosition.CenterScreen;
            ClientSize = new Size(660, 770);
            BackColor = Color.White;
            Icon appIcon = null;
            try { appIcon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch { }
            Icon = appIcon ?? SystemIcons.Shield;

            SuspendLayout();

            header = new Panel { Location = new Point(0, 0), Size = new Size(660, 74), BackColor = Color.FromArgb(90, 90, 90) };
            header.Controls.Add(new Label { Text = "USB Guard", ForeColor = Color.White, Font = new Font("Segoe UI", 18F, FontStyle.Bold), AutoSize = true, Location = new Point(16, 8), BackColor = Color.Transparent });
            lblStatus = new Label { Text = "Checking protection...", ForeColor = Color.White, Font = new Font("Segoe UI", 10F), AutoSize = true, Location = new Point(20, 46), BackColor = Color.Transparent };
            header.Controls.Add(lblStatus);
            Controls.Add(header);

            // Protection layers
            var grpLayers = new GroupBox { Text = "Protection layers", Location = new Point(12, 84), Size = new Size(636, 26 + engine.Protections.Count * 62) };
            int y = 24;
            foreach (var p in engine.Protections)
            {
                var cb = new CheckBox { Text = p.Title, Font = new Font("Segoe UI", 9.5F, FontStyle.Bold), AutoSize = true, Location = new Point(14, y), Enabled = false };
                var st = new Label { Text = "...", AutoSize = false, Size = new Size(120, 20), Location = new Point(500, y + 2), TextAlign = ContentAlignment.MiddleRight };
                var desc = new Label { Text = p.Description, ForeColor = Color.DimGray, AutoSize = false, Size = new Size(590, 32), Location = new Point(32, y + 23) };
                int index = layerBoxes.Count;
                cb.CheckedChanged += (s, e) => OnLayerToggled(index);
                grpLayers.Controls.Add(cb); grpLayers.Controls.Add(st); grpLayers.Controls.Add(desc);
                layerBoxes.Add(cb); layerStates.Add(st);
                y += 62;
            }
            Controls.Add(grpLayers);

            // Real-time monitor
            int gy = grpLayers.Bottom + 10;
            var grpMon = new GroupBox { Text = "Real-time USB monitor (works while USB Guard is running)", Location = new Point(12, gy), Size = new Size(636, 92) };
            chkClean = new CheckBox { Text = "Clean inserted USB drives automatically", AutoSize = true, Location = new Point(14, 26) };
            chkVaccinate = new CheckBox { Text = "Vaccinate inserted USB drives", AutoSize = true, Location = new Point(14, 56) };
            chkDefender = new CheckBox { Text = "Scan inserted drives with Microsoft Defender", AutoSize = true, Location = new Point(330, 26) };
            chkStartup = new CheckBox { Text = "Start USB Guard with Windows", AutoSize = true, Location = new Point(330, 56) };
            grpMon.Controls.AddRange(new Control[] { chkClean, chkVaccinate, chkDefender, chkStartup });
            Controls.Add(grpMon);

            chkClean.Checked = engine.Settings.GetBool("autoclean", true);
            chkVaccinate.Checked = engine.Settings.GetBool("autovaccinate", true);
            chkDefender.Checked = engine.Settings.GetBool("defender", true);
            chkClean.CheckedChanged += (s, e) => engine.Settings.SetBool("autoclean", chkClean.Checked);
            chkVaccinate.CheckedChanged += (s, e) => engine.Settings.SetBool("autovaccinate", chkVaccinate.Checked);
            chkDefender.CheckedChanged += (s, e) => engine.Settings.SetBool("defender", chkDefender.Checked);
            chkStartup.CheckedChanged += OnStartupToggled;

            // Buttons
            int by = grpMon.Bottom + 12;
            AddButton("Enable all protection", 12, by, (s, e) => EnableAll(false), true);
            AddButton("Scan USB drives now", 228, by, (s, e) => ScanNow(), false);
            AddButton("Vaccinate USB drives", 444, by, (s, e) => VaccinateNow(), false);
            AddButton("Restore Windows defaults", 12, by + 40, (s, e) => RestoreDefaults(), false);
            AddButton("Open quarantine folder", 228, by + 40, (s, e) => OpenPath(Paths.Quarantine), false);
            AddButton("Open log", 444, by + 40, (s, e) => OpenLog(), false);

            // Activity
            int ly = by + 84;
            Controls.Add(new Label { Text = "Recent activity", AutoSize = true, Location = new Point(12, ly), Font = new Font("Segoe UI", 9F, FontStyle.Bold) });
            lstLog = new ListBox { Location = new Point(12, ly + 20), Size = new Size(636, 100), HorizontalScrollbar = true, IntegralHeight = false };
            Controls.Add(lstLog);
            var copyright = new LinkLabel
            {
                Text = "USB Guard 1.0  ·  Copyright © 2026 mohammadhaqqi  ·  MIT License  ·  github.com/mohammadhaqqi/usb-guard",
                AutoSize = true,
                ForeColor = Color.DimGray,
                LinkColor = Color.SteelBlue,
                Location = new Point(12, lstLog.Bottom + 8)
            };
            copyright.LinkArea = new LinkArea(copyright.Text.IndexOf("github.com"), "github.com/mohammadhaqqi/usb-guard".Length);
            copyright.LinkClicked += (s, e) => { try { Process.Start("https://github.com/mohammadhaqqi/usb-guard"); } catch { } };
            Controls.Add(copyright);
            ClientSize = new Size(660, copyright.Bottom + 10);

            ResumeLayout(false);
            PerformLayout();

            // Tray icon
            var menu = new ContextMenuStrip();
            menu.Items.Add("Open USB Guard", null, (s, e) => ShowMain());
            menu.Items.Add("Scan USB drives now", null, (s, e) => ScanNow());
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Exit", null, (s, e) => ExitApp());
            tray = new NotifyIcon { Icon = Icon, Text = "USB Guard", Visible = true, ContextMenuStrip = menu };
            tray.DoubleClick += (s, e) => ShowMain();

            var unusedHandle = Handle; // create the window handle now so background threads can post to it
            LoadRecentLog();
            Logger.Logged += line => UI(() => AddLogLine(line));
            engine.Notify += (title, text, icon) => UI(() => tray.ShowBalloonTip(5000, title, text, icon));

            Shown += OnFirstShown;
            RefreshStatus();
        }

        void AddButton(string text, int x, int y, EventHandler click, bool primary)
        {
            var b = new Button { Text = text, Location = new Point(x, y), Size = new Size(204, 32), FlatStyle = FlatStyle.System };
            if (primary) b.Font = new Font("Segoe UI", 9F, FontStyle.Bold);
            b.Click += click;
            Controls.Add(b);
            actionButtons.Add(b);
        }

        void UI(Action a)
        {
            try { if (IsHandleCreated && !IsDisposed) BeginInvoke(a); } catch { }
        }

        void SetBusy(bool on)
        {
            busy += on ? 1 : -1;
            bool enabled = busy == 0;
            foreach (var b in actionButtons) b.Enabled = enabled;
            UseWaitCursor = !enabled;
        }

        void RunBackground(Action work, Action done)
        {
            SetBusy(true);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try { work(); }
                catch (Exception ex) { Logger.Write("Error: " + ex.Message); }
                UI(() => { SetBusy(false); if (done != null) done(); });
            });
        }

        protected override void SetVisibleCore(bool value)
        {
            if (startHidden)
            {
                startHidden = false;
                if (!IsHandleCreated) CreateHandle();
                value = false;
            }
            base.SetVisibleCore(value);
        }

        public void ShowMain()
        {
            Show();
            WindowState = FormWindowState.Normal;
            Activate();
        }

        void OnFirstShown(object sender, EventArgs e)
        {
            if (engine.Settings.GetBool("initialized", false)) return;
            engine.Settings.SetBool("initialized", true);
            var answer = MessageBox.Show(this,
                "Welcome to USB Guard.\n\nTurn on all recommended protection now?\n\n" +
                "  - Block programs from running on USB drives\n" +
                "  - Disable AutoRun / AutoPlay\n" +
                "  - Block VBScript / JScript virus scripts\n" +
                "  - Microsoft Defender USB rule\n" +
                "  - Always show file extensions\n" +
                "  - Start USB Guard automatically with Windows\n\n" +
                "You can undo everything later with \"Restore Windows defaults\".",
                "USB Guard", MessageBoxButtons.YesNo, MessageBoxIcon.Question);
            if (answer == DialogResult.Yes) EnableAll(true);
        }

        void EnableAll(bool alsoStartup)
        {
            RunBackground(() =>
            {
                foreach (var p in engine.Protections)
                {
                    try { if (!p.CheckActive()) { p.Enable(); Logger.Write("Enabled: " + p.Title); } }
                    catch (Exception ex) { Logger.Write("Could not enable \"" + p.Title + "\": " + ex.Message); }
                }
                if (alsoStartup)
                {
                    try { if (!Startup.IsEnabled()) Startup.Enable(); }
                    catch (Exception ex) { Logger.Write("Could not set up start with Windows: " + ex.Message); }
                }
            }, () =>
            {
                RefreshStatus();
                tray.ShowBalloonTip(6000, "USB Guard", "Protection is on. Unplug and re-plug any USB drive that is already connected (or restart the PC once) so the program block applies to it.", ToolTipIcon.Info);
            });
        }

        void RestoreDefaults()
        {
            if (MessageBox.Show(this, "Turn off all USB Guard protection layers and restore the original Windows settings?",
                "USB Guard", MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            RunBackground(() =>
            {
                foreach (var p in engine.Protections)
                {
                    try { p.Disable(); Logger.Write("Restored Windows default: " + p.Title); }
                    catch (Exception ex) { Logger.Write("Could not restore \"" + p.Title + "\": " + ex.Message); }
                }
            }, RefreshStatus);
        }

        void OnLayerToggled(int index)
        {
            if (updatingUi) return;
            var p = engine.Protections[index];
            bool on = layerBoxes[index].Checked;
            layerBoxes[index].Enabled = false;
            RunBackground(() =>
            {
                try
                {
                    if (on) { p.Enable(); Logger.Write("Enabled: " + p.Title); }
                    else { p.Disable(); Logger.Write("Disabled: " + p.Title); }
                }
                catch (Exception ex) { Logger.Write("Could not change \"" + p.Title + "\": " + ex.Message); }
            }, RefreshStatus);
        }

        void OnStartupToggled(object sender, EventArgs e)
        {
            if (updatingUi) return;
            bool on = chkStartup.Checked;
            RunBackground(() =>
            {
                try { if (on) Startup.Enable(); else Startup.Disable(); }
                catch (Exception ex) { Logger.Write("Could not change start with Windows: " + ex.Message); }
            }, RefreshStatus);
        }

        void RefreshStatus()
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                var states = new bool[engine.Protections.Count];
                for (int i = 0; i < states.Length; i++)
                {
                    try { states[i] = engine.Protections[i].CheckActive(); } catch { states[i] = false; }
                }
                bool startup = Startup.IsEnabled();
                UI(() => ApplyStatus(states, startup));
            });
        }

        void ApplyStatus(bool[] states, bool startup)
        {
            updatingUi = true;
            int active = 0, available = 0;
            for (int i = 0; i < states.Length; i++)
            {
                var p = engine.Protections[i];
                layerBoxes[i].Checked = states[i];
                layerBoxes[i].Enabled = p.Available;
                if (!p.Available) { layerStates[i].Text = "Not available"; layerStates[i].ForeColor = Color.Gray; }
                else if (states[i]) { layerStates[i].Text = "ON"; layerStates[i].ForeColor = Color.ForestGreen; }
                else { layerStates[i].Text = "OFF"; layerStates[i].ForeColor = Color.Firebrick; }
                if (p.Available) { available++; if (states[i]) active++; }
            }
            chkStartup.Checked = startup;
            updatingUi = false;

            if (active == available && available > 0)
            {
                header.BackColor = Color.FromArgb(28, 128, 66);
                lblStatus.Text = "This PC is protected  (" + active + " of " + available + " layers on)";
            }
            else if (active > 0)
            {
                header.BackColor = Color.FromArgb(196, 120, 20);
                lblStatus.Text = "Partially protected  (" + active + " of " + available + " layers on)";
            }
            else
            {
                header.BackColor = Color.FromArgb(178, 34, 34);
                lblStatus.Text = "Not protected - click \"Enable all protection\"";
            }
            tray.Text = active == available ? "USB Guard - protected" : "USB Guard - " + active + "/" + available + " layers on";
        }

        void ScanNow()
        {
            RunBackground(() =>
            {
                var drives = UsbDrives.All();
                if (drives.Count == 0)
                {
                    Logger.Write("Manual scan: no USB drives are connected.");
                    UI(() => MessageBox.Show(this, "No USB drives are connected.", "USB Guard", MessageBoxButtons.OK, MessageBoxIcon.Information));
                    return;
                }
                foreach (var d in drives)
                    engine.ProcessDrive(d, true, engine.Settings.GetBool("autovaccinate", true), engine.Settings.GetBool("defender", true), true);
            }, null);
        }

        void VaccinateNow()
        {
            RunBackground(() =>
            {
                var drives = UsbDrives.All();
                if (drives.Count == 0)
                {
                    UI(() => MessageBox.Show(this, "No USB drives are connected.", "USB Guard", MessageBoxButtons.OK, MessageBoxIcon.Information));
                    return;
                }
                foreach (var d in drives)
                {
                    bool ok = Scanner.Vaccinate(d);
                    Logger.Write(ok ? "Drive " + d + " is vaccinated." : "Drive " + d + " could not be vaccinated (write-protected?).");
                }
            }, null);
        }

        static void OpenPath(string path)
        {
            try { Directory.CreateDirectory(path); Process.Start("explorer.exe", "\"" + path + "\""); } catch { }
        }

        static void OpenLog()
        {
            try { if (!File.Exists(Paths.LogFile)) File.WriteAllText(Paths.LogFile, ""); Process.Start("notepad.exe", "\"" + Paths.LogFile + "\""); } catch { }
        }

        void LoadRecentLog()
        {
            try
            {
                if (!File.Exists(Paths.LogFile)) return;
                foreach (var line in File.ReadAllLines(Paths.LogFile, Encoding.UTF8).Reverse().Take(100).Reverse()) AddLogLine(line);
            }
            catch { }
        }

        void AddLogLine(string line)
        {
            lstLog.Items.Add(line);
            while (lstLog.Items.Count > 300) lstLog.Items.RemoveAt(0);
            lstLog.TopIndex = Math.Max(0, lstLog.Items.Count - 1);
        }

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            if (!reallyExit && e.CloseReason == CloseReason.UserClosing)
            {
                e.Cancel = true;
                Hide();
                if (!trayHintShown)
                {
                    trayHintShown = true;
                    tray.ShowBalloonTip(4000, "USB Guard is still running", "USB Guard keeps watching USB drives from the notification area. Right-click its icon to exit.", ToolTipIcon.Info);
                }
                return;
            }
            base.OnFormClosing(e);
        }

        void ExitApp()
        {
            if (MessageBox.Show(this,
                "Exit USB Guard?\n\nThe protection layers stay on, but inserted USB drives will not be cleaned automatically until USB Guard runs again.",
                "USB Guard", MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            reallyExit = true;
            tray.Visible = false;
            tray.Dispose();
            engine.Dispose();
            Application.Exit();
        }
    }

    // ------------------------------------------------------------------ entry point

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            if (args.Length >= 1 && args[0].Equals("/selftest", StringComparison.OrdinalIgnoreCase))
                return SelfTest.Run(args);

            bool created;
            using (var mutex = new Mutex(true, @"Local\USBGuard_SingleInstance", out created))
            using (var showEvent = new EventWaitHandle(false, EventResetMode.AutoReset, @"Local\USBGuard_Show"))
            {
                if (!created) { showEvent.Set(); return 0; }

                Application.EnableVisualStyles();
                Application.SetCompatibleTextRenderingDefault(false);
                Paths.Ensure();
                Application.ThreadException += (s, e) => Logger.Write("Unexpected error: " + e.Exception.Message);
                AppDomain.CurrentDomain.UnhandledException += (s, e) => Logger.Write("Unexpected error: " + e.ExceptionObject);

                bool tray = args.Any(a => a.Equals("/tray", StringComparison.OrdinalIgnoreCase));
                Logger.Write("USB Guard started.");
                using (var engine = new Engine())
                {
                    var form = new MainForm(engine, tray);
                    var listener = new Thread(() =>
                    {
                        while (true) { showEvent.WaitOne(); try { form.BeginInvoke(new Action(form.ShowMain)); } catch { return; } }
                    });
                    listener.IsBackground = true;
                    listener.Start();

                    engine.StartMonitor();
                    // Check drives that were already plugged in before USB Guard started.
                    ThreadPool.QueueUserWorkItem(_ =>
                    {
                        if (!engine.Settings.GetBool("autoclean", true)) return;
                        foreach (var d in UsbDrives.All())
                            engine.ProcessDrive(d, true, engine.Settings.GetBool("autovaccinate", true), false, false);
                    });
                    Application.Run(form);
                }
                return 0;
            }
        }
    }

    // ------------------------------------------------------------------ self test (used during development, not shown to users)

    static class SelfTest
    {
        // /selftest <folder> <label> <dataDir> <reportFile>
        public static int Run(string[] a)
        {
            var sb = new StringBuilder();
            try
            {
                Paths.Data = a[3];
                Paths.Ensure();
                Logger.Logged += line => sb.AppendLine(line);
                var r = Scanner.Clean(a[1], a[2]);
                bool v = Scanner.Vaccinate(a[1]);
                sb.AppendLine("RESULT Quarantined=" + r.Quarantined + " Unhidden=" + r.Unhidden + " Failed=" + r.Failed + " Vaccinated=" + v);

                // Registry backup / restore round trip on a throw-away HKCU key.
                const string key = @"Software\USBGuardSelfTest";
                using (var k = Registry.CurrentUser.CreateSubKey(key)) k.SetValue("Val", 5, RegistryValueKind.DWord);
                var backup = new IniStore(Path.Combine(a[3], "selftest-backup.ini"));
                var s = new RegSetting(RegistryHive.CurrentUser, key, "Val", RegistryValueKind.DWord, 1);
                s.Apply(backup);
                bool applied = s.IsApplied();
                s.Revert(backup);
                object back;
                using (var k = Registry.CurrentUser.OpenSubKey(key)) back = k.GetValue("Val");
                var s2 = new RegSetting(RegistryHive.CurrentUser, key, "New", RegistryValueKind.DWord, 1);
                s2.Apply(backup);
                s2.Revert(backup);
                object gone;
                using (var k = Registry.CurrentUser.OpenSubKey(key)) gone = k.GetValue("New");
                Registry.CurrentUser.DeleteSubKeyTree(key, false);
                sb.AppendLine("REGISTRY applied=" + applied + " restored=" + back + " newValueRemoved=" + (gone == null));
            }
            catch (Exception ex) { sb.AppendLine("ERROR " + ex); }
            File.WriteAllText(a[4], sb.ToString(), Encoding.UTF8);
            return 0;
        }
    }
}
