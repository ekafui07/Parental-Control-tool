using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using Microsoft.Win32;

namespace ContentGuard
{
    /// <summary>The setup file and the installed app are the same program; this copies it into place.</summary>
    static class Installer
    {
        static readonly string Folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "Content Guard");
        public static readonly string InstalledExe = Path.Combine(Folder, "ContentGuard.exe");
        const string UninstallKey = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\ContentGuard";

        static string ThisExe => Assembly.GetExecutingAssembly().Location;
        public static bool RunningInstalled => ThisExe.Equals(InstalledExe, StringComparison.OrdinalIgnoreCase);
        public static bool IsAdmin
            => new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);

        static string[] Shortcuts => new[] { Environment.SpecialFolder.CommonPrograms, Environment.SpecialFolder.CommonDesktopDirectory }
            .Select(f => Path.Combine(Environment.GetFolderPath(f), "Content Guard.lnk")).ToArray();

        public static void Install(string password)
        {
            if (!Config.Exists) new Config { PasswordHash = Password.Hash(password) }.Save();

            RemoveService("ParentalControlService"); // the old version of this tool
            Protection.RemoveLegacyHosts();

            RemoveService(GuardService.Id);
            CloseWindows();
            Directory.CreateDirectory(Folder);
            File.Copy(ThisExe, InstalledExe, true);

            Sc($"create {GuardService.Id} binPath= \"\\\"{InstalledExe}\\\" --service\" start= auto DisplayName= \"Content Guard\"");
            Sc($"description {GuardService.Id} \"Blocks adult websites on this PC.\"");
            Sc($"failure {GuardService.Id} reset= 86400 actions= restart/5000/restart/5000/restart/30000");

            using (var key = Registry.LocalMachine.CreateSubKey(UninstallKey))
            {
                key.SetValue("DisplayName", "Content Guard");
                key.SetValue("DisplayVersion", Assembly.GetExecutingAssembly().GetName().Version.ToString(3));
                key.SetValue("Publisher", "Content Guard");
                key.SetValue("DisplayIcon", InstalledExe);
                key.SetValue("InstallLocation", Folder);
                key.SetValue("UninstallString", $"\"{InstalledExe}\" --uninstall");
                key.SetValue("NoModify", 1);
                key.SetValue("NoRepair", 1);
                key.SetValue("EstimatedSize", (int)(new FileInfo(InstalledExe).Length / 1024));
            }
            foreach (var path in Shortcuts) CreateShortcut(path);

            using (var service = new ServiceController(GuardService.Id))
            {
                service.Start();
                service.WaitForStatus(ServiceControllerStatus.Running, TimeSpan.FromSeconds(30));
            }
        }

        public static bool PasswordOk(string password)
            => !Config.Exists || Password.Verify(password, Config.Load().PasswordHash);

        public static void Uninstall()
        {
            RemoveService(GuardService.Id);
            CloseWindows();
            Protection.Remove();
            foreach (var path in Shortcuts) File.Delete(path);
            Registry.LocalMachine.DeleteSubKeyTree(UninstallKey, false);
            if (Directory.Exists(Config.Folder)) Directory.Delete(Config.Folder, true);
            // A running program cannot delete itself, so leave that to a command that waits a moment.
            Process.Start(new ProcessStartInfo("cmd.exe", $"/c ping -n 4 127.0.0.1 >nul & rmdir /s /q \"{Folder}\"")
            { UseShellExecute = false, CreateNoWindow = true, WorkingDirectory = Path.GetTempPath() });
        }

        static void Sc(string args)
        {
            var code = Tool.Run("sc.exe", args);
            if (code != 0) throw new InvalidOperationException("Windows could not set up the background service (code " + code + ").");
        }

        static void RemoveService(string name)
        {
            if (!ServiceController.GetServices().Any(s => s.ServiceName == name)) return;
            using (var service = new ServiceController(name))
                if (service.Status != ServiceControllerStatus.Stopped)
                {
                    if (service.CanStop) service.Stop();
                    service.WaitForStatus(ServiceControllerStatus.Stopped, TimeSpan.FromSeconds(30));
                }
            Sc("delete " + name);
            for (var i = 0; i < 50 && ServiceController.GetServices().Any(s => s.ServiceName == name); i++) Thread.Sleep(200);
        }

        /// <summary>Closes other open copies of the installed app so its file can be replaced or removed.</summary>
        static void CloseWindows()
        {
            var me = Process.GetCurrentProcess().Id;
            foreach (var p in Process.GetProcessesByName("ContentGuard").Where(p => p.Id != me))
                try
                {
                    if (!InstalledExe.Equals(p.MainModule.FileName, StringComparison.OrdinalIgnoreCase)) continue;
                    p.Kill();
                    p.WaitForExit(5000);
                }
                catch (Exception e) when (e is InvalidOperationException || e is System.ComponentModel.Win32Exception) { }
        }

        static void CreateShortcut(string path)
        {
            var type = Type.GetTypeFromProgID("WScript.Shell");
            var shell = Activator.CreateInstance(type);
            var link = type.InvokeMember("CreateShortcut", BindingFlags.InvokeMethod, null, shell, new object[] { path });
            link.GetType().InvokeMember("TargetPath", BindingFlags.SetProperty, null, link, new object[] { InstalledExe });
            link.GetType().InvokeMember("Save", BindingFlags.InvokeMethod, null, link, null);
        }
    }
}
