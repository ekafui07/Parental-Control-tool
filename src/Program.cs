using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.ServiceProcess;
using System.Windows.Forms;

namespace ContentGuard
{
    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            var mode = args.Length > 0 ? args[0] : Installer.RunningInstalled ? "" : "--setup";
            if (mode == "--service")
            {
                ServiceBase.Run(new GuardService());
                return 0;
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            if (mode == "")
            {
                Application.Run(new MainForm());
                return 0;
            }
            if (!Installer.IsAdmin) return RunAsAdmin(string.Join(" ", args));

            try
            {
                switch (mode)
                {
                    case "--setup":
                        Application.Run(new SetupForm());
                        return 0;
                    case "--uninstall":
                        return UninstallWithPrompt();

                    // For IT staff and automated tests. The password is read from a file so it never
                    // appears in the list of running programs.
                    case "--install-silent" when args.Length == 3 && args[2] == "--user-agrees":
                    {
                        var password = File.ReadAllText(args[1]).Trim();
                        if (password.Length < Password.MinLength || !Installer.PasswordOk(password)) return 2;
                        Installer.Install(password);
                        return 0;
                    }
                    case "--uninstall-silent" when args.Length == 2:
                        if (!Installer.PasswordOk(File.ReadAllText(args[1]).Trim())) return 2;
                        Installer.Uninstall();
                        return 0;
                    default:
                        return 1;
                }
            }
            catch (Exception e) when (mode.EndsWith("-silent"))
            {
                File.WriteAllText(args[1] + ".error.txt", e.ToString());
                return 3;
            }
        }

        static int RunAsAdmin(string args)
        {
            try
            {
                Process.Start(new ProcessStartInfo(Assembly.GetExecutingAssembly().Location, args) { Verb = "runas" });
                return 0;
            }
            catch (Win32Exception) { return 1; } // they chose No
        }

        static int UninstallWithPrompt()
        {
            while (true)
            {
                var password = PasswordPrompt.Ask(null, "Enter the password to remove Content Guard:");
                if (password == null) return 1;
                if (Installer.PasswordOk(password)) break;
                Ui.Warn(null, "That password is not right.");
            }
            try { Installer.Uninstall(); }
            catch (Exception e)
            {
                Ui.Warn(null, "Content Guard could not be fully removed.\n\n" + e.Message);
                return 3;
            }
            MessageBox.Show("Content Guard has been removed and your previous settings are back.", "Content Guard");
            return 0;
        }
    }
}
