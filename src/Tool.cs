using System.Diagnostics;

namespace ContentGuard
{
    static class Tool
    {
        /// <summary>Runs a built-in Windows command without showing a window.</summary>
        public static int Run(string exe, string args)
        {
            using (var p = Process.Start(new ProcessStartInfo(exe, args) { UseShellExecute = false, CreateNoWindow = true }))
            {
                p.WaitForExit();
                return p.ExitCode;
            }
        }
    }
}
