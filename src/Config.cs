using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Principal;

namespace ContentGuard
{
    /// <summary>Settings, in a folder only Windows and administrators can open.</summary>
    public sealed class Config
    {
        public static readonly string Folder = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "ContentGuard");
        static readonly string FilePath = Path.Combine(Folder, "settings.txt");

        public string PasswordHash = "";
        public readonly SortedSet<string> Block = new SortedSet<string>(StringComparer.Ordinal);
        public readonly SortedSet<string> Allow = new SortedSet<string>(StringComparer.Ordinal);

        public static bool Exists => File.Exists(FilePath);

        public static Config Load()
        {
            var c = new Config();
            foreach (var line in File.ReadAllLines(FilePath))
            {
                var i = line.IndexOf('=');
                if (i < 0) continue;
                var value = line.Substring(i + 1);
                switch (line.Substring(0, i))
                {
                    case "password": c.PasswordHash = value; break;
                    case "block": c.Block.Add(value); break;
                    case "allow": c.Allow.Add(value); break;
                }
            }
            return c;
        }

        public void Save()
        {
            Secure();
            var lines = new[] { "password=" + PasswordHash }
                .Concat(Block.Select(s => "block=" + s)).Concat(Allow.Select(s => "allow=" + s));
            var temp = FilePath + ".new";
            File.WriteAllLines(temp, lines);
            if (File.Exists(FilePath)) File.Replace(temp, FilePath, null);
            else File.Move(temp, FilePath);
        }

        static void Secure()
        {
            var admins = new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null);
            var system = new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null);
            var acl = new DirectorySecurity();
            acl.SetAccessRuleProtection(true, false);
            acl.SetOwner(admins);
            foreach (var who in new[] { admins, system })
                acl.AddAccessRule(new FileSystemAccessRule(who, FileSystemRights.FullControl,
                    InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                    PropagationFlags.None, AccessControlType.Allow));
            Directory.CreateDirectory(Folder);
            Directory.SetAccessControl(Folder, acl);
        }
    }
}
