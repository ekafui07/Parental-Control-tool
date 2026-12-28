using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32;

namespace ContentGuard
{
    /// <summary>
    /// Everything that changes Windows. Each step only writes when something differs from what we
    /// want, and Remove() puts back what was there before.
    /// </summary>
    static class Protection
    {
        public static readonly string[] FilterServers = { "1.1.1.3", "1.0.0.3" };   // Cloudflare for Families
        static readonly string[] PlainServers = { "1.1.1.1", "1.0.0.1" };           // same service, unfiltered

        const string State = @"SOFTWARE\ContentGuard";
        static RegistryKey Lm => Registry.LocalMachine;

        public static void Apply(Config config, bool filterReachable)
        {
            var sites = Sites.Blocked(config.Block, config.Allow);
            ApplyHosts(sites);
            ApplyDns(config, filterReachable);
            ApplyBrowsers(sites);
        }

        public static void Remove()
        {
            var hosts = ReadHosts();
            WriteHosts(hosts, HostsFile.Without(hosts));
            foreach (var id in new[] { FilterRule, AllowRule, DomainRule }) Lm.DeleteSubKeyTree(DnsRules + id, false);
            RefreshDns();
            RemoveBrowsers();
            Lm.DeleteSubKeyTree(State, false);
        }

        // ---- Hosts file ----

        static readonly string HostsPath = Path.Combine(Environment.SystemDirectory, @"drivers\etc\hosts");
        static readonly Encoding Bytes = Encoding.GetEncoding(28591); // keeps every byte as it was

        static string ReadHosts() => File.Exists(HostsPath) ? File.ReadAllText(HostsPath, Bytes) : "";

        static void WriteHosts(string before, string after)
        {
            if (before == after) return;
            if (File.Exists(HostsPath)) File.SetAttributes(HostsPath, FileAttributes.Normal);
            File.WriteAllText(HostsPath, after, Bytes);
            RefreshDns();
        }

        static void ApplyHosts(List<string> sites)
        {
            var hosts = ReadHosts();
            WriteHosts(hosts, HostsFile.With(hosts, sites));
        }

        public static void RemoveLegacyHosts()
        {
            var hosts = ReadHosts();
            WriteHosts(hosts, HostsFile.WithoutLegacy(hosts));
        }

        // ---- DNS: Windows name resolution rules, which apply whatever network the PC joins ----

        const string DnsRules = @"SYSTEM\CurrentControlSet\Services\Dnscache\Parameters\DnsPolicyConfig\";
        const string FilterRule = "{6E1C2B1A-70B5-4C0B-9C55-2D1B7A0C0F01}";
        const string AllowRule = "{6E1C2B1A-70B5-4C0B-9C55-2D1B7A0C0F02}";
        const string DomainRule = "{6E1C2B1A-70B5-4C0B-9C55-2D1B7A0C0F03}";

        static void ApplyDns(Config config, bool filterReachable)
        {
            var changed = SetRule(FilterRule, filterReachable ? new[] { "." } : new string[0], FilterServers);
            changed |= SetRule(AllowRule,
                filterReachable ? config.Allow.SelectMany(s => new[] { s, "." + s }).ToArray() : new string[0],
                PlainServers);

            // A work PC joined to a company domain must keep finding the company's own servers.
            var domain = ReadString(@"SYSTEM\CurrentControlSet\Services\Tcpip\Parameters", "Domain");
            var servers = NetworkDnsServers();
            changed |= SetRule(DomainRule,
                domain.Contains(".") && servers.Length > 0 ? new[] { domain, "." + domain } : new string[0], servers);

            if (changed) RefreshDns();
        }

        static bool SetRule(string id, string[] names, string[] servers)
        {
            using (var existing = Lm.OpenSubKey(DnsRules + id))
            {
                if (names.Length == 0)
                {
                    if (existing == null) return false;
                    Lm.DeleteSubKeyTree(DnsRules + id, false);
                    return true;
                }
                if (existing != null && names.SequenceEqual(existing.GetValue("Name") as string[] ?? new string[0])
                    && string.Join(";", servers).Equals(existing.GetValue("GenericDNSServers"))
                    && 8.Equals(existing.GetValue("ConfigOptions"))) return false;
            }
            using (var key = Lm.CreateSubKey(DnsRules + id))
            {
                key.SetValue("Name", names, RegistryValueKind.MultiString);
                key.SetValue("GenericDNSServers", string.Join(";", servers));
                key.SetValue("ConfigOptions", 8, RegistryValueKind.DWord);
                key.SetValue("Version", 2, RegistryValueKind.DWord);
                key.SetValue("Comment", "Content Guard");
            }
            return true;
        }

        static string[] NetworkDnsServers() => NetworkInterface.GetAllNetworkInterfaces()
            .Where(n => n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback)
            .SelectMany(n => n.GetIPProperties().DnsAddresses)
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork).Select(a => a.ToString()).Distinct().ToArray();

        [DllImport("dnsapi.dll")] static extern bool DnsFlushResolverCache();

        static void RefreshDns()
        {
            Tool.Run("sc.exe", "control dnscache paramchange");
            DnsFlushResolverCache();
        }

        // ---- Browsers: turn off settings that skip the filter, and lock safe search ----

        const string Chrome = @"SOFTWARE\Policies\Google\Chrome", Edge = @"SOFTWARE\Policies\Microsoft\Edge",
                     Brave = @"SOFTWARE\Policies\BraveSoftware\Brave", Firefox = @"SOFTWARE\Policies\Mozilla\Firefox";

        static readonly (string Key, string Name, object Value)[] Settings =
            new[] { Chrome, Edge, Brave }.SelectMany(k => new (string, string, object)[]
            {
                (k, "DnsOverHttpsMode", "off"), (k, "BuiltInDnsClientEnabled", 0), (k, "ForceGoogleSafeSearch", 1),
            })
            .Concat(new (string, string, object)[]
            {
                (Edge, "ForceBingSafeSearch", 2),
                (Firefox + @"\DNSOverHTTPS", "Enabled", 0), (Firefox + @"\DNSOverHTTPS", "Locked", 1),
            }).ToArray();

        // Only Edge can lock Bing's safe search, so other browsers lose Bing's picture and video results.
        static readonly string[] SearchPages = { "bing.com/images", "bing.com/videos" };
        const int MaxListed = 900; // browsers ignore more than 1,000 entries

        static IEnumerable<(string Key, IEnumerable<string> Entries)> Lists(IEnumerable<string> sites)
        {
            var top = sites.Take(MaxListed).ToList();
            yield return (Chrome + @"\URLBlocklist", SearchPages.Concat(top));
            yield return (Brave + @"\URLBlocklist", SearchPages.Concat(top));
            yield return (Edge + @"\URLBlocklist", top);
            yield return (Firefox + @"\WebsiteFilter\Block",
                SearchPages.Select(p => "*://*." + p + "*").Concat(top.Select(s => "*://*." + s + "/*")));
        }

        static void ApplyBrowsers(List<string> sites)
        {
            using (var state = Lm.CreateSubKey(State))
            {
                foreach (var s in Settings)
                    using (var key = Lm.CreateSubKey(s.Key))
                    {
                        var current = key.GetValue(s.Name);
                        var id = s.Key + "|" + s.Name;
                        if (state.GetValue(id) == null)
                            state.SetValue(id, current == null ? "none" : (current is int ? "number:" : "text:") + current);
                        if (!s.Value.Equals(current)) key.SetValue(s.Name, s.Value);
                    }

                foreach (var list in Lists(sites))
                    using (var key = Lm.CreateSubKey(list.Key))
                    {
                        // Entries are numbered. Start after any the owner already had.
                        if (!(state.GetValue(list.Key) is int start))
                            state.SetValue(list.Key, start = key.ValueCount == 0 ? 1 : 9001);
                        var wanted = list.Entries.ToList();
                        for (var i = 0; i < wanted.Count; i++)
                            if (!wanted[i].Equals(key.GetValue((start + i).ToString())))
                                key.SetValue((start + i).ToString(), wanted[i]);
                        DeleteEntries(key, start + wanted.Count, start);
                    }
            }
        }

        static void RemoveBrowsers()
        {
            using (var state = Lm.OpenSubKey(State))
            {
                if (state == null) return;
                foreach (var s in Settings)
                {
                    if (!(state.GetValue(s.Key + "|" + s.Name) is string before)) continue;
                    using (var key = Lm.OpenSubKey(s.Key, true))
                    {
                        if (key == null) continue;
                        if (before.StartsWith("number:")) key.SetValue(s.Name, int.Parse(before.Substring(7)));
                        else if (before.StartsWith("text:")) key.SetValue(s.Name, before.Substring(5));
                        else key.DeleteValue(s.Name, false);
                    }
                    DeleteIfEmpty(s.Key);
                }
                foreach (var list in Lists(new string[0]))
                {
                    if (!(state.GetValue(list.Key) is int start)) continue;
                    using (var key = Lm.OpenSubKey(list.Key, true))
                        if (key != null) DeleteEntries(key, start, start);
                    DeleteIfEmpty(list.Key);
                }
            }
        }

        static void DeleteEntries(RegistryKey key, int from, int start)
        {
            foreach (var name in key.GetValueNames())
                if (int.TryParse(name, out var n) && n >= from && n < start + 1000) key.DeleteValue(name);
        }

        static void DeleteIfEmpty(string path)
        {
            while (path != @"SOFTWARE\Policies")
            {
                using (var key = Lm.OpenSubKey(path))
                    if (key == null || key.ValueCount + key.SubKeyCount > 0) return;
                Lm.DeleteSubKey(path, false);
                path = path.Substring(0, path.LastIndexOf('\\'));
            }
        }

        static string ReadString(string path, string name)
        {
            using (var key = Lm.OpenSubKey(path)) return key?.GetValue(name) as string ?? "";
        }
    }
}
