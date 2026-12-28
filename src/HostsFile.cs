using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;

namespace ContentGuard
{
    /// <summary>Adds and removes our own section of the Windows hosts file, leaving the rest untouched.</summary>
    public static class HostsFile
    {
        const string Begin = "# BEGIN Content Guard", End = "# END Content Guard";

        // The closing marker is optional so a half-deleted section is still cleaned up.
        static readonly Regex Section = new Regex(
            "\r\n" + Begin + "\r?\n(?:(?:0\\.0\\.0\\.0|::) [^\r\n]*\r?\n?)*(?:" + End + "(?:\r?\n)?)?");

        public static string Without(string hosts) => Section.Replace(hosts, "");

        public static string With(string hosts, IEnumerable<string> sites)
        {
            var sb = new StringBuilder(Without(hosts));
            sb.Append("\r\n" + Begin + "\r\n");
            foreach (var name in sites.SelectMany(s => new[] { s, "www." + s, "m." + s }))
                sb.Append("0.0.0.0 " + name + "\r\n:: " + name + "\r\n");
            return sb.Append(End + "\r\n").ToString();
        }

        /// <summary>Drops lines left by the old Parental Control version of this tool.</summary>
        public static string WithoutLegacy(string hosts)
            => Regex.Replace(hosts, @"^[^\r\n]*# PARENTAL-CONTROL[^\r\n]*(\r?\n|$)", "", RegexOptions.Multiline);
    }
}
