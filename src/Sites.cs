using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Text.RegularExpressions;

namespace ContentGuard
{
    /// <summary>Site names: tidying what people type, and the built-in list.</summary>
    public static class Sites
    {
        // The online family filter does the broad work. This list is a second layer that
        // still applies if that filter cannot be reached.
        public static readonly string[] BuiltIn =
        {
            "pornhub.com", "xvideos.com", "xnxx.com", "redtube.com", "youporn.com", "tube8.com",
            "spankbang.com", "xhamster.com", "beeg.com", "txxx.com", "hqporner.com", "porntrex.com",
            "eporner.com", "tnaflix.com", "brazzers.com", "bangbros.com", "playboy.com",
            "chaturbate.com", "livejasmin.com", "stripchat.com", "cam4.com", "bongacams.com",
            "myfreecams.com", "streamate.com", "camsoda.com", "onlyfans.com", "fansly.com",
            "rule34.xxx", "gelbooru.com", "danbooru.donmai.us", "e621.net", "nhentai.net",
            "literotica.com", "motherless.com", "ashleymadison.com"
        };

        static readonly Regex Valid = new Regex(
            @"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]$");

        /// <summary>Turns "https://www.Example.com/page" into "example.com". Null if it is not a site.</summary>
        public static string Normalize(string input)
        {
            var s = (input ?? "").Trim().ToLowerInvariant();
            var scheme = s.IndexOf("://", StringComparison.Ordinal);
            if (scheme >= 0) s = s.Substring(scheme + 3);
            s = s.Split('/', '?', '#')[0];
            s = s.Substring(s.LastIndexOf('@') + 1).Split(':')[0].Trim('.');
            if (s.StartsWith("www.", StringComparison.Ordinal)) s = s.Substring(4);
            try { s = new IdnMapping().GetAscii(s); }
            catch (ArgumentException) { return null; }
            return Valid.IsMatch(s) ? s : null;
        }

        static bool Covers(string parent, string site)
            => site == parent || site.EndsWith("." + parent, StringComparison.Ordinal);

        /// <summary>Everything to block by name, leaving out anything explicitly allowed.</summary>
        public static List<string> Blocked(IEnumerable<string> added, IEnumerable<string> allowed)
        {
            var allow = allowed.ToList();
            return BuiltIn.Concat(added).Distinct()
                .Where(s => !allow.Any(a => Covers(a, s)))
                .OrderBy(s => s, StringComparer.Ordinal).ToList();
        }
    }
}
