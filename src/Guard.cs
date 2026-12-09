using System;
using System.Collections.Generic;
using System.IO;
using System.Text.RegularExpressions;

namespace CompLock
{
    // Hardening: everything the site sends (or the app's own state files hold) is checked here before it can
    // name a file, a download, a gameinfo.gi line or a link. The site is trusted for what the mods contain;
    // it is not trusted to say where on disk anything goes.
    static class Guard
    {
        // \z rather than $: in .NET, $ also matches before a trailing newline.
        public static readonly Regex PakName = new Regex("^pak(\\d\\d)_(dir|\\d{3})\\.vpk\\z", RegexOptions.IgnoreCase | RegexOptions.CultureInvariant);
        // A download is a path on the site itself: /dir/.../name.<first 10 hex of the file's SHA-256>[.<part>].z
        static readonly Regex DownloadUrl = new Regex("^(?:/[A-Za-z0-9_-]+)+\\.([0-9a-f]{10})(?:\\.(\\d{1,3}))?\\.z\\z", RegexOptions.CultureInvariant);
        static readonly Regex CvarName = new Regex("^[A-Za-z0-9_.]{1,128}\\z", RegexOptions.CultureInvariant);
        static readonly Regex CvarValue = new Regex("^[^\"\\\\{}\\x00-\\x1f]{0,256}\\z", RegexOptions.CultureInvariant);
        static readonly Regex SearchPath = new Regex("^(?![/\\\\])(?!.*(?:^|[/\\\\])\\.\\.(?:[/\\\\]|\\z))[A-Za-z0-9_*./\\\\-]{1,128}\\z", RegexOptions.CultureInvariant);
        static readonly Regex Sha256Hex = new Regex("^[0-9a-f]{64}\\z", RegexOptions.CultureInvariant);
        static readonly Regex SitePath = new Regex("^/(?![/\\\\])[A-Za-z0-9_./?#=&%+,~-]*\\z", RegexOptions.CultureInvariant);
        public const long MaxPartBytes = 2L * 1024 * 1024 * 1024;

        public static bool IsPakName(string name) { return name != null && PakName.IsMatch(name); }

        // The full path of a pak inside root; throws if the name isn't a pak name or the result would leave root.
        public static string Pak(string root, string name)
        {
            if (!IsPakName(name)) throw new Exception("refused a file name that isn't a pak: " + Show(name));
            string dir = Path.GetFullPath(root).TrimEnd('\\', '/') + "\\";
            string full = Path.GetFullPath(Path.Combine(dir, name));
            if (!full.StartsWith(dir, StringComparison.OrdinalIgnoreCase) || full.IndexOf('\\', dir.Length) >= 0)
                throw new Exception("refused a path outside " + root + ": " + Show(name));
            return full;
        }

        // The prefix of the file's SHA-256 that the download URL carries (every URL has one: CheckPack makes sure).
        public static string HashOf(string url)
        {
            Match m = url != null ? DownloadUrl.Match(url) : Match.Empty;
            if (!m.Success) throw new Exception("refused a download that isn't a path on the site: " + Show(url));
            return m.Groups[1].Value;
        }

        public static bool IsSiteLink(string href) { return href != null && SitePath.IsMatch(href) && href.IndexOf("..", StringComparison.Ordinal) < 0; }

        // The site set with COMPLOCK_SITE must be an https origin with nothing after it.
        public static bool IsHttpsSite(string url)
        {
            Uri u;
            return Uri.TryCreate(url, UriKind.Absolute, out u) && u.Scheme == Uri.UriSchemeHttps && u.AbsolutePath == "/" && u.Query == "" && u.Fragment == "" && u.UserInfo == "";
        }

        // After redirects a response must still come from the site itself.
        public static void SameSite(Uri got)
        {
            Uri site = new Uri(Web.Base + "/");
            if (got == null || got.Scheme != site.Scheme || !string.Equals(got.Host, site.Host, StringComparison.OrdinalIgnoreCase) || got.Port != site.Port)
                throw new Exception("refused a response from " + (got != null ? got.GetLeftPart(UriPartial.Authority) : "nowhere") + ", which isn't " + site.GetLeftPart(UriPartial.Authority));
        }

        public static void CheckPack(JObj d)
        {
            JObj files = d.Obj("files");
            if (files == null) throw new Exception("the pack data has no files");
            foreach (string f in files.Keys)
            {
                JObj file = files.Obj(f);
                if (file == null) throw new Exception("the pack data's " + Show(f) + " isn't an object");
                List<JObj> parts = file.Objs("parts");
                if (parts.Count == 0) throw new Exception("the pack data's " + Show(f) + " has no parts");
                foreach (JObj q in parts) CheckPart(f, q);
            }
            CheckGameinfo(d.Str("gameinfo"));
            foreach (string k in new string[] { "base", "option" })
            {
                List<object> list = d.Arr(k);
                if (list != null) foreach (object o in list) CheckCvars(o as JObj);
            }
        }

        static void CheckPart(string file, JObj q)
        {
            if (q == null) throw new Exception("the pack data's " + Show(file) + " has a part that isn't an object");
            string name = q.Str("name");
            if (!IsPakName(name)) throw new Exception("the pack data names a file that isn't a pak: " + Show(name) + " (in " + Show(file) + ")");
            double size = q.Num("size", -1), csize = q.Num("csize", -1), crc = q.Num("crc", -1);
            if (size <= 0 || size > MaxPartBytes || csize <= 0 || csize > MaxPartBytes || size != Math.Floor(size) || csize != Math.Floor(csize))
                throw new Exception("the pack data gives " + name + " a size this app won't download");
            if (crc < 0 || crc > uint.MaxValue || crc != Math.Floor(crc)) throw new Exception("the pack data gives " + name + " a bad CRC");
            List<string> urls = new List<string>();
            if (q["url"] is string) urls.Add((string)q["url"]);
            else if (q.Arr("url") != null) foreach (object u in q.Arr("url")) urls.Add(u as string);
            if (urls.Count == 0 || urls.Count > 100) throw new Exception("the pack data gives " + name + " no download");
            string hash = null;
            foreach (string u in urls)
            {
                Match m = u != null ? DownloadUrl.Match(u) : Match.Empty;
                if (!m.Success) throw new Exception("the pack data gives " + name + " a download that isn't a path on the site: " + Show(u));
                if (hash != null && m.Groups[1].Value != hash) throw new Exception("the pack data gives " + name + " parts of different files");
                hash = m.Groups[1].Value;
            }
            if (q.Has("sha256"))
            {
                string sha = q.Str("sha256");
                if (sha == null || !Sha256Hex.IsMatch(sha) || !sha.StartsWith(hash, StringComparison.Ordinal))
                    throw new Exception("the pack data gives " + name + " a SHA-256 that doesn't fit its download");
            }
        }

        static void CheckCvars(JObj x)
        {
            if (x == null) return;
            foreach (string k in new string[] { "gameinfo", "gameinfo_off", "gameinfo_else" }) CheckCvarBlock(x[k]);
            JObj fov = x.Obj("fov");
            if (fov != null && fov.Has("cvar") && (fov.Str("cvar") == null || !CvarName.IsMatch(fov.Str("cvar"))))
                throw new Exception("the pack data has a FOV setting this app won't write: " + Show(fov.Str("cvar")));
            List<object> choices = x.Arr("choice");
            if (choices != null) foreach (object c in choices) CheckCvars(c as JObj);
        }

        static void CheckCvarBlock(object block)
        {
            if (block == null) return;
            JObj o = block as JObj;
            if (o == null) throw new Exception("the pack data has gameinfo.gi settings that aren't an object");
            foreach (string k in o.Keys)
            {
                string v = o[k] as string;
                if (!CvarName.IsMatch(k) || v == null || !CvarValue.IsMatch(v)) throw new Exception("the pack data has a gameinfo.gi setting this app won't write: " + Show(k));
            }
        }

        // The game loads content from every folder SearchPaths names: those must stay inside the game folder.
        public static void CheckGameinfo(string text)
        {
            if (string.IsNullOrEmpty(text)) throw new Exception("the pack data has no gameinfo.gi");
            if (text.IndexOf('\0') >= 0) throw new Exception("the pack data's gameinfo.gi has a NUL character");
            MatchCollection blocks = Regex.Matches(text, "^[ \\t]*\"?SearchPaths\"?[ \\t]*(?:\\r?\\n[ \\t]*)?\\{", RegexOptions.Multiline | RegexOptions.IgnoreCase);
            if (blocks.Count == 0) throw new Exception("the pack data's gameinfo.gi has no SearchPaths");
            foreach (Match b in blocks)
            {
                int from = b.Index + b.Length, end = text.IndexOf('}', from);
                if (end < 0) throw new Exception("the pack data's gameinfo.gi has a SearchPaths that doesn't end");
                string body = text.Substring(from, end - from);
                if (body.IndexOf('{') >= 0) throw new Exception("the pack data's gameinfo.gi nests a block in SearchPaths");
                foreach (string raw in body.Split('\n'))
                {
                    string line = raw;
                    int cm = line.IndexOf("//", StringComparison.Ordinal);
                    if (cm >= 0) line = line.Substring(0, cm);
                    string[] tok = line.Split(new char[] { ' ', '\t', '\r' }, StringSplitOptions.RemoveEmptyEntries);
                    if (tok.Length == 0) continue;
                    if (tok.Length != 2) throw new Exception("the pack data's gameinfo.gi has a search path line this app doesn't know: " + Show(line.Trim()));
                    string p = tok[1].Trim('"');
                    if (!SearchPath.IsMatch(p)) throw new Exception("the pack data's gameinfo.gi has a search path outside the game: " + Show(p));
                }
            }
        }

        static string Show(string s)
        {
            if (s == null) return "(none)";
            s = Regex.Replace(s, "[\\x00-\\x1f]", "?");
            return "\"" + (s.Length > 80 ? s.Substring(0, 80) + "..." : s) + "\"";
        }
    }
}
