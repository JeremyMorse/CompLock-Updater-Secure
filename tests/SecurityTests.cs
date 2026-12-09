// Offline security tests for the hardening in src/Guard.cs. Compiled together with the app's sources by tests/security.ps1
// (csc /main:CompLock.SecurityTests), so they call the real parser and installer. Everything happens in a temporary folder:
// a made-up game folder, a made-up Steam folder, and a tiny local web server that plays the part of the site (and of an
// attacker who has taken it over). Nothing touches the real game, Steam or the network.
using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Compression;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;

namespace CompLock
{
    static class SecurityTests
    {
        static int fails, passes;
        static string work;

        static void Check(string what, bool ok)
        {
            if (ok) { passes++; Console.WriteLine("  ok    " + what); }
            else { fails++; Console.WriteLine("  FAIL  " + what); }
        }

        static void Throws(string what, Action a, string mention = null)
        {
            try { a(); Check(what + " (no error)", false); }
            catch (Exception e)
            {
                bool ok = mention == null || e.Message.IndexOf(mention, StringComparison.OrdinalIgnoreCase) >= 0;
                Check(what + (ok ? "" : " (wrong error: " + e.Message + ")"), ok);
            }
        }

        static void Fine(string what, Action a)
        {
            try { a(); Check(what, true); }
            catch (Exception e) { Check(what + " (" + e.Message + ")", false); }
        }

        static int Main(string[] args)
        {
            work = Path.Combine(Path.GetTempPath(), "complock-sectest-" + Guid.NewGuid().ToString("N").Substring(0, 8));
            Directory.CreateDirectory(work);
            Environment.SetEnvironmentVariable("COMPLOCK_HOME", Path.Combine(work, "home"));
            Environment.SetEnvironmentVariable("COMPLOCK_STEAM", Path.Combine(work, "steam"));
            Environment.SetEnvironmentVariable("COMPLOCK_GRIMOIRE", Path.Combine(work, "grimoire"));
            Environment.SetEnvironmentVariable("COMPLOCK_SITE", null);
            Directory.CreateDirectory(Path.Combine(work, "steam"));
            try
            {
                Paths();
                PackData();
                Gameinfo();
                Links();
                StateFile();
                using (Site site = new Site()) { Installs(site); }
            }
            catch (Exception e) { Check("the tests themselves ran (" + e + ")", false); }
            finally { try { Directory.Delete(work, true); } catch { } }
            Console.WriteLine();
            Console.WriteLine(passes + " passed, " + fails + " failed");
            return fails == 0 ? 0 : 1;
        }

        // ---------- a fixture pack shaped like the site's

        sealed class Pak
        {
            public byte[] Raw, Z;
            public string Sha;
            public uint Crc;
            public Pak(byte[] raw)
            {
                Raw = raw;
                using (MemoryStream m = new MemoryStream())
                {
                    using (DeflateStream d = new DeflateStream(m, CompressionMode.Compress, true)) d.Write(raw, 0, raw.Length);
                    Z = m.ToArray();
                }
                using (SHA256 s = SHA256.Create()) Sha = BitConverter.ToString(s.ComputeHash(raw)).Replace("-", "").ToLowerInvariant();
                Crc = Crc32.Of(raw);
            }
            public string Url { get { return "/dl/pack/a." + Sha.Substring(0, 10) + ".z"; } }
        }

        static byte[] Content(int seed)
        {
            byte[] b = new byte[64 * 1024];
            Random r = new Random(seed);
            for (int i = 0; i < b.Length; i++) b[i] = (byte)(i % 7 == 0 ? r.Next(256) : 'A' + i % 26);
            byte[] magic = { 0x34, 0x12, 0xAA, 0x55 };
            Array.Copy(magic, b, 4);
            return b;
        }

        const string GoodGameinfo =
            "\"GameInfo\"\n{\n\tgame \"citadel\"\n\tFileSystem\n\t{\n\t\tSearchPaths\n\t\t{\n\t\t\tGame_UILanguage\t\tcitadel_*LANGUAGE*\n" +
            "\t\t\tGame_LowViolence\tcitadel_lv\n\t\t\tMod\t\t\t\tcitadel\n\t\t\tWrite\t\t\t\tcitadel\n\t\t\tGame\t\t\t\tcitadel/addons\n" +
            "\t\t\tGame\t\t\t\tcitadel\n\t\t\tGame\t\t\t\tcore\n\t\t}\n\t}\n\tConVars\n\t{\n\t\t\"rate\" \"1000000\"\n\t}\n}\n";

        static JObj PackJson(Pak p)
        {
            JObj part = new JObj();
            part["name"] = "pak01_dir.vpk"; part["size"] = (double)p.Raw.Length; part["csize"] = (double)p.Z.Length;
            part["crc"] = (double)p.Crc; part["url"] = p.Url;
            JObj file = new JObj();
            file["title"] = "Fixture mod"; file["num"] = 1.0; file["parts"] = new List<object> { part };
            JObj files = new JObj(); files["a.vpk"] = file;
            JObj cv = new JObj(); cv["citadel_fixture_cvar"] = "1";
            JObj core = new JObj(); core["id"] = "core"; core["pak"] = "a.vpk"; core["gameinfo"] = cv;
            JObj d = new JObj();
            d["game"] = "citadel"; d["base"] = new List<object> { core }; d["group"] = new List<object>(); d["option"] = new List<object>();
            d["files"] = files; d["gameinfo"] = GoodGameinfo;
            return d;
        }

        static JObj PartOf(JObj d) { return (JObj)d.Obj("files").Obj("a.vpk").Arr("parts")[0]; }
        static JObj Copy(JObj d) { return (JObj)Json.Parse(Json.Write(d)); }

        static void Poisoned(string what, Pak p, Action<JObj> spoil, string mention = null)
        {
            JObj d = PackJson(p);
            spoil(d);
            Throws("refused: " + what, delegate { new Pack(Copy(d)); }, mention);
        }

        // ---------- 1. names and paths

        static void Paths()
        {
            Console.WriteLine("file names and paths");
            string addons = Path.Combine(work, "paths", "addons");
            Directory.CreateDirectory(addons);
            Check("pak01_dir.vpk lands inside addons", Guard.Pak(addons, "pak01_dir.vpk") == Path.Combine(Path.GetFullPath(addons), "pak01_dir.vpk"));
            Check("pak07_003.vpk is a pak name", Guard.IsPakName("pak07_003.vpk"));
            string[] bad = { "..\\pak01_dir.vpk", "../pak01_dir.vpk", "..\\..\\..\\Windows\\evil.dll", "C:\\Windows\\pak01_dir.vpk", "C:pak01_dir.vpk",
                "\\\\server\\share\\pak01_dir.vpk", "sub\\pak01_dir.vpk", "pak01_dir.vpk\\..\\..\\x", "pak01_dir.vpk\n", "pak01_dir.vpk.", "pak01_dir.vpk ",
                "pak01_dir.vpk:stream", "pak1_dir.vpk", "pak01_dir.exe", "pak01_dir.vpk.exe", "", null, "%APPDATA%\\pak01_dir.vpk" };
            foreach (string n in bad) Throws("refused name " + Show(n), delegate { Guard.Pak(addons, n); });
        }

        // ---------- 2. pack data from the site

        static void PackData()
        {
            Console.WriteLine("pack data");
            Pak p = new Pak(Content(1));
            Fine("a pack shaped like the site's is accepted", delegate { new Pack(PackJson(p)); });
            Fine("multi-part downloads with one hash are accepted", delegate
            {
                JObj d = PackJson(p); string h = p.Sha.Substring(0, 10);
                PartOf(d)["url"] = new List<object> { "/dl/pack/a." + h + ".0.z", "/dl/pack/a." + h + ".1.z" };
                new Pack(d);
            });
            Fine("a full SHA-256 that fits the URL is accepted", delegate { JObj d = PackJson(p); PartOf(d)["sha256"] = p.Sha; new Pack(d); });

            foreach (string n in new string[] { "..\\..\\..\\..\\Users\\Public\\evil.exe", "C:\\ProgramData\\Microsoft\\Windows\\Start Menu\\Programs\\StartUp\\evil.exe",
                "..\\gameinfo.gi", "pak01_dir.vpk\\..\\..\\..\\bin\\win64\\tier0.dll", "pak01_dir.vpk\n", "evil.dll" })
                Poisoned("part name " + Show(n), p, delegate (JObj d) { PartOf(d)["name"] = n; }, "isn't a pak");

            string hh = p.Sha.Substring(0, 10);
            foreach (string u in new string[] { "https://evil.example/a." + hh + ".z", "//evil.example/a." + hh + ".z", "/dl/../../a." + hh + ".z",
                "/dl/pack/a.z", "/dl/pack/a." + hh.ToUpperInvariant() + ".z", "\\dl\\pack\\a." + hh + ".z", "/dl/pack/a@evil." + hh + ".z",
                "/dl/pack/a." + hh + ".z?x=1", "@evil.example/a." + hh + ".z", "dl/pack/a." + hh + ".z", "" })
                Poisoned("download URL " + Show(u), p, delegate (JObj d) { PartOf(d)["url"] = u; }, "path on the site");
            Poisoned("parts of one download with different hashes", p, delegate (JObj d)
                { PartOf(d)["url"] = new List<object> { "/dl/pack/a." + hh + ".0.z", "/dl/pack/a.0123456789.1.z" }; }, "different files");
            Poisoned("no download at all", p, delegate (JObj d) { PartOf(d).Remove("url"); }, "no download");
            foreach (double s in new double[] { 0, -5, 3e9, 10.5 })
                Poisoned("size " + s, p, delegate (JObj d) { PartOf(d)["size"] = s; }, "size");
            Poisoned("compressed size 0", p, delegate (JObj d) { PartOf(d)["csize"] = 0.0; }, "size");
            Poisoned("CRC out of range", p, delegate (JObj d) { PartOf(d)["crc"] = 5e9; }, "CRC");
            Poisoned("a SHA-256 that doesn't fit the URL", p, delegate (JObj d) { PartOf(d)["sha256"] = new string('0', 64); }, "SHA-256");
            Poisoned("a SHA-256 that isn't hex", p, delegate (JObj d) { PartOf(d)["sha256"] = "zz"; }, "SHA-256");
            Poisoned("a file with no parts", p, delegate (JObj d) { d.Obj("files").Obj("a.vpk")["parts"] = new List<object>(); }, "no parts");
        }

        // ---------- 3. what goes into gameinfo.gi

        static void Gameinfo()
        {
            Console.WriteLine("gameinfo.gi");
            Pak p = new Pak(Content(1));
            Poisoned("a cvar value that breaks out of its quotes", p, delegate (JObj d)
                { JObj cv = new JObj(); cv["x"] = "1\"\n\t}\n\tSearchPaths\n\t{\n\t\tGame C:/evil\n"; ((JObj)d.Arr("base")[0])["gameinfo"] = cv; }, "setting");
            Poisoned("a cvar name with a quote", p, delegate (JObj d)
                { JObj cv = new JObj(); cv["x\" \"y"] = "1"; ((JObj)d.Arr("base")[0])["gameinfo"] = cv; }, "setting");
            Poisoned("a cvar value that isn't text", p, delegate (JObj d)
                { JObj cv = new JObj(); cv["x"] = 5.0; ((JObj)d.Arr("base")[0])["gameinfo"] = cv; }, "setting");
            Poisoned("a bad cvar in an option's choice", p, delegate (JObj d)
            {
                JObj cv = new JObj(); cv["x"] = "{"; JObj ch = new JObj(); ch["id"] = "c"; ch["gameinfo"] = cv;
                JObj o = new JObj(); o["id"] = "opt"; o["choice"] = new List<object> { ch }; d["option"] = new List<object> { o };
            }, "setting");
            Poisoned("a FOV cvar with a newline", p, delegate (JObj d)
                { JObj f = new JObj(); f["cvar"] = "fov\nx"; f["from"] = 1.0; f["to"] = 2.0; f["by"] = 0.5; ((JObj)d.Arr("base")[0])["fov"] = f; }, "FOV");

            foreach (string path in new string[] { "C:/Users/Public/evil", "C:\\evil", "/evil", "\\\\server\\share", "../../evil", "citadel/../../../evil",
                "citadel\\..\\..\\evil", "..", "citadel/|all_source_engine_paths|" })
                Poisoned("search path " + Show(path), p, delegate (JObj d) { d["gameinfo"] = GoodGameinfo.Replace("citadel/addons", path); }, "search path");
            Poisoned("a second SearchPaths block with a path outside the game", p, delegate (JObj d)
                { d["gameinfo"] = GoodGameinfo.Replace("\tConVars", "\tMore\n\t{\n\t\tSearchPaths\n\t\t{\n\t\t\tGame\tD:/x\n\t\t}\n\t}\n\tConVars"); }, "search path");
            Poisoned("a block nested in SearchPaths", p, delegate (JObj d)
                { d["gameinfo"] = GoodGameinfo.Replace("\t\t\tGame\t\t\t\tcore\n", "\t\t\tGame\n\t\t\t{\n\t\t\t\tx y\n"); }, "nests");
            Poisoned("a gameinfo.gi with no SearchPaths", p, delegate (JObj d) { d["gameinfo"] = "\"GameInfo\"\n{\n\tConVars\n\t{\n\t}\n}\n"; }, "SearchPaths");
            Fine("the site's own search paths are accepted (language, low violence, Mod/Write citadel, addons, core)", delegate { Guard.CheckGameinfo(GoodGameinfo); });
        }

        // ---------- 4. links and the site setting

        static void Links()
        {
            Console.WriteLine("links and the site");
            Check("a link on the site is allowed", Guard.IsSiteLink("/docs/changelog#hud"));
            foreach (string h in new string[] { "//evil.example/", "@evil.example/", "javascript:alert(1)", "/..\\..\\x", "/x/../../y", "file:///C:/x", "\\\\evil\\x", "/a b", null })
                Check("a link is refused: " + Show(h), !Guard.IsSiteLink(h));
            Check("https://deadlockconfig.com is a site", Guard.IsHttpsSite("https://deadlockconfig.com/"));
            foreach (string s in new string[] { "http://deadlockconfig.com/", "https://x@evil.example/", "file:///C:/", "https://deadlockconfig.com/sub/", "ftp://x/" })
                Check("not a site the app will use: " + s, !Guard.IsHttpsSite(s));
            string was = Web.Base;
            Environment.SetEnvironmentVariable("COMPLOCK_SITE", "http://evil.example");
            Throws("COMPLOCK_SITE over plain http is refused", delegate { Web.Init(); }, "https");
            Environment.SetEnvironmentVariable("COMPLOCK_SITE", null);
            Web.Base = was;
        }

        // ---------- 5. the app's own state files

        static string Game(string name, out string addons)
        {
            string game = Path.Combine(work, name);
            string cit = Path.Combine(game, "game", "citadel");
            addons = Path.Combine(cit, "addons");
            Directory.CreateDirectory(addons);
            File.WriteAllText(Path.Combine(cit, "gameinfo.gi"), GoodGameinfo.Replace("\t\t\tGame\t\t\t\tcitadel/addons\n", ""));
            return cit;
        }

        static void StateFile()
        {
            Console.WriteLine("complock.json and mods.txt");
            string addons, cit = Game("state", out addons);
            string victim = Path.Combine(work, "victim.txt"), victim2 = Path.Combine(cit, "victim2.txt");
            File.WriteAllText(victim, "keep me"); File.WriteAllText(victim2, "keep me too");
            File.WriteAllText(Path.Combine(addons, "pak01_dir.vpk"), "old pak");
            string entry = "{\"src\":\"a.vpk\",\"size\":7,\"crc\":0,\"mtime\":0}";
            File.WriteAllText(Path.Combine(addons, "complock.json"), "{\"app\":3,\"pack\":\"\",\"files\":{" +
                "\"..\\\\..\\\\..\\\\victim.txt\":" + entry + ",\"..\\\\victim2.txt\":" + entry + ",\"" + victim.Replace("\\", "\\\\") + "\":" + entry +
                ",\"pak01_dir.vpk\":" + entry + "}}");
            State st = State.Load(addons);
            Check("poisoned entries are dropped from complock.json, the pak stays", st.Files.Count == 1 && st.Files.Has("pak01_dir.vpk"));
            File.WriteAllText(Path.Combine(addons, "mods.txt"), "CompLock pack\r\n\r\npak01_dir.vpk + ..\\..\\..\\victim.txt  Fixture\r\n..\\victim2.txt  x\r\n");
            bool restored = false;
            Fine("Remove runs over the poisoned files", delegate { Installer.Remove(new Pack(PackJson(new Pak(Content(1)))), cit, out restored); });
            Check("Remove left the files outside addons alone", File.Exists(victim) && File.Exists(victim2));
            Check("Remove still took the pack's own pak away", !File.Exists(Path.Combine(addons, "pak01_dir.vpk")));
        }

        // ---------- 6. installs from a local stand-in for the site

        sealed class Site : IDisposable
        {
            readonly TcpListener l = new TcpListener(IPAddress.Loopback, 0);
            readonly Thread t;
            volatile bool stop;
            public readonly Dictionary<string, Func<byte[]>> Pages = new Dictionary<string, Func<byte[]>>();
            public int Port { get { return ((IPEndPoint)l.LocalEndpoint).Port; } }
            public Site()
            {
                l.Start();
                t = new Thread(Serve) { IsBackground = true };
                t.Start();
            }
            void Serve()
            {
                while (!stop)
                {
                    TcpClient c;
                    try { c = l.AcceptTcpClient(); } catch { return; }
                    ThreadPool.QueueUserWorkItem(delegate { try { Answer(c); } catch { } finally { c.Close(); } });
                }
            }
            void Answer(TcpClient c)
            {
                NetworkStream s = c.GetStream();
                StreamReader r = new StreamReader(s, Encoding.ASCII);
                string first = r.ReadLine();
                string line;
                while (!string.IsNullOrEmpty(line = r.ReadLine())) { }
                string path = first != null && first.Split(' ').Length > 1 ? first.Split(' ')[1] : "/";
                Func<byte[]> page;
                byte[] body = null;
                string head;
                lock (Pages) Pages.TryGetValue(path, out page);
                if (page == null) head = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                else
                {
                    body = page();
                    string text = body != null && body.Length > 9 && Encoding.ASCII.GetString(body, 0, 9) == "REDIRECT " ? Encoding.ASCII.GetString(body) : null;
                    if (text != null) { head = "HTTP/1.1 302 Found\r\nLocation: " + text.Substring(9) + "\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"; body = null; }
                    else head = "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: " + body.Length + "\r\nConnection: close\r\n\r\n";
                }
                byte[] h = Encoding.ASCII.GetBytes(head);
                s.Write(h, 0, h.Length);
                if (body != null) s.Write(body, 0, body.Length);
                s.Flush();
            }
            public void Serve(string path, byte[] body) { lock (Pages) Pages[path] = delegate { return body; }; }
            public void Page(JObj d)
            {
                Serve("/", Encoding.UTF8.GetBytes("<!doctype html><script id=\"pack-data\" type=\"application/json\">" + Json.Write(d) + "</script>"));
            }
            public void Dispose() { stop = true; try { l.Stop(); } catch { } }
        }

        static Installer.Result Install(string cit)
        {
            bool live; string err;
            JObj data = Web.Load(10000, out live, out err);
            if (data == null) throw new Exception("no pack data: " + err);
            Pack pack = new Pack(data);
            Check c = Installer.Look(pack, cit);
            return Installer.Install(pack, c, Plan.Full(c), null);
        }

        static void Installs(Site site)
        {
            Console.WriteLine("installs from a stand-in site");
            Web.Base = "http://127.0.0.1:" + site.Port;
            Pak good = new Pak(Content(1));
            string addons, cit = Game("install", out addons);
            string pak = Path.Combine(addons, "pak01_dir.vpk"), gi = Path.Combine(cit, "gameinfo.gi");

            site.Page(PackJson(good)); site.Serve(good.Url, good.Z);
            Fine("a good pack installs", delegate { Install(cit); });
            Check("the pak has the right bytes", File.Exists(pak) && Same(File.ReadAllBytes(pak), good.Raw));
            Check("gameinfo.gi has the addons path and the pack's cvar", File.ReadAllText(gi).Contains("citadel/addons") && File.ReadAllText(gi).Contains("citadel_fixture_cvar"));

            // from here on the site has been taken over; the installed pak must survive every attempt
            Pak other = new Pak(Content(2));
            JObj d;

            d = PackJson(other); site.Page(d); site.Serve(other.Url, Tamper(other.Z));
            Throws("a download that was changed on the way is refused", delegate { Install(cit); }, "nothing replaced");
            Check("  and the installed pak is untouched", Same(File.ReadAllBytes(pak), good.Raw));

            // size, CRC and compressed size all match what is served, but the URL carries the SHA-256 of other content
            d = PackJson(other); PartOf(d)["url"] = good.Url.Replace("/a.", "/b."); site.Page(d); site.Serve(good.Url.Replace("/a.", "/b."), other.Z);
            Throws("a download whose SHA-256 doesn't match its URL is refused, even with size and CRC right", delegate { Install(cit); }, "nothing replaced");
            Check("  and the installed pak is untouched", Same(File.ReadAllBytes(pak), good.Raw));

            d = PackJson(other); PartOf(d)["sha256"] = other.Sha.Substring(0, 10) + new string('0', 54); site.Page(d); site.Serve(other.Url, other.Z);
            Throws("a download that doesn't match the full SHA-256 given is refused", delegate { Install(cit); }, "nothing replaced");

            byte[] endless = new byte[other.Z.Length + 4 * 1024 * 1024];
            Array.Copy(other.Z, endless, other.Z.Length);
            d = PackJson(other); site.Page(d); site.Serve(other.Url, endless);
            Throws("a download longer than the site says is cut off", delegate { Install(cit); }, "larger than");
            Check("  and the installed pak is untouched, the download folder gone", Same(File.ReadAllBytes(pak), good.Raw) && !Directory.Exists(Path.Combine(addons, ".complock-tmp")));

            d = PackJson(other); site.Page(d); site.Serve(other.Url, Encoding.ASCII.GetBytes("REDIRECT http://localhost:" + site.Port + "/x." + other.Sha.Substring(0, 10) + ".z"));
            site.Serve("/x." + other.Sha.Substring(0, 10) + ".z", other.Z);
            Throws("a download redirected to another host is refused", delegate { Install(cit); }, "refused a response");

            File.Delete(Path.Combine(work, "home", "pack-data.json"));
            site.Serve("/", Encoding.ASCII.GetBytes("REDIRECT http://localhost:" + site.Port + "/elsewhere"));
            site.Serve("/elsewhere", Encoding.UTF8.GetBytes("<script id=\"pack-data\" type=\"application/json\">" + Json.Write(PackJson(other)) + "</script>"));
            bool live; string err;
            JObj got = Web.Load(10000, out live, out err);
            Check("pack data from a redirect to another host is refused", got == null && !live && err != null && err.Contains("refused a response"));

            string outside = Path.Combine(work, "planted.exe");
            d = PackJson(other); PartOf(d)["name"] = "..\\..\\..\\planted.exe"; site.Page(d); site.Serve(other.Url, other.Z);
            got = Web.Load(10000, out live, out err);
            Check("poisoned pack data from the site is refused and not cached", got == null && err != null && err.Contains("isn't a pak") && !File.Exists(Path.Combine(work, "home", "pack-data.json")));
            Throws("an install from poisoned pack data never starts", delegate { Install(cit); }, "no pack data");
            Check("  and nothing was written outside the game folder", !File.Exists(outside));

            site.Page(PackJson(good)); site.Serve(good.Url, good.Z);
            string victim = Path.Combine(work, "victim3.txt");
            File.WriteAllText(victim, "keep me");
            JObj st = (JObj)Json.Parse(File.ReadAllText(Path.Combine(addons, "complock.json")));
            JObj e = new JObj(); e["src"] = "a.vpk"; e["size"] = 7.0; e["crc"] = 0.0; e["mtime"] = 0.0;
            st.Obj("files")["..\\..\\..\\victim3.txt"] = e;
            File.WriteAllText(Path.Combine(addons, "complock.json"), Json.Write(st));
            Fine("an install over a poisoned complock.json runs", delegate { Install(cit); });
            Check("  and it leaves the file the state file pointed at alone", File.Exists(victim));
            Check("  and the pack is still installed", Same(File.ReadAllBytes(pak), good.Raw));
        }

        static byte[] Tamper(byte[] z) { byte[] b = (byte[])z.Clone(); b[b.Length / 2] ^= 0x01; return b; }
        static bool Same(byte[] a, byte[] b)
        {
            if (a.Length != b.Length) return false;
            for (int i = 0; i < a.Length; i++) if (a[i] != b[i]) return false;
            return true;
        }
        static string Show(string s) { return s == null ? "(null)" : "\"" + s.Replace("\n", "\\n") + "\""; }
    }
}
