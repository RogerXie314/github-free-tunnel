using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Net.Security;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Authentication;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;
using Microsoft.Win32;

namespace GFT
{
    // ---------------- 日志 ----------------
    static class Logger
    {
        static readonly object gate = new object();
        public static readonly string FilePath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "tunnel.log");

        public static void Write(string msg)
        {
            try
            {
                lock (gate)
                {
                    File.AppendAllText(FilePath, DateTime.Now.ToString("MM-dd HH:mm:ss") + "  " + msg + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }

    // ---------------- IP 优选池 ----------------
    class IpPool
    {
        static readonly HttpClient http = CreateClient();
        static HttpClient CreateClient()
        {
            var h = new HttpClient();
            h.Timeout = TimeSpan.FromSeconds(6);
            return h;
        }

        readonly ConcurrentDictionary<string, List<IPAddress>> cache =
            new ConcurrentDictionary<string, List<IPAddress>>(StringComparer.OrdinalIgnoreCase);
        readonly ConcurrentDictionary<string, DateTime> stamp =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);
        readonly object gate = new object();

        readonly ConcurrentDictionary<string, object> locks =
            new ConcurrentDictionary<string, object>(StringComparer.OrdinalIgnoreCase);

        readonly ConcurrentDictionary<string, DateTime> failedAt =
            new ConcurrentDictionary<string, DateTime>(StringComparer.OrdinalIgnoreCase);

        // 强制让某域名的优选结果失效，下次 Get 会重新解析
        public void Invalidate(string host)
        {
            DateTime dummy;
            failedAt.TryRemove(host, out dummy);
            stamp[host] = DateTime.UtcNow.AddMinutes(-31);
        }

        // 运行时实测速率（KB/s，指数滑动平均），用于动态把慢 IP 排到后面
        readonly ConcurrentDictionary<string, double> rates =
            new ConcurrentDictionary<string, double>(StringComparer.OrdinalIgnoreCase);

        public void Report(IPAddress ip, long bytes, long ms)
        {
            if (ip == null || bytes < 4096 || ms <= 0) return;
            double kbps = bytes / 1024.0 / (ms / 1000.0);
            string k = ip.ToString();
            double old;
            if (rates.TryGetValue(k, out old)) rates[k] = old * 0.6 + kbps * 0.4;
            else rates[k] = kbps;
        }

        // 按实测速率重排（有数据的优先，速率高的在前；没数据的保持原优选顺序）
        public List<IPAddress> Rerank(List<IPAddress> ips)
        {
            if (ips == null || ips.Count < 2 || rates.IsEmpty) return ips;
            var arr = new List<KeyValuePair<int, IPAddress>>();
            for (int i = 0; i < ips.Count; i++) arr.Add(new KeyValuePair<int, IPAddress>(i, ips[i]));

            arr.Sort(delegate (KeyValuePair<int, IPAddress> a, KeyValuePair<int, IPAddress> b)
            {
                double ra, rb;
                bool ha = rates.TryGetValue(a.Value.ToString(), out ra);
                bool hb = rates.TryGetValue(b.Value.ToString(), out rb);
                if (ha && hb) return rb.CompareTo(ra);
                if (ha) return -1;
                if (hb) return 1;
                return a.Key.CompareTo(b.Key);
            });

            var outList = new List<IPAddress>();
            for (int i = 0; i < arr.Count; i++) outList.Add(arr[i].Value);
            return outList;
        }

        // 已知 GitHub 全球入口 IP，作为 DoH 之外的补充候选（国内各 IP 封锁情况会动态变化）
        static readonly Dictionary<string, string[]> BuiltinIps =
            new Dictionary<string, string[]>(StringComparer.OrdinalIgnoreCase)
        {
            { "github.com", new string[] {
                "20.26.156.215", "20.175.192.147", "20.27.177.113", "20.200.245.247", "20.201.28.151",
                "20.233.83.145", "20.248.137.48", "4.208.26.197", "4.237.22.34", "20.207.73.82",
                "20.29.134.23", "20.199.39.232", "20.217.135.5", "140.82.112.3", "140.82.116.3",
                "20.205.243.166" } },
            { "api.github.com", new string[] { "20.205.243.168", "20.205.243.166", "140.82.112.6", "140.82.113.6", "20.200.245.247" } },
            { "codeload.github.com", new string[] { "20.247.166.65", "140.82.112.9", "57.155.223.241", "20.205.243.165", "140.82.116.9" } },
            { "github.githubassets.com", new string[] { "185.199.108.215", "185.199.109.215", "185.199.110.215", "185.199.111.215" } },
            { "raw.githubusercontent.com", new string[] {
                "185.199.108.133", "185.199.109.133", "185.199.110.133", "185.199.111.133",
                "151.101.0.133", "151.101.64.133", "151.101.128.133", "151.101.192.133" } }
        };

        static string[] BuiltinFor(string host)
        {
            string[] v;
            if (BuiltinIps.TryGetValue(host, out v)) return v;
            if (host.EndsWith(".githubusercontent.com", StringComparison.OrdinalIgnoreCase))
                return BuiltinIps["raw.githubusercontent.com"];
            if (host.EndsWith(".githubassets.com", StringComparison.OrdinalIgnoreCase))
                return BuiltinIps["github.githubassets.com"];
            if (host.EndsWith(".github.com", StringComparison.OrdinalIgnoreCase))
                return BuiltinIps["github.com"];
            return new string[0];
        }

        public volatile string LastBest = "";
        public volatile string LastBestMs = "";

        static readonly string[] Suffixes = new string[] {
            "github.com", "githubusercontent.com", "githubassets.com", "github.io",
            "githubapp.com", "github.dev", "ghcr.io", "github.blog", "githubstatus.com"
        };

        public static bool IsGithubHost(string host)
        {
            for (int i = 0; i < Suffixes.Length; i++)
            {
                string s = Suffixes[i];
                if (host.Equals(s, StringComparison.OrdinalIgnoreCase)) return true;
                if (host.EndsWith("." + s, StringComparison.OrdinalIgnoreCase)) return true;
            }
            return false;
        }

        public List<IPAddress> Get(string host)
        {
            List<IPAddress> ips;
            DateTime t;
            if (cache.TryGetValue(host, out ips) && stamp.TryGetValue(host, out t) &&
                (DateTime.UtcNow - t).TotalMinutes < 30)
                return ips;

            // 刚失败过就冷却 45 秒，避免每次连接都卡在优选上
            DateTime ft;
            if (failedAt.TryGetValue(host, out ft) && (DateTime.UtcNow - ft).TotalSeconds < 45)
                return ips != null ? ips : new List<IPAddress>();

            lock (locks.GetOrAdd(host, delegate { return new object(); }))
            {
                if (cache.TryGetValue(host, out ips) && stamp.TryGetValue(host, out t) &&
                    (DateTime.UtcNow - t).TotalMinutes < 30)
                    return ips;
                if (failedAt.TryGetValue(host, out ft) && (DateTime.UtcNow - ft).TotalSeconds < 45)
                    return ips != null ? ips : new List<IPAddress>();

                var resolved = ResolveAndRank(host);
                if (resolved.Count > 0)
                {
                    cache[host] = resolved;
                    stamp[host] = DateTime.UtcNow;
                    DateTime dummy;
                    failedAt.TryRemove(host, out dummy);
                    return resolved;
                }
                failedAt[host] = DateTime.UtcNow;
                if (cache.TryGetValue(host, out ips) && ips != null) return ips;
                return new List<IPAddress>();
            }
        }

        public List<string> GetCandidates(string host)
        {
            var list = new List<string>();
            try
            {
                var doh = DohQuery(host);
                for (int i = 0; i < doh.Count; i++) if (!list.Contains(doh[i])) list.Add(doh[i]);
            }
            catch { }
            var bi = BuiltinFor(host);
            for (int i = 0; i < bi.Length; i++) if (!list.Contains(bi[i])) list.Add(bi[i]);
            return list;
        }

        public List<IPAddress> ResolveAndRank(string host)
        {
            var result = new List<IPAddress>();
            var candidates = GetCandidates(host);
            var good = new ConcurrentBag<KeyValuePair<string, int>>();
            var tasks = new List<Task>();
            for (int i = 0; i < candidates.Count; i++)
            {
                string ip = candidates[i];
                tasks.Add(Task.Factory.StartNew(delegate
                {
                    int ms = Probe(host, ip, 6000);
                    if (ms >= 0) good.Add(new KeyValuePair<string, int>(ip, ms));
                }));
            }
            try { Task.WaitAll(tasks.ToArray(), 7000); }
            catch { }

            var ranked = new List<KeyValuePair<string, int>>(good);
            ranked.Sort(delegate (KeyValuePair<string, int> a, KeyValuePair<string, int> b)
            {
                return a.Value.CompareTo(b.Value);
            });
            for (int i = 0; i < ranked.Count; i++) result.Add(IPAddress.Parse(ranked[i].Key));

            if (ranked.Count > 0)
            {
                LastBest = host + " → " + ranked[0].Key;
                LastBestMs = ranked[0].Value + "ms";
            }
            var sb = new StringBuilder();
            for (int i = 0; i < ranked.Count; i++)
            {
                if (i > 0) sb.Append(", ");
                sb.Append(ranked[i].Key).Append("=").Append(ranked[i].Value).Append("ms");
            }
            Logger.Write("优选 " + host + " (" + candidates.Count + "个候选) : " + (sb.Length == 0 ? "全部不通" : sb.ToString()));
            return result;
        }

        // 快速探针：TCP + TLS 握手 + 首字节，用于筛掉被封锁的 IP
        public static int Probe(string host, string ip, int timeoutMs)
        {
            TcpClient tcp = null;
            try
            {
                tcp = new TcpClient();
                tcp.ReceiveTimeout = timeoutMs;
                tcp.SendTimeout = timeoutMs;
                var task = tcp.ConnectAsync(IPAddress.Parse(ip), 443);
                if (!task.Wait(Math.Min(timeoutMs, 4000)) || !tcp.Connected) return -1;

                var sw = Stopwatch.StartNew();
                using (var ssl = new SslStream(tcp.GetStream(), false,
                    new RemoteCertificateValidationCallback(delegate { return true; })))
                {
                    ssl.ReadTimeout = timeoutMs;
                    ssl.WriteTimeout = timeoutMs;
                    ssl.AuthenticateAsClient(host, null, SslProtocols.Tls12, false);

                    byte[] req = Encoding.ASCII.GetBytes(
                        "GET / HTTP/1.1\r\nHost: " + host + "\r\nUser-Agent: Mozilla/5.0 GFT\r\nAccept: */*\r\nConnection: close\r\n\r\n");
                    ssl.Write(req, 0, req.Length);
                    ssl.Flush();

                    byte[] buf = new byte[512];
                    int n = ssl.Read(buf, 0, buf.Length);
                    int ttfb = (int)sw.ElapsedMilliseconds;
                    if (n <= 0) return -1;
                    string line = Encoding.ASCII.GetString(buf, 0, Math.Min(n, 100));
                    if (line.IndexOf("HTTP/1.") < 0) return -1;
                    if (line.IndexOf(" 400") >= 0) return -1;   // IP 与站点不匹配
                    if (line.IndexOf(" 403") >= 0) return -1;
                    return ttfb;
                }
            }
            catch { return -1; }
            finally { if (tcp != null) { try { tcp.Close(); } catch { } } }
        }

        public static List<string> DohQuery(string host)
        {
            var list = new List<string>();
            string[] urls = new string[] {
                "https://dns.alidns.com/resolve?name=" + host + "&type=A",
                "https://doh.pub/dns-query?name=" + host + "&type=A"
            };
            for (int i = 0; i < urls.Length; i++)
            {
                try
                {
                    var req = new HttpRequestMessage(HttpMethod.Get, urls[i]);
                    req.Headers.Add("Accept", "application/dns-json");
                    var resp = http.SendAsync(req).Result;
                    if (!resp.IsSuccessStatusCode) continue;
                    string body = resp.Content.ReadAsStringAsync().Result;
                    foreach (Match m in Regex.Matches(body, "\"data\"\\s*:\\s*\"(\\d{1,3}\\.\\d{1,3}\\.\\d{1,3}\\.\\d{1,3})\""))
                    {
                        string ip = m.Groups[1].Value;
                        if (!list.Contains(ip)) list.Add(ip);
                    }
                    if (list.Count > 0) break;
                }
                catch { }
            }
            return list;
        }

        public static int TcpPing(string ip, int port, int timeoutMs)
        {
            TcpClient c = null;
            try
            {
                c = new TcpClient();
                var sw = Stopwatch.StartNew();
                var task = c.ConnectAsync(IPAddress.Parse(ip), port);
                bool ok = task.Wait(timeoutMs) && c.Connected;
                sw.Stop();
                if (ok) return (int)sw.ElapsedMilliseconds;
                return -1;
            }
            catch { return -1; }
            finally { if (c != null) { try { c.Close(); } catch { } } }
        }
    }

    // ---------------- PAC ----------------
    static class PacScript
    {
        public static string Build(int port)
        {
            return
"function FindProxyForURL(url, host) {\n" +
"  host = host.toLowerCase();\n" +
"  if (host == \"github.com\" || shExpMatch(host, \"*.github.com\") ||\n" +
"      shExpMatch(host, \"*.githubusercontent.com\") ||\n" +
"      shExpMatch(host, \"*.githubassets.com\") ||\n" +
"      host == \"github.io\" || shExpMatch(host, \"*.github.io\") ||\n" +
"      shExpMatch(host, \"*.githubapp.com\") ||\n" +
"      shExpMatch(host, \"*.github.dev\") ||\n" +
"      host == \"ghcr.io\" ||\n" +
"      host == \"github.blog\" || shExpMatch(host, \"*.githubstatus.com\"))\n" +
"    return \"PROXY 127.0.0.1:" + port + "; DIRECT\";\n" +
"  return \"DIRECT\";\n" +
"}\n";
        }
    }

    // ---------------- 系统代理 ----------------
    static class SysProxy
    {
        const string Key = @"Software\Microsoft\Windows\CurrentVersion\Internet Settings";
        static string backupAutoUrl;
        static object backupProxyEnable;
        static object backupProxyServer;
        static bool hasBackup;

        [DllImport("wininet.dll")]
        static extern bool InternetSetOption(IntPtr hInternet, int option, IntPtr buffer, int length);

        static void Notify()
        {
            try
            {
                InternetSetOption(IntPtr.Zero, 39, IntPtr.Zero, 0);
                InternetSetOption(IntPtr.Zero, 37, IntPtr.Zero, 0);
            }
            catch { }
        }

        public static void Backup(int port)
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(Key, true))
                {
                    if (k == null) return;
                    object v = k.GetValue("AutoConfigURL", null);
                    backupAutoUrl = v == null ? null : v.ToString();
                    // 上次异常退出残留的本工具 PAC，视为原本没有
                    if (backupAutoUrl != null && backupAutoUrl.IndexOf("127.0.0.1:" + port, StringComparison.Ordinal) >= 0)
                        backupAutoUrl = null;
                    backupProxyEnable = k.GetValue("ProxyEnable", null);
                    backupProxyServer = k.GetValue("ProxyServer", null);
                    hasBackup = true;
                }
            }
            catch { }
        }

        public static void EnablePac(string pacUrl)
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(Key, true))
                {
                    if (k == null) return;
                    k.SetValue("AutoConfigURL", pacUrl, RegistryValueKind.String);
                    k.SetValue("ProxyEnable", 0, RegistryValueKind.DWord);
                }
                Notify();
                Logger.Write("已设置系统 PAC: " + pacUrl);
            }
            catch (Exception ex) { Logger.Write("设置 PAC 失败: " + ex.Message); }
        }

        public static void Restore()
        {
            if (!hasBackup) return;
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(Key, true))
                {
                    if (k == null) return;
                    if (backupAutoUrl == null) k.DeleteValue("AutoConfigURL", false);
                    else k.SetValue("AutoConfigURL", backupAutoUrl, RegistryValueKind.String);
                    if (backupProxyEnable != null) k.SetValue("ProxyEnable", backupProxyEnable, RegistryValueKind.DWord);
                    if (backupProxyServer != null) k.SetValue("ProxyServer", backupProxyServer, RegistryValueKind.String);
                }
                Notify();
                Logger.Write("已恢复系统代理设置");
            }
            catch (Exception ex) { Logger.Write("恢复系统代理失败: " + ex.Message); }
        }
    }

    // ---------------- 本地代理服务 ----------------
    class ProxyServer
    {
        readonly int port;
        readonly IpPool pool;
        TcpListener listener;
        int rr;
        public volatile bool Active;

        public ProxyServer(int port, IpPool pool)
        {
            this.port = port;
            this.pool = pool;
        }

        public void Start()
        {
            listener = new TcpListener(IPAddress.Loopback, port);
            listener.Start(128);
            Active = true;
            var t = new Thread(AcceptLoop);
            t.IsBackground = true;
            t.Name = "accept";
            t.Start();
        }

        public void Stop()
        {
            Active = false;
            try { if (listener != null) listener.Stop(); } catch { }
        }

        void AcceptLoop()
        {
            while (Active)
            {
                TcpClient c;
                try { c = listener.AcceptTcpClient(); }
                catch { break; }
                TcpClient cli = c;
                ThreadPool.QueueUserWorkItem(delegate { Handle(cli); });
            }
        }

        void Handle(TcpClient client)
        {
            TcpClient upstream = null;
            try
            {
                client.NoDelay = true;
                client.ReceiveTimeout = 20000;
                NetworkStream s = client.GetStream();

                string header = ReadHeader(s);
                if (string.IsNullOrEmpty(header)) return;

                int idx = header.IndexOf("\r\n");
                string firstLine = idx > 0 ? header.Substring(0, idx) : header;
                string[] parts = firstLine.Split(' ');
                if (parts.Length < 3) return;

                string method = parts[0].ToUpperInvariant();
                string target = parts[1];

                // PAC 分发
                if (target.EndsWith("/proxy.pac", StringComparison.OrdinalIgnoreCase))
                {
                    byte[] pac = Encoding.UTF8.GetBytes(PacScript.Build(port));
                    WriteAscii(s, "HTTP/1.1 200 OK\r\nContent-Type: application/x-ns-proxy-autoconfig\r\nContent-Length: " +
                        pac.Length + "\r\nConnection: close\r\n\r\n");
                    s.Write(pac, 0, pac.Length);
                    s.Flush();
                    return;
                }

                if (method == "CONNECT")
                {
                    string host;
                    int p;
                    SplitHostPort(target, 443, out host, out p);
                    IPAddress usedIp;
                    upstream = ConnectUpstream(host, p, out usedIp);
                    if (upstream == null)
                    {
                        Logger.Write("CONNECT 失败: " + target);
                        WriteAscii(s, "HTTP/1.1 502 Bad Gateway\r\n\r\n");
                        return;
                    }
                    WriteAscii(s, "HTTP/1.1 200 Connection Established\r\n\r\n");
                    client.ReceiveTimeout = 0;
                    upstream.ReceiveTimeout = 0;
                    Tunnel(client, upstream, usedIp);
                    return;
                }

                // 普通 HTTP 正向代理
                Uri uri;
                if (!Uri.TryCreate(target, UriKind.Absolute, out uri))
                {
                    WriteAscii(s, "HTTP/1.1 400 Bad Request\r\n\r\n");
                    return;
                }
                IPAddress usedIp2;
                upstream = ConnectUpstream(uri.Host, uri.Port, out usedIp2);
                if (upstream == null)
                {
                    WriteAscii(s, "HTTP/1.1 502 Bad Gateway\r\n\r\n");
                    return;
                }
                string newHeader = header.Replace(firstLine, parts[0] + " " + uri.PathAndQuery + " " + parts[2]);
                newHeader = Regex.Replace(newHeader, "(?im)^Proxy-Connection:.*\r\n", "");
                byte[] hb = Encoding.UTF8.GetBytes(newHeader);
                NetworkStream us = upstream.GetStream();
                us.Write(hb, 0, hb.Length);
                us.Flush();
                client.ReceiveTimeout = 0;
                upstream.ReceiveTimeout = 0;
                Tunnel(client, upstream, usedIp2);
            }
            catch (Exception ex)
            {
                Logger.Write("处理异常: " + ex.Message);
            }
            finally
            {
                try { if (client != null) client.Close(); } catch { }
                try { if (upstream != null) upstream.Close(); } catch { }
            }
        }

        TcpClient ConnectUpstream(string host, int port, out IPAddress usedIp)
        {
            usedIp = null;
            if (IpPool.IsGithubHost(host))
            {
                for (int attempt = 0; attempt < 2; attempt++)
                {
                    List<IPAddress> ips = pool.Rerank(pool.Get(host));
                    if (ips.Count == 0) break;

                    // 并发连接轮询分摊到最快的两个 IP
                    int start = Interlocked.Increment(ref rr) & 0x7FFFFFFF;
                    int use = Math.Min(ips.Count, 2);
                    for (int k = 0; k < use; k++)
                    {
                        IPAddress ip = ips[(start + k) % use];
                        try
                        {
                            var c = new TcpClient();
                            var task = c.ConnectAsync(ip, port);
                            if (task.Wait(2000) && c.Connected)
                            {
                                c.NoDelay = true;
                                usedIp = ip;
                                return c;
                            }
                            c.Close();
                        }
                        catch { }
                    }
                    // 缓存里的 IP 已失效，重新优选一轮再试
                    Logger.Write("已优选 IP 连接失败，重新优选: " + host);
                    pool.Invalidate(host);
                }
            }
            try
            {
                var c2 = new TcpClient();
                var task = c2.ConnectAsync(host, port);
                if (task.Wait(4000) && c2.Connected)
                {
                    c2.NoDelay = true;
                    return c2;
                }
                c2.Close();
            }
            catch { }
            return null;
        }

        static void SplitHostPort(string s, int defaultPort, out string host, out int port)
        {
            port = defaultPort;
            if (s.StartsWith("["))
            {
                int e = s.IndexOf(']');
                host = s.Substring(1, e - 1);
                int c = s.IndexOf(':', e);
                if (c > 0) int.TryParse(s.Substring(c + 1), out port);
                return;
            }
            int i = s.LastIndexOf(':');
            if (i > 0 && s.IndexOf(':') == i)
            {
                host = s.Substring(0, i);
                int.TryParse(s.Substring(i + 1), out port);
            }
            else host = s;
        }

        void Tunnel(TcpClient a, TcpClient b, IPAddress usedIp)
        {
            NetworkStream sa = a.GetStream();
            NetworkStream sb = b.GetStream();
            var counter = new long[1];
            var sw = Stopwatch.StartNew();

            // 看门狗：15 秒还没收到任何数据，说明这条线路是"假通"，直接掐掉换 IP
            var watchdog = new System.Threading.Timer(delegate
            {
                if (Interlocked.Read(ref counter[0]) == 0)
                {
                    try { a.Close(); } catch { }
                    try { b.Close(); } catch { }
                }
            }, null, 15000, System.Threading.Timeout.Infinite);

            var t = new Thread(delegate () { Pump(sa, sb, b, counter); });
            t.IsBackground = true;
            t.Start();
            Pump(sb, sa, a, counter);
            t.Join(3000);

            try { watchdog.Dispose(); } catch { }
            sw.Stop();
            if (usedIp != null) pool.Report(usedIp, Interlocked.Read(ref counter[0]), sw.ElapsedMilliseconds);
        }

        static void Pump(NetworkStream from, NetworkStream to, TcpClient toClient, long[] counter)
        {
            byte[] buf = new byte[32768];
            try
            {
                int n;
                while ((n = from.Read(buf, 0, buf.Length)) > 0)
                {
                    to.Write(buf, 0, n);
                    to.Flush();
                    Interlocked.Add(ref counter[0], n);
                }
            }
            catch { }
            try { toClient.Client.Shutdown(SocketShutdown.Send); } catch { }
        }

        static string ReadHeader(NetworkStream s)
        {
            var sb = new StringBuilder();
            var one = new byte[1];
            while (sb.Length < 65536)
            {
                int n;
                try { n = s.Read(one, 0, 1); }
                catch { return sb.Length > 0 ? sb.ToString() : null; }
                if (n <= 0) return sb.Length > 0 ? sb.ToString() : null;
                sb.Append((char)one[0]);
                int len = sb.Length;
                if (len >= 4 && sb[len - 4] == '\r' && sb[len - 3] == '\n' && sb[len - 2] == '\r' && sb[len - 1] == '\n')
                    return sb.ToString();
            }
            return sb.ToString();
        }

        static void WriteAscii(NetworkStream s, string text)
        {
            byte[] b = Encoding.ASCII.GetBytes(text);
            s.Write(b, 0, b.Length);
            s.Flush();
        }
    }

    // ---------------- 主程序 ----------------
    static class Program
    {
        const int Port = 7899;
        const string AppName = "GitHub 自由通道";
        static NotifyIcon tray;
        static ProxyServer proxy;
        static IpPool pool;
        static System.Windows.Forms.Timer timer;
        static ToolStripMenuItem statusItem;
        static Mutex mutex;
        static volatile bool warming;

        static readonly string[] WarmHosts = new string[] {
            "github.com", "api.github.com", "codeload.github.com", "raw.githubusercontent.com",
            "objects.githubusercontent.com", "github.githubassets.com", "avatars.githubusercontent.com"
        };

        [STAThread]
        static void Main()
        {
            bool created;
            mutex = new Mutex(true, "GithubFreeTunnel_SingleInstance_v1", out created);
            if (!created)
            {
                MessageBox.Show("工具已经在运行，请在系统托盘查看。", AppName);
                return;
            }

            Application.EnableVisualStyles();
            try { ServicePointManager.SecurityProtocol = SecurityProtocolType.Tls12; } catch { }
            Logger.Write("===== 启动 =====");

            pool = new IpPool();
            proxy = new ProxyServer(Port, pool);
            try { proxy.Start(); }
            catch (Exception ex)
            {
                Logger.Write("端口占用: " + ex.Message);
                MessageBox.Show("本地端口 " + Port + " 被占用，无法启动。\r\n请关闭占用该端口的程序后重试。", AppName);
                return;
            }

            SysProxy.Backup(Port);
            SysProxy.EnablePac("http://127.0.0.1:" + Port + "/proxy.pac");

            BuildTray();

            var warm = new Thread(delegate () { WarmUp(); });
            warm.IsBackground = true;
            warm.Start();

            timer = new System.Windows.Forms.Timer();
            timer.Interval = 5 * 60 * 1000;
            timer.Tick += delegate
            {
                var th = new Thread(delegate () { WarmUp(); });
                th.IsBackground = true;
                th.Start();
            };
            timer.Start();

            Application.ApplicationExit += delegate { Cleanup(); };
            Application.Run();
        }

        static void RunSelfTest()
        {
            string[] hosts = new string[] { "github.com", "raw.githubusercontent.com", "api.github.com", "codeload.github.com", "github.githubassets.com" };
            var sb = new StringBuilder();
            for (int i = 0; i < hosts.Length; i++)
            {
                string h = hosts[i];
                List<IPAddress> ips = null;
                try { ips = pool.Get(h); }
                catch { }
                if (ips == null || ips.Count == 0)
                {
                    sb.AppendLine(h.PadRight(30) + " 不可用（当前线路被阻断）");
                    continue;
                }
                int ms = IpPool.Probe(h, ips[0].ToString(), 8000);
                if (ms >= 0) sb.AppendLine(h.PadRight(30) + " 可用   " + ips[0] + "   " + ms + "ms");
                else sb.AppendLine(h.PadRight(30) + " 节点 " + ips[0] + " 响应异常");
            }
            try { MessageBox.Show(sb.ToString(), "GitHub 自由通道 - 连通性自测"); }
            catch { }
        }

        static void WarmUp()
        {
            if (warming) return;
            warming = true;
            try
            {
                var tasks = new List<Task>();
                for (int i = 0; i < WarmHosts.Length; i++)
                {
                    string h = WarmHosts[i];
                    tasks.Add(Task.Factory.StartNew(delegate
                    {
                        try { pool.Get(h); }
                        catch { }
                    }));
                }
                try { Task.WaitAll(tasks.ToArray(), 45000); }
                catch { }
                UpdateStatus();
            }
            catch { }
            finally { warming = false; }
            Logger.Write("一轮优选完成：" + pool.LastBest + " " + pool.LastBestMs);
        }

        static void UpdateStatus()
        {
            if (statusItem == null) return;
            try
            {
                string txt = string.IsNullOrEmpty(pool.LastBest)
                    ? "状态：正在优选线路..."
                    : "线路：" + pool.LastBest + "  " + pool.LastBestMs;
                statusItem.Text = txt;
                if (tray != null)
                {
                    string tip = "GitHub 自由通道 · 运行中";
                    if (!string.IsNullOrEmpty(pool.LastBestMs)) tip += " · " + pool.LastBestMs;
                    tray.Text = tip.Length > 60 ? tip.Substring(0, 60) : tip;
                }
            }
            catch { }
        }

        static void BuildTray()
        {
            var menu = new ContextMenuStrip();

            statusItem = new ToolStripMenuItem("状态：正在优选线路...");
            statusItem.Enabled = false;
            menu.Items.Add(statusItem);

            menu.Items.Add(new ToolStripSeparator());

            var refresh = new ToolStripMenuItem("立即重新优选线路");
            refresh.Click += delegate
            {
                var th = new Thread(delegate () { WarmUp(); });
                th.IsBackground = true;
                th.Start();
            };
            menu.Items.Add(refresh);

            var gitItem = new ToolStripMenuItem("给 Git 设置代理（命令行上传用）");
            gitItem.Click += delegate { ToggleGitProxy(gitItem); };
            gitItem.Checked = IsGitProxyOn();
            menu.Items.Add(gitItem);

            var envItem = new ToolStripMenuItem("给命令行工具设置代理（环境变量）");
            envItem.Checked = IsEnvProxyOn();
            envItem.Click += delegate { ToggleEnvProxy(envItem); };
            menu.Items.Add(envItem);

            var auto = new ToolStripMenuItem("开机自动启动");
            auto.Checked = IsAutoStart();
            auto.Click += delegate { ToggleAutoStart(); auto.Checked = IsAutoStart(); };
            menu.Items.Add(auto);

            var logItem = new ToolStripMenuItem("查看日志");
            logItem.Click += delegate
            {
                try { Process.Start("notepad.exe", Logger.FilePath); } catch { }
            };
            menu.Items.Add(logItem);

            var testItem = new ToolStripMenuItem("测试当前连通性");
            testItem.Click += delegate
            {
                var th = new Thread(delegate () { RunSelfTest(); });
                th.IsBackground = true;
                th.Start();
            };
            menu.Items.Add(testItem);

            menu.Items.Add(new ToolStripSeparator());

            var exitItem = new ToolStripMenuItem("退出（恢复系统代理）");
            exitItem.Click += delegate { Application.Exit(); };
            menu.Items.Add(exitItem);

            tray = new NotifyIcon();
            try { tray.Icon = new Icon(SystemIcons.Shield, 16, 16); }
            catch { tray.Icon = SystemIcons.Application; }
            tray.Text = "GitHub 自由通道 · 运行中";
            tray.ContextMenuStrip = menu;
            tray.Visible = true;
            tray.DoubleClick += delegate
            {
                tray.ShowBalloonTip(4000, AppName,
                    "已接管 GitHub 域名流量。\r\n浏览器和桌面应用无需任何设置即可访问 GitHub。",
                    ToolTipIcon.Info);
            };
            UpdateStatus();
        }

        // ---- git 代理 ----
        // 清理 http.https://xxx.proxy 这类分域名键（Clash 等客户端会留下，优先级高于 http.proxy）
        static void ClearGitSplitProxies()
        {
            try
            {
                var psi = new ProcessStartInfo("git", "config --global --name-only --get-regexp ^http\\..*\\.proxy$");
                psi.RedirectStandardOutput = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (var p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd();
                    p.WaitForExit(3000);
                    foreach (string raw in o.Split(new char[] { '\r', '\n' }, StringSplitOptions.RemoveEmptyEntries))
                    {
                        string key = raw.Trim();
                        if (key.Length == 0) continue;
                        if (string.Equals(key, "http.proxy", StringComparison.OrdinalIgnoreCase)) continue;
                        if (string.Equals(key, "https.proxy", StringComparison.OrdinalIgnoreCase)) continue;
                        RunGit("config --global --unset-all \"" + key + "\"");
                        Logger.Write("清理 git 分域名代理: " + key);
                    }
                }
            }
            catch { }
        }

        static bool IsGitProxyOn()
        {
            try
            {
                var psi = new ProcessStartInfo("git", "config --global --get http.proxy");
                psi.RedirectStandardOutput = true;
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                using (var p = Process.Start(psi))
                {
                    string o = p.StandardOutput.ReadToEnd().Trim();
                    p.WaitForExit(3000);
                    return o.IndexOf("7899", StringComparison.Ordinal) >= 0;
                }
            }
            catch { return false; }
        }

        static void ToggleGitProxy(ToolStripMenuItem item)
        {
            try
            {
                string url = "http://127.0.0.1:" + Port;
                if (item.Checked)
                {
                    RunGit("config --global --unset http.proxy");
                    RunGit("config --global --unset https.proxy");
                    item.Checked = false;
                    Logger.Write("已取消 Git 代理");
                }
                else
                {
                    ClearGitSplitProxies();
                    RunGit("config --global http.proxy " + url);
                    RunGit("config --global https.proxy " + url);
                    item.Checked = true;
                    Logger.Write("已设置 Git 代理: " + url);
                }
            }
            catch (Exception ex) { Logger.Write("设置 Git 代理失败: " + ex.Message); }
        }

        static void RunGit(string args)
        {
            try
            {
                var psi = new ProcessStartInfo("git", args);
                psi.UseShellExecute = false;
                psi.CreateNoWindow = true;
                psi.RedirectStandardOutput = true;
                psi.RedirectStandardError = true;
                using (var p = Process.Start(psi))
                {
                    p.StandardOutput.ReadToEnd();
                    p.WaitForExit(5000);
                }
            }
            catch { }
        }

        // ---- 环境变量代理 ----
        static bool IsEnvProxyOn()
        {
            try
            {
                string v = Environment.GetEnvironmentVariable("HTTPS_PROXY", EnvironmentVariableTarget.User);
                return v != null && v.IndexOf("7899", StringComparison.Ordinal) >= 0;
            }
            catch { return false; }
        }

        static void ToggleEnvProxy(ToolStripMenuItem item)
        {
            try
            {
                string url = "http://127.0.0.1:" + Port;
                if (item.Checked)
                {
                    Environment.SetEnvironmentVariable("HTTP_PROXY", null, EnvironmentVariableTarget.User);
                    Environment.SetEnvironmentVariable("HTTPS_PROXY", null, EnvironmentVariableTarget.User);
                    Environment.SetEnvironmentVariable("ALL_PROXY", null, EnvironmentVariableTarget.User);
                    item.Checked = false;
                    MessageBox.Show("已取消。新开的命令行窗口立即生效。", AppName);
                }
                else
                {
                    Environment.SetEnvironmentVariable("HTTP_PROXY", url, EnvironmentVariableTarget.User);
                    Environment.SetEnvironmentVariable("HTTPS_PROXY", url, EnvironmentVariableTarget.User);
                    Environment.SetEnvironmentVariable("ALL_PROXY", url, EnvironmentVariableTarget.User);
                    item.Checked = true;
                    MessageBox.Show("已写入用户环境变量，新开的终端即可生效。\r\n（已打开的终端需要重启）", AppName);
                }
            }
            catch (Exception ex) { Logger.Write("设置环境变量失败: " + ex.Message); }
        }

        // ---- 开机自启 ----
        static bool IsAutoStart()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", false))
                {
                    if (k == null) return false;
                    object v = k.GetValue("GithubFreeTunnel", null);
                    return v != null;
                }
            }
            catch { return false; }
        }

        static void ToggleAutoStart()
        {
            try
            {
                using (var k = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run", true))
                {
                    if (k == null) return;
                    if (IsAutoStart()) k.DeleteValue("GithubFreeTunnel", false);
                    else k.SetValue("GithubFreeTunnel", "\"" + Application.ExecutablePath + "\"", RegistryValueKind.String);
                }
            }
            catch (Exception ex) { Logger.Write("设置自启失败: " + ex.Message); }
        }

        static void Cleanup()
        {
            try { if (timer != null) timer.Stop(); } catch { }
            try { if (proxy != null) proxy.Stop(); } catch { }
            try { SysProxy.Restore(); } catch { }
            try { if (tray != null) { tray.Visible = false; tray.Dispose(); } } catch { }
            Logger.Write("===== 退出 =====");
        }
    }
}