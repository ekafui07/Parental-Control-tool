using System;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Threading.Tasks;

namespace ContentGuard
{
    /// <summary>
    /// Background service. Keeps protection in place and answers the app window, so the window
    /// itself never needs administrator rights.
    /// </summary>
    sealed class GuardService : ServiceBase
    {
        public const string Id = "ContentGuard";
        const int FailuresBeforePause = 3;

        // A domain the family filter always blocks but which is harmless, used to prove it works.
        public const string TestSite = "nudity.testcategory.com";

        readonly object gate = new object();
        Timer timer;
        Config config;
        int failures, wrongPasswords;
        string lastError = "";
        volatile bool stopping;

        public GuardService() => ServiceName = Id;

        protected override void OnStart(string[] args)
        {
            config = Config.Load();
            for (var i = 0; i < 4; i++) new Thread(Listen) { IsBackground = true }.Start();
            NetworkChange.NetworkAddressChanged += (s, e) => timer?.Change(1000, 30000);
            timer = new Timer(_ => Tick(), null, 0, 30000);
        }

        protected override void OnStop()
        {
            stopping = true;
            timer.Dispose();
        }

        void Tick()
        {
            if (!Monitor.TryEnter(gate)) return;
            try
            {
                if (stopping) return;
                // Some networks (hotel sign-in pages, strict offices) do not let the filter through.
                // After repeated failures the online part steps aside so the PC keeps its internet;
                // the site list stays on, and the filter returns as soon as it answers.
                failures = Protection.FilterServers.Any(DnsProbe.Responds) ? 0 : failures + 1;
                Enforce();
            }
            finally { Monitor.Exit(gate); }
        }

        void Enforce()
        {
            try
            {
                Protection.Apply(config, failures < FailuresBeforePause);
                lastError = "";
            }
            catch (Exception e)
            {
                if (lastError != e.Message) EventLog.WriteEntry("Could not apply protection: " + e, EventLogEntryType.Error);
                lastError = e.Message;
            }
        }

        // ---- Requests from the app window ----

        void Listen()
        {
            var access = new PipeSecurity();
            access.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            access.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.AuthenticatedUserSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            access.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            while (!stopping)
            {
                try
                {
                    using (var pipe = new NamedPipeServerStream(Id, PipeDirection.InOut, 4, PipeTransmissionMode.Byte,
                        PipeOptions.Asynchronous, 0, 0, access))
                    {
                        pipe.WaitForConnection();
                        using (new Timer(_ => pipe.Dispose(), null, 30000, Timeout.Infinite))
                        using (var reader = new BinaryReader(pipe))
                        using (var writer = new BinaryWriter(pipe))
                        {
                            var reply = Handle(reader.ReadString(), reader.ReadString(), reader.ReadString());
                            writer.Write(reply.Ok);
                            writer.Write(reply.Text);
                            writer.Flush();
                            pipe.WaitForPipeDrain();
                        }
                    }
                }
                catch (Exception e) when (e is IOException || e is ObjectDisposedException || e is UnauthorizedAccessException)
                {
                    Thread.Sleep(200);
                }
            }
        }

        (bool Ok, string Text) Handle(string command, string password, string arg)
        {
            if (command == "status") return (true, Status());
            var site = Sites.Normalize(arg);
            lock (gate)
            {
                // Making it stricter is open to anyone. Loosening it needs the password.
                if (command != "block" && !PasswordOk(password)) return (false, "That password is not right.");
                if (command == "password")
                {
                    if (arg.Length < Password.MinLength) return (false, "Use at least " + Password.MinLength + " characters.");
                    config.PasswordHash = Password.Hash(arg);
                    config.Save();
                    return (true, "");
                }
                if (site == null) return (false, "That does not look like a website address. Try something like example.com.");
                switch (command)
                {
                    case "block":
                        if (config.Allow.Contains(site)) return (false, site + " is on the allowed list. Remove it there first.");
                        config.Block.Add(site);
                        break;
                    case "unblock": config.Block.Remove(site); break;
                    case "allow": config.Block.Remove(site); config.Allow.Add(site); break;
                    case "disallow": config.Allow.Remove(site); break;
                    default: return (false, "Unknown request.");
                }
                config.Save();
                Enforce();
                return lastError == "" ? (true, "") : (false, "Saved, but Windows reported a problem: " + lastError);
            }
        }

        bool PasswordOk(string password)
        {
            if (Password.Verify(password, config.PasswordHash)) { wrongPasswords = 0; return true; }
            Thread.Sleep(1000 * Math.Min(++wrongPasswords, 10)); // slows down guessing
            return false;
        }

        string Status()
        {
            string state;
            string[] lists;
            lock (gate)
            {
                state = lastError != "" ? "error" : failures >= FailuresBeforePause ? "paused" : "";
                lists = config.Block.Select(s => "block=" + s).Concat(config.Allow.Select(s => "allow=" + s)).ToArray();
            }
            if (state != "error" && Lookup("example.com") != true) state = "offline";
            else if (state == "") state = Lookup(TestSite) == true ? "notworking" : "on";
            return string.Join("\n", new[] { "state=" + state }.Concat(lists));
        }

        /// <summary>Looks a site up the way browsers do. True if it leads anywhere real.</summary>
        static bool? Lookup(string site)
        {
            try { return Dns.GetHostAddresses(site).Any(a => !a.Equals(IPAddress.Any) && !a.Equals(IPAddress.IPv6Any)); }
            catch (SocketException) { return null; }
        }
    }

    static class GuardClient
    {
        public static (bool Ok, string Text) Send(string command, string password = "", string arg = "")
        {
            try
            {
                using (var pipe = new NamedPipeClientStream(".", GuardService.Id, PipeDirection.InOut))
                {
                    pipe.Connect(4000);
                    var writer = new BinaryWriter(pipe);
                    writer.Write(command); writer.Write(password); writer.Write(arg);
                    writer.Flush();
                    var reader = new BinaryReader(pipe);
                    return (reader.ReadBoolean(), reader.ReadString());
                }
            }
            catch (Exception e) when (e is IOException || e is System.TimeoutException || e is UnauthorizedAccessException)
            {
                return (false, "Content Guard's background service is not answering. Restart the PC and try again.");
            }
        }
    }
}
