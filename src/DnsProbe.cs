using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace ContentGuard
{
    /// <summary>Asks one DNS server a question directly, so we know whether the filter is reachable.</summary>
    public static class DnsProbe
    {
        public static bool Responds(string server)
        {
            try
            {
                using (var udp = new UdpClient())
                {
                    udp.Client.ReceiveTimeout = 2000;
                    udp.Connect(IPAddress.Parse(server), 53);
                    var id = (ushort)new Random().Next(1, 65535);
                    var query = BuildQuery(id, "example.com");
                    udp.Send(query, query.Length);
                    IPEndPoint from = null;
                    return HasAddress(udp.Receive(ref from), id);
                }
            }
            catch (SocketException) { return false; }
        }

        public static byte[] BuildQuery(ushort id, string name)
        {
            var q = new List<byte> { (byte)(id >> 8), (byte)id, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0 };
            foreach (var label in name.Split('.'))
            {
                q.Add((byte)label.Length);
                q.AddRange(Encoding.ASCII.GetBytes(label));
            }
            q.AddRange(new byte[] { 0, 0, 1, 0, 1 }); // end of name, type A, class IN
            return q.ToArray();
        }

        /// <summary>True for a successful reply to our question that contains at least one answer.</summary>
        public static bool HasAddress(byte[] r, ushort id)
            => r.Length > 12 && r[0] == (byte)(id >> 8) && r[1] == (byte)id
               && (r[2] & 0x80) != 0 && (r[3] & 0x0F) == 0 && (r[6] << 8 | r[7]) > 0;
    }
}
