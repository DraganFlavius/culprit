// The same shop as shop.go: VerifyToken costs three times as much as PriceItems.
using System;
using System.Diagnostics;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Threading;

namespace Demo
{
    class Cart
    {
        readonly int[] items = new int[2000];

        public void PriceItems()
        {
            for (int i = 0; i < items.Length; i++)
                items[i] = (int)((i * 7919L) % 10007);
            Array.Sort(items); // the library's work is this method's cost
            Shop.Sink ^= items[0];
        }
    }

    static class Shop
    {
        public static int Sink;

        [MethodImpl(MethodImplOptions.NoInlining)]
        static void VerifyToken(int rounds)
        {
            uint h = 17;
            for (uint i = 0; i < rounds; i++)
                h = (h * 31 + (h >> 7)) ^ i;
            Sink ^= (int)h;
        }

        static void SendInvoices(Socket to)
        {
            var page = new byte[32 << 10];
            for (int i = 0; i < 32; i++)
                for (int sent = 0; sent < page.Length;)
                    sent += to.Send(page, sent, page.Length - sent, SocketFlags.None);
        }

        static void Spend(int millis, Action work)
        {
            var clock = Stopwatch.StartNew();
            while (clock.ElapsedMilliseconds < millis)
                work();
        }

        static void Main(string[] args)
        {
            Socket to = null;
            if (args.Length > 0)
            {
                var peer = args[0].Split(':');
                to = new Socket(AddressFamily.InterNetwork, SocketType.Stream, ProtocolType.Tcp);
                to.Connect(peer[0], int.Parse(peer[1]));
            }
            var cart = new Cart();
            while (true)
            {
                Spend(60, () => VerifyToken(20000));
                Spend(20, cart.PriceItems);
                if (to != null)
                    SendInvoices(to);
                Thread.Sleep(20);
            }
        }
    }
}
