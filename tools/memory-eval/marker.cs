// Test tooling for .github/workflows/memory.yml: a process that holds a
// random text in its memory and tells nobody but the file it is given.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;

static class Marker
{
    static void Main(string[] args)
    {
        byte[] marker = Encoding.ASCII.GetBytes(
            "fcat-" + Guid.NewGuid().ToString("N") + Guid.NewGuid().ToString("N"));
        // at the start of a page: Volatility's scan misses a text that goes on
        // in a page stored elsewhere in memory
        IntPtr held = new IntPtr((Marshal.AllocHGlobal(8192).ToInt64() + 4095) & ~4095L);
        Marshal.Copy(marker, 0, held, marker.Length);
        File.WriteAllText(args[0] + ".at", held.ToInt64().ToString());
        File.WriteAllBytes(args[0] + ".tmp", marker);
        File.Move(args[0] + ".tmp", args[0]);
        int sum = 0;
        for (int i = 0; i < 7200; i++)
        {
            // keeps the page in use
            sum += Marshal.ReadByte(held, i % marker.Length);
            Thread.Sleep(1000);
        }
        Console.WriteLine(sum);
    }
}
