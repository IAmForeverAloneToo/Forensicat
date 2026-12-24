// Test tooling for .github/workflows/memory.yml: a process with many pages that
// each say whose they are and where they belong, all through the page, so that
// check.py sees a page that is wrong or put together from two.
//   fcat-pages.exe <file for: seed, first address, size> <megabytes>
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;

static class Pages
{
    [DllImport("kernel32", SetLastError = true)]
    static extern IntPtr VirtualAlloc(IntPtr at, UIntPtr size, uint type, uint protect);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool VirtualLock(IntPtr at, UIntPtr size);
    [DllImport("kernel32", SetLastError = true)]
    static extern bool SetProcessWorkingSetSize(IntPtr process, IntPtr min, IntPtr max);
    [DllImport("kernel32")]
    static extern IntPtr GetCurrentProcess();

    static void Main(string[] args)
    {
        const uint COMMIT_AND_RESERVE = 0x3000, READWRITE = 4;
        long size = long.Parse(args[1]) << 20;
        long seed = BitConverter.ToInt64(Guid.NewGuid().ToByteArray(), 0);
        IntPtr first = VirtualAlloc(IntPtr.Zero, new UIntPtr((ulong)size), COMMIT_AND_RESERVE, READWRITE);
        if (first == IntPtr.Zero) throw new Win32Exception();
        long[] page = new long[512];
        for (long at = first.ToInt64(); at < first.ToInt64() + size; at += 4096)
        {
            for (int i = 0; i < 512; i += 2)
            {
                page[i] = seed;
                page[i + 1] = at;
            }
            Marshal.Copy(page, 0, new IntPtr(at), 512);
        }
        // locked, so that Windows does not page any of it out
        if (!SetProcessWorkingSetSize(GetCurrentProcess(), new IntPtr(size + (64L << 20)), new IntPtr(2 * size)))
            throw new Win32Exception();
        if (!VirtualLock(first, new UIntPtr((ulong)size))) throw new Win32Exception();
        File.WriteAllText(args[0] + ".tmp", seed + " " + first.ToInt64() + " " + size);
        File.Move(args[0] + ".tmp", args[0]);
        Thread.Sleep(7200 * 1000);
    }
}
