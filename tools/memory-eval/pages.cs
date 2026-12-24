// Temporary: pages that say where they belong, half of them locked.
using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
static class Pages
{
    [DllImport("kernel32", SetLastError = true)] static extern IntPtr VirtualAlloc(IntPtr a, UIntPtr n, uint t, uint p);
    [DllImport("kernel32", SetLastError = true)] static extern bool VirtualLock(IntPtr a, UIntPtr n);
    [DllImport("kernel32", SetLastError = true)] static extern bool SetProcessWorkingSetSize(IntPtr h, IntPtr min, IntPtr max);
    [DllImport("kernel32")] static extern IntPtr GetCurrentProcess();
    static void Main(string[] args)
    {
        long size = long.Parse(args[1]) << 20;
        if (!SetProcessWorkingSetSize(GetCurrentProcess(), new IntPtr(size + (64L << 20)), new IntPtr(3 * size)))
            throw new Exception("working set: " + Marshal.GetLastWin32Error());
        long seed = BitConverter.ToInt64(Guid.NewGuid().ToByteArray(), 0);
        string said = seed.ToString();
        for (int region = 0; region < 2; region++)
        {
            IntPtr at = VirtualAlloc(IntPtr.Zero, new UIntPtr((ulong)size), 0x3000, 4);
            if (at == IntPtr.Zero) throw new Exception("alloc: " + Marshal.GetLastWin32Error());
            long[] page = new long[512];
            for (long o = 0; o < size; o += 4096)
            {
                for (int i = 0; i < 512; i += 2) { page[i] = seed; page[i + 1] = at.ToInt64() + o; }
                Marshal.Copy(page, 0, new IntPtr(at.ToInt64() + o), 512);
            }
            if (region == 0 && !VirtualLock(at, new UIntPtr((ulong)size)))
                throw new Exception("lock: " + Marshal.GetLastWin32Error());
            said += " " + at.ToInt64();
        }
        File.WriteAllText(args[0] + ".tmp", said);
        File.Move(args[0] + ".tmp", args[0]);
        Thread.Sleep(7200 * 1000);
    }
}
