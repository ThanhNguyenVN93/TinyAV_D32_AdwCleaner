using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;

namespace TinyAV.Core.Scanners;

/// <summary>WinVerifyTrust wrapper. Trả về (hợp lệ?, tên nhà phát hành).</summary>
public static class SignatureVerifier
{
    private static readonly Guid ActionGenericVerifyV2 = new("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_FILE_INFO { public uint cbStruct; public string pcwszFilePath; public IntPtr hFile; public IntPtr pgKnownSubject; }

    [StructLayout(LayoutKind.Sequential)]
    private struct WINTRUST_DATA
    {
        public uint cbStruct; public IntPtr pPolicyCallbackData; public IntPtr pSIPClientData;
        public uint dwUIChoice; public uint fdwRevocationChecks; public uint dwUnionChoice;
        public IntPtr pFile; public uint dwStateAction; public IntPtr hWVTStateData;
        public IntPtr pwszURLReference; public uint dwProvFlags; public uint dwUIContext; public IntPtr pSignatureSettings;
    }

    [DllImport("wintrust.dll", CharSet = CharSet.Unicode)]
    private static extern int WinVerifyTrust(IntPtr hwnd, ref Guid action, ref WINTRUST_DATA data);

    // ---- Xác minh qua Catalog (hầu hết file Windows được ký catalog, không có chữ ký nhúng) ----
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct CATALOG_INFO { public uint cbStruct; [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 260)] public string wszCatalogFile; }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WINTRUST_CATALOG_INFO
    {
        public uint cbStruct; public uint dwCatalogVersion;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszCatalogFilePath;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberTag;
        [MarshalAs(UnmanagedType.LPWStr)] public string pcwszMemberFilePath;
        public IntPtr hMemberFile; public IntPtr pbCalculatedFileHash; public uint cbCalculatedFileHash;
        public IntPtr pcCatalogContext; public IntPtr hCatAdmin;
    }

    [DllImport("wintrust.dll", SetLastError = true)] private static extern bool CryptCATAdminAcquireContext(out IntPtr ctx, IntPtr subsystem, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)] private static extern bool CryptCATAdminAcquireContext2(out IntPtr ctx, IntPtr subsystem, [MarshalAs(UnmanagedType.LPWStr)] string? hashAlgorithm, IntPtr policy, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)] private static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr ctx, IntPtr hFile, ref uint cb, byte[]? hash, uint flags);
    [DllImport("wintrust.dll")] private static extern bool CryptCATAdminReleaseContext(IntPtr ctx, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)] private static extern bool CryptCATAdminCalcHashFromFileHandle(IntPtr hFile, ref uint cb, byte[]? hash, uint flags);
    [DllImport("wintrust.dll", SetLastError = true)] private static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr ctx, byte[] hash, uint cb, uint flags, ref IntPtr prev);
    [DllImport("wintrust.dll", CharSet = CharSet.Unicode, SetLastError = true)] private static extern bool CryptCATCatalogInfoFromContext(IntPtr hCatInfo, ref CATALOG_INFO info, uint flags);
    [DllImport("wintrust.dll")] private static extern bool CryptCATAdminReleaseCatalogContext(IntPtr ctx, IntPtr hCatInfo, uint flags);

    private static void Dbg(string m) { if (Environment.GetEnvironmentVariable("TINYAV_SIGDBG") != null) Console.Error.WriteLine("[sig] " + m); }

    private static (bool Valid, string? Signer) VerifyCatalog(string path)
    {
        var r = VerifyCatalog(path, "SHA256");
        return r.Valid ? r : VerifyCatalog(path, null);
    }

    private static (bool Valid, string? Signer) VerifyCatalog(string path, string? alg)
    {
        IntPtr admin = IntPtr.Zero, cat = IntPtr.Zero;
        try
        {
            if (!CryptCATAdminAcquireContext2(out admin, IntPtr.Zero, alg, IntPtr.Zero, 0)) { Dbg("acquire2 fail " + Marshal.GetLastWin32Error()); return (false, null); }
            using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var h = fs.SafeFileHandle.DangerousGetHandle();
            uint cb = 0; CryptCATAdminCalcHashFromFileHandle2(admin, h, ref cb, null, 0);
            if (cb == 0) { Dbg("hash size 0 err " + Marshal.GetLastWin32Error()); return (false, null); }
            var hash = new byte[cb];
            if (!CryptCATAdminCalcHashFromFileHandle2(admin, h, ref cb, hash, 0)) return (false, null);
            IntPtr prev = IntPtr.Zero;
            cat = CryptCATAdminEnumCatalogFromHash(admin, hash, cb, 0, ref prev);
            if (cat == IntPtr.Zero) { Dbg("no catalog (" + alg + ") err " + Marshal.GetLastWin32Error()); return (false, null); }
            var ci = new CATALOG_INFO { cbStruct = (uint)Marshal.SizeOf<CATALOG_INFO>() };
            if (!CryptCATCatalogInfoFromContext(cat, ref ci, 0)) return (false, null);

            var cInfo = new WINTRUST_CATALOG_INFO
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_CATALOG_INFO>(), pcwszCatalogFilePath = ci.wszCatalogFile,
                pcwszMemberTag = BitConverter.ToString(hash).Replace("-", ""), pcwszMemberFilePath = path, hMemberFile = h,
                hCatAdmin = admin
            };
            IntPtr pCat = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_CATALOG_INFO>());
            try
            {
                Marshal.StructureToPtr(cInfo, pCat, false);
                var d = new WINTRUST_DATA { cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(), dwUIChoice = 2, dwUnionChoice = 2, pFile = pCat, dwProvFlags = 0x10 };
                var action = ActionGenericVerifyV2;
                int rc = WinVerifyTrust(IntPtr.Zero, ref action, ref d);
                if (rc != 0) { Dbg("WVT rc=0x" + rc.ToString("X")); return (false, null); }
                string? signer = null;
                try { signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(ci.wszCatalogFile)).GetNameInfo(X509NameType.SimpleName, false); } catch { }
                return (true, signer);
            }
            finally { Marshal.DestroyStructure(pCat, typeof(WINTRUST_CATALOG_INFO)); Marshal.FreeHGlobal(pCat); }
        }
        catch (Exception e) { Dbg(e.Message); return (false, null); }
        finally
        {
            if (cat != IntPtr.Zero) CryptCATAdminReleaseCatalogContext(admin, cat, 0);
            if (admin != IntPtr.Zero) CryptCATAdminReleaseContext(admin, 0);
        }
    }

    public static (bool Valid, string? Signer) Verify(string path)
    {
        var r = VerifyFile(path);
        return r.Valid ? r : VerifyCatalog(path);
    }

    private static (bool Valid, string? Signer) VerifyFile(string path)
    {
        if (false) return (false, null);
        var fi = new WINTRUST_FILE_INFO { cbStruct = (uint)Marshal.SizeOf<WINTRUST_FILE_INFO>(), pcwszFilePath = path };
        IntPtr pFi = Marshal.AllocHGlobal(Marshal.SizeOf<WINTRUST_FILE_INFO>());
        try
        {
            Marshal.StructureToPtr(fi, pFi, false);
            var d = new WINTRUST_DATA
            {
                cbStruct = (uint)Marshal.SizeOf<WINTRUST_DATA>(),
                dwUIChoice = 2,            // WTD_UI_NONE
                fdwRevocationChecks = 0,   // offline-friendly
                dwUnionChoice = 1,         // WTD_CHOICE_FILE
                pFile = pFi,
                dwStateAction = 0,
                dwProvFlags = 0x00000010   // WTD_CACHE_ONLY_URL_RETRIEVAL
            };
            var action = ActionGenericVerifyV2;
            int rc = WinVerifyTrust(IntPtr.Zero, ref action, ref d);
            string? signer = null;
            if (rc == 0)
            {
                try { signer = new X509Certificate2(X509Certificate.CreateFromSignedFile(path)).GetNameInfo(X509NameType.SimpleName, false); }
                catch { }
            }
            return (rc == 0, signer);
        }
        catch { return (false, null); }
        finally { Marshal.FreeHGlobal(pFi); }
    }
}
