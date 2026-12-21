using System.Security.Cryptography;
using System.Text;
using DarwinZ.Core.Contracts;

namespace DarwinZ.Windows.Security;

public sealed class DpapiCredentialStore : ICredentialStore
{
    private readonly string _blobPath;
    private readonly object _gate = new();
    private string? _inMemoryKey;
    private bool _isRemembered;

    public DpapiCredentialStore(string? blobPathOverride = null)
    {
        string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
        _blobPath = blobPathOverride ?? Path.Combine(localAppData, "darwinZ", "vtkey.bin");
        TryLoadFromDisk();
    }

    public bool IsRemembered
    {
        get
        {
            lock (_gate)
            {
                return _isRemembered;
            }
        }
    }

    public string? GetKey()
    {
        lock (_gate)
        {
            return _inMemoryKey;
        }
    }

    public void SaveKey(string key, bool rememberOnThisPc, out string? storageWarning)
    {
        storageWarning = null;
        string trimmed = key.Trim();

        lock (_gate)
        {
            _inMemoryKey = string.IsNullOrEmpty(trimmed) ? null : trimmed;
            _isRemembered = false;

            if (!rememberOnThisPc || string.IsNullOrEmpty(trimmed))
            {
                DeleteBlobQuietly();
                return;
            }

            try
            {
                string? dir = Path.GetDirectoryName(_blobPath);
                if (!string.IsNullOrEmpty(dir))
                {
                    Directory.CreateDirectory(dir);
                }

                byte[] plain = Encoding.UTF8.GetBytes(trimmed);
                byte[] encrypted = ProtectedData.Protect(plain, null, DataProtectionScope.CurrentUser);
                File.WriteAllBytes(_blobPath, encrypted);
                _isRemembered = true;
            }
            catch (Exception ex)
            {
                DeleteBlobQuietly();
                storageWarning = $"Could not persist key with Windows DPAPI; using session-only memory: {ex.Message}";
                _isRemembered = false;
            }
        }
    }

    public void ForgetKey()
    {
        lock (_gate)
        {
            _inMemoryKey = null;
            _isRemembered = false;
            DeleteBlobQuietly();
        }
    }

    private void TryLoadFromDisk()
    {
        try
        {
            if (!File.Exists(_blobPath))
            {
                return;
            }

            byte[] encrypted = File.ReadAllBytes(_blobPath);
            byte[] plain = ProtectedData.Unprotect(encrypted, null, DataProtectionScope.CurrentUser);
            string key = Encoding.UTF8.GetString(plain).Trim();
            if (!string.IsNullOrEmpty(key))
            {
                _inMemoryKey = key;
                _isRemembered = true;
            }
        }
        catch
        {
            _inMemoryKey = null;
            _isRemembered = false;
        }
    }

    private void DeleteBlobQuietly()
    {
        try
        {
            if (File.Exists(_blobPath))
            {
                File.Delete(_blobPath);
            }
        }
        catch
        {
        }
    }
}
