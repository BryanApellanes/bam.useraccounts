using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// An <see cref="IPasskeyCounterStore"/> that keeps one small file per credential in a directory on the host's
/// volume, so the counter survives a restart.  The file is named for the SHA-256 of the credential id, never the id
/// itself, so an id can't choose a path.  <see cref="TryAdvance"/> holds the file open exclusively while it reads,
/// compares and writes, so two processes on the host can't both advance from the same value.
/// </summary>
public sealed class FilePasskeyCounterStore : IPasskeyCounterStore
{
    private readonly DirectoryInfo _directory;
    private readonly object _lock = new object();

    /// <summary>Initializes the store in <paramref name="directory"/>, which is created if missing.</summary>
    public FilePasskeyCounterStore(DirectoryInfo directory)
    {
        ArgumentNullException.ThrowIfNull(directory);
        _directory = directory;
        _directory.Create();
    }

    /// <inheritdoc />
    public long Read(string credentialId)
    {
        lock (_lock)
        {
            string path = PathFor(credentialId);
            if (!File.Exists(path))
            {
                return 0;
            }

            using FileStream stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return ReadCounter(stream);
        }
    }

    /// <inheritdoc />
    public bool TryAdvance(string credentialId, long expected, long next)
    {
        lock (_lock)
        {
            try
            {
                using FileStream stream = new FileStream(PathFor(credentialId), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
                if (ReadCounter(stream) != expected)
                {
                    return false;
                }

                byte[] bytes = Encoding.ASCII.GetBytes(next.ToString(CultureInfo.InvariantCulture));
                stream.SetLength(0);
                stream.Write(bytes, 0, bytes.Length);
                stream.Flush(true);
                return true;
            }
            catch (IOException)
            {
                // Another process holds the file: refuse this sign-in rather than risk accepting a replayed counter.
                return false;
            }
        }
    }

    private string PathFor(string credentialId)
    {
        ArgumentException.ThrowIfNullOrEmpty(credentialId);
        string name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(credentialId))).ToLowerInvariant();
        return Path.Combine(_directory.FullName, name + ".counter");
    }

    private static long ReadCounter(FileStream stream)
    {
        stream.Position = 0;
        using StreamReader reader = new StreamReader(stream, Encoding.ASCII, false, 64, leaveOpen: true);
        string text = reader.ReadToEnd().Trim();
        if (text.Length == 0)
        {
            return 0;
        }

        // A file that doesn't parse must not reset the counter to 0, which would accept any counter.
        return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long counter)
            ? counter
            : throw new InvalidDataException($"The passkey counter file '{stream.Name}' is not a number.");
    }
}
