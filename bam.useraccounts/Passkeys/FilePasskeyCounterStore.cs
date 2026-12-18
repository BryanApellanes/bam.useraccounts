using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// An <see cref="IPasskeyCounterStore"/> that keeps one small file per credential in a directory on the host's
/// volume, so the counter survives a restart.  The file is named for the SHA-256 of the credential id, never the id
/// itself, so an id can't choose a path.
/// </summary>
/// <remarks>
/// <para>
/// <see cref="TryAdvance"/> holds a companion <c>.lock</c> file open exclusively while it reads, compares and
/// writes, so two processes on the host can't both advance from the same value; one that finds the lock held throws
/// rather than wait.  Keep the directory writable only by the service account: anyone who can write it can reset a
/// counter.  The new counter is written to a
/// temporary file and moved over the old one, so a crash mid-write leaves the old counter, never an empty or
/// partial file.
/// </para>
/// <para>
/// A counter file that exists but is empty or isn't a number throws <see cref="InvalidDataException"/>: reading it
/// as 0 would accept any counter.  A missing file reads as 0.  To recover a passkey that is refused because its
/// authenticator now reports a lower counter (for example one that went back to reporting 0), delete its
/// <c>.counter</c> file; the next sign-in starts the count again.
/// </para>
/// </remarks>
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
    /// <exception cref="InvalidDataException">The counter file exists but is empty or not a number.</exception>
    public long Read(string credentialId)
    {
        lock (_lock)
        {
            return ReadCounter(PathFor(credentialId, ".counter"));
        }
    }

    /// <inheritdoc />
    /// <exception cref="InvalidDataException">The counter file exists but is empty or not a number.</exception>
    /// <exception cref="IOException">
    /// Another writer holds the counter's lock file, or the new counter could not be written; the old one is left in place.
    /// </exception>
    /// <exception cref="UnauthorizedAccessException">The directory or the counter path can't be written by this process.</exception>
    public bool TryAdvance(string credentialId, long expected, long next)
    {
        lock (_lock)
        {
            string path = PathFor(credentialId, ".counter");
            // A lock another process holds throws a sharing-violation IOException, like any other fault opening it: the
            // sign-in fails as CounterUnavailable rather than racing the other writer or reading as a moved counter.
            using (FileStream gate = new FileStream(PathFor(credentialId, ".lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None))
            {
                if (ReadCounter(path) != expected)
                {
                    return false;
                }

                string temporary = path + "." + Guid.NewGuid().ToString("N") + ".tmp";
                try
                {
                    using (FileStream stream = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    {
                        byte[] bytes = Encoding.ASCII.GetBytes(next.ToString(CultureInfo.InvariantCulture));
                        stream.Write(bytes, 0, bytes.Length);
                        stream.Flush(true);
                    }
                    File.Move(temporary, path, true);
                    return true;
                }
                finally
                {
                    if (File.Exists(temporary))
                    {
                        File.Delete(temporary);
                    }
                }
            }
        }
    }

    private string PathFor(string credentialId, string extension)
    {
        ArgumentException.ThrowIfNullOrEmpty(credentialId);
        string name = Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(credentialId))).ToLowerInvariant();
        return Path.Combine(_directory.FullName, name + extension);
    }

    private static long ReadCounter(string path)
    {
        if (!File.Exists(path))
        {
            return 0;
        }

        string text = File.ReadAllText(path, Encoding.ASCII).Trim();
        // An empty or unparseable file must not read as 0, which would accept any counter.
        return long.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out long counter)
            ? counter
            : throw new InvalidDataException($"The passkey counter file '{path}' is empty or not a number.");
    }
}
