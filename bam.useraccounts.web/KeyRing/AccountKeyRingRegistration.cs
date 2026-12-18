using System.Xml.Linq;
using Bam.Encryption;
using Bam.Logging;
using Microsoft.AspNetCore.DataProtection.Repositories;
using Microsoft.Extensions.Logging.Abstractions;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web;

/// <summary>Keeps a host's sign-in key ring on its data volume, sealed at rest (bam.useraccounts#47).</summary>
public static class AccountKeyRingRegistration
{

    /// <summary>
    /// Persists the data-protection key ring to <see cref="AccountKeyRingOptions.Directory"/> under a fixed application
    /// name, and seals every new key with the key in <see cref="AccountKeyRingOptions.SealKeyDirectory"/>.  Call it once,
    /// next to <see cref="AccountWebRegistration.AddPasskeyAccounts"/>.  See <see cref="AccountKeyRingOptions"/> for what
    /// sealing protects and when the host refuses to start.
    /// </summary>
    /// <param name="services">The host's services.</param>
    /// <param name="options">Where the ring and its sealing key live.</param>
    /// <returns><paramref name="services"/>.</returns>
    /// <exception cref="ArgumentException">A setting is missing or a directory is relative.</exception>
    /// <exception cref="InvalidOperationException">A directory isn't writable, or the ring holds sealed keys and the sealing key is gone.</exception>
    public static IServiceCollection AddAccountKeyRing(this IServiceCollection services, AccountKeyRingOptions options)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(options);
        options.Validate();
        string ringDirectory = Path.GetFullPath(options.Directory);
        string sealDirectory = Path.GetFullPath(options.SealKeyDirectory);
        RequireWritable(ringDirectory, nameof(AccountKeyRingOptions.Directory));
        if (!System.IO.Directory.Exists(sealDirectory) && HoldsSealedKeys(ringDirectory))
        {
            // Checked before anything is created, so a lost sealing key leaves the volume exactly as it was found.
            throw MissingSealKey(ringDirectory, sealDirectory);
        }
        RequireWritable(sealDirectory, nameof(AccountKeyRingOptions.SealKeyDirectory));

        AeadKey key = GetOrCreateSealKey(ringDirectory, sealDirectory);
        AccountKeyRingSeal seal = new AccountKeyRingSeal(key, options.ApplicationName);
        AtRestXmlEncryptor encryptor = new AtRestXmlEncryptor(seal);
        using (FileStream held = TakeLock(Path.Combine(sealDirectory, CreateLockName)))
        {
            // Under the lock, so containers migrating together don't rewrite the same file at once.
            ResealUnsealedKeys(ringDirectory, encryptor, options.MigrateUnsealedKeys);
        }
        RequireSealedKeysOpen(ringDirectory, sealDirectory, seal);
        IXmlRepository repository = new SealedOnlyXmlRepository(new FileSystemXmlRepository(new DirectoryInfo(ringDirectory), NullLoggerFactory.Instance));
        services.AddSingleton(seal);
        services.AddDataProtection().SetApplicationName(options.ApplicationName);
        services.Configure<KeyManagementOptions>(management =>
        {
            management.XmlRepository = repository;
            management.XmlEncryptor = encryptor;
        });
        return services;
    }

    /// <summary>
    /// Finds the keys in <paramref name="ringDirectory"/> that hold a secret in the clear.  With <paramref name="migrate"/> set,
    /// reseals each in place (written to a temporary file, then moved over the old one) and logs its id and creation date;
    /// without it, refuses to start.
    /// </summary>
    /// <param name="ringDirectory">The ring's directory.</param>
    /// <param name="encryptor">The host's encryptor.</param>
    /// <param name="migrate">Whether to reseal rather than refuse.</param>
    /// <returns>The ids of the keys resealed.</returns>
    /// <exception cref="InvalidOperationException">Unsealed keys are present and <paramref name="migrate"/> is off.</exception>
    public static List<string> ResealUnsealedKeys(string ringDirectory, AtRestXmlEncryptor encryptor, bool migrate)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ringDirectory);
        ArgumentNullException.ThrowIfNull(encryptor);
        List<string> resealed = new List<string>();
        foreach (string file in System.IO.Directory.EnumerateFiles(ringDirectory, "*.xml").ToList())
        {
            XDocument document = Load(file);
            XElement? root = document.Root;
            if (root is null || !KeyRingXml.IsKey(root) || KeyRingXml.IsSealed(root))
            {
                continue;
            }
            string id = (string?)root.Attribute("id") ?? Path.GetFileNameWithoutExtension(file);
            if (!KeyRingXml.IsPlainUnsealed(root))
            {
                // Neither a key this host sealed nor a plain key data protection wrote: something crafted, or damaged.
                throw new InvalidOperationException(
                    $"The account key ring at {ringDirectory} holds a key ({id}) this host didn't write and can't reseal. Remove it; the host won't start beside it.");
            }
            if (!migrate)
            {
                throw new InvalidOperationException(
                    $"The account key ring at {ringDirectory} holds an unsealed key ({id}). Set AccountKeyRingOptions.MigrateUnsealedKeys for one deploy to reseal it, then remove it.");
            }
            KeyRingXml.Seal(root, encryptor);
            if (!KeyRingXml.IsSealed(root))
            {
                throw new InvalidOperationException($"The account key ring's key {id} didn't reseal to the expected shape.");
            }
            string temporary = file + "." + Guid.NewGuid().ToString("N") + ".resealing";
            // CreateNew never follows or overwrites a file planted at the name.
            using (FileStream written = new FileStream(temporary, FileMode.CreateNew, FileAccess.Write, FileShare.None))
            {
                document.Save(written);
            }
            File.Move(temporary, file, true);
            Log.Warn("Account key ring: resealed unsealed key {0} (created {1}) found at start-up.", id, (string?)root.Element("creationDate") ?? "unknown");
            resealed.Add(id);
        }
        return resealed;
    }

    /// <summary>Whether any key file in <paramref name="ringDirectory"/> holds an encrypted secret.</summary>
    /// <param name="ringDirectory">The ring's directory.</param>
    /// <returns>True when a key in the ring can't be read without a decryptor.</returns>
    public static bool HoldsSealedKeys(string ringDirectory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(ringDirectory);
        if (!System.IO.Directory.Exists(ringDirectory))
        {
            return false;
        }
        foreach (string file in System.IO.Directory.EnumerateFiles(ringDirectory, "*.xml"))
        {
            XDocument document;
            try
            {
                document = XDocument.Load(file);
            }
            catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is System.Xml.XmlException)
            {
                // An unreadable file can't be shown to be unsealed, so it counts as sealed: fail closed.
                return true;
            }
            if (document.Descendants(KeyRingXml.EncryptedSecret).Any())
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>The lock file containers take while they read or make the sealing key.</summary>
    public const string CreateLockName = ".seal-key.lock";

    private static readonly TimeSpan LockWait = TimeSpan.FromSeconds(30);

    private static AeadKey GetOrCreateSealKey(string ringDirectory, string sealDirectory)
    {
        NamedKeyStorageAtRestKeySource source = new NamedKeyStorageAtRestKeySource(new FileNamedKeyStorage(sealDirectory));
        // Two containers starting together on a fresh volume would otherwise each save a key, and the last move would win.
        using FileStream held = TakeLock(Path.Combine(sealDirectory, CreateLockName));
        AeadKey? key = source.GetKey(AccountKeyRingOptions.SealKeyName);
        if (key is not null)
        {
            return key;
        }
        if (HoldsSealedKeys(ringDirectory))
        {
            throw MissingSealKey(ringDirectory, sealDirectory);
        }
        source.CreateKey(AccountKeyRingOptions.SealKeyName);
        return source.GetKey(AccountKeyRingOptions.SealKeyName)
            ?? throw new InvalidOperationException($"The sealing key could not be read back from {sealDirectory}.");
    }

    private static FileStream TakeLock(string path)
    {
        DateTime giveUp = DateTime.UtcNow + LockWait;
        while (true)
        {
            try
            {
                return new FileStream(path, FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
            }
            catch (IOException) when (DateTime.UtcNow < giveUp)
            {
                Thread.Sleep(TimeSpan.FromMilliseconds(100 + Random.Shared.Next(200)));
            }
        }
    }

    /// <summary>Opens every sealed secret in the ring with <paramref name="seal"/>, so a wrong or swapped sealing key, or a key altered on disk, stops the host at start.</summary>
    /// <param name="ringDirectory">The ring's directory.</param>
    /// <param name="sealDirectory">The sealing key's directory, for the message.</param>
    /// <param name="seal">The host's seal.</param>
    /// <exception cref="InvalidOperationException">A sealed secret doesn't open.</exception>
    public static void RequireSealedKeysOpen(string ringDirectory, string sealDirectory, AccountKeyRingSeal seal)
    {
        ArgumentNullException.ThrowIfNull(seal);
        foreach (string file in System.IO.Directory.EnumerateFiles(ringDirectory, "*.xml"))
        {
            foreach (XElement sealedSecret in Load(file).Descendants(KeyRingXml.EncryptedSecret).Elements(AtRestXmlEncryptor.ElementName))
            {
                try
                {
                    byte[] plaintext = seal.Open(Convert.FromBase64String(sealedSecret.Value));
                    try
                    {
                        // What opens must be a master key, so a sealed secret can only ever stand for one.
                        XElement opened = XElement.Parse(System.Text.Encoding.UTF8.GetString(plaintext));
                        if (opened.Name.LocalName != "masterKey")
                        {
                            throw new System.Security.Cryptography.CryptographicException("A sealed secret in the ring isn't a master key.");
                        }
                    }
                    catch (System.Xml.XmlException e)
                    {
                        throw new System.Security.Cryptography.CryptographicException("A sealed secret in the ring isn't XML.", e);
                    }
                    finally
                    {
                        System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
                    }
                }
                catch (Exception e) when (e is System.Security.Cryptography.CryptographicException || e is FormatException)
                {
                    throw new InvalidOperationException(
                        $"The account key ring at {ringDirectory} holds a key ({Path.GetFileName(file)}) the sealing key in {sealDirectory} doesn't open: the sealing key is wrong or the key was altered. Restore the right sealing key; the host won't start a new ring over the old one.", e);
                }
            }
        }
    }

    private static XDocument Load(string file)
    {
        try
        {
            return XDocument.Load(file);
        }
        catch (Exception e) when (e is IOException || e is UnauthorizedAccessException || e is System.Xml.XmlException)
        {
            throw new InvalidOperationException($"The account key ring file {file} can't be read.", e);
        }
    }

    private static InvalidOperationException MissingSealKey(string ringDirectory, string sealDirectory)
    {
        return new InvalidOperationException(
            $"The account key ring at {ringDirectory} holds sealed keys, but the sealing key '{AccountKeyRingOptions.SealKeyName}' is missing from {sealDirectory}. Restore it; the host won't start a new ring over the old one.");
    }

    private static void RequireWritable(string directory, string name)
    {
        string probe = Path.Combine(directory, ".write-probe-" + Guid.NewGuid().ToString("N"));
        try
        {
            System.IO.Directory.CreateDirectory(directory);
            File.WriteAllText(probe, string.Empty);
            File.Delete(probe);
        }
        catch (Exception e) when (e is IOException || e is UnauthorizedAccessException)
        {
            throw new InvalidOperationException($"AccountKeyRingOptions.{name} ({directory}) isn't writable by this host.", e);
        }
    }
}
