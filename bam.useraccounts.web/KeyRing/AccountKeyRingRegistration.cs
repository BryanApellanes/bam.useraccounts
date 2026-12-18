using System.Xml.Linq;
using Bam.Encryption;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.DataProtection.KeyManagement;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web;

/// <summary>Keeps a host's sign-in key ring on its data volume, sealed at rest (bam.useraccounts#47).</summary>
public static class AccountKeyRingRegistration
{
    // Data protection writes an encrypted secret in its own XML namespace.
    private static readonly XName EncryptedSecretElement = XName.Get("encryptedSecret", "http://schemas.asp.net/2015/03/dataProtection");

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

        NamedKeyStorageAtRestKeySource source = new NamedKeyStorageAtRestKeySource(new FileNamedKeyStorage(sealDirectory));
        AeadKey? key = source.GetKey(AccountKeyRingOptions.SealKeyName);
        if (key is null)
        {
            if (HoldsSealedKeys(ringDirectory))
            {
                throw MissingSealKey(ringDirectory, sealDirectory);
            }
            source.CreateKey(AccountKeyRingOptions.SealKeyName);
            key = source.GetKey(AccountKeyRingOptions.SealKeyName)
                ?? throw new InvalidOperationException($"The sealing key could not be read back from {sealDirectory}.");
        }

        AccountKeyRingSeal seal = new AccountKeyRingSeal(key, options.ApplicationName);
        services.AddSingleton(seal);
        services.AddDataProtection()
            .SetApplicationName(options.ApplicationName)
            .PersistKeysToFileSystem(new DirectoryInfo(ringDirectory));
        services.Configure<KeyManagementOptions>(management => management.XmlEncryptor = new AtRestXmlEncryptor(seal));
        return services;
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
            catch (System.Xml.XmlException)
            {
                // An unreadable file can't be shown to be unsealed, so it counts as sealed: fail closed.
                return true;
            }
            if (document.Descendants(EncryptedSecretElement).Any())
            {
                return true;
            }
        }
        return false;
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
