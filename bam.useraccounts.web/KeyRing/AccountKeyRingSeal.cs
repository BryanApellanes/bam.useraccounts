using System.Security.Cryptography;
using System.Text;
using Bam.Encryption;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Seals and opens the key ring's secrets with the host's sealing key (bam.useraccounts#47).  The associated data names
/// the application, so a key sealed for one site doesn't open as another's.  The host keeps it for the life of the process;
/// <see cref="Dispose"/> is for hosts and tests that own it explicitly.
/// </summary>
public sealed class AccountKeyRingSeal : IDisposable
{
    private readonly AeadKey _key;
    private readonly byte[] _associatedData;
    // AeadKey isn't safe on two threads at once, and data protection seals and opens keys on request threads.
    private readonly object _sync = new object();

    /// <summary>Creates the seal over <paramref name="key"/>, which it now owns.</summary>
    /// <param name="key">The sealing key.</param>
    /// <param name="applicationName">The data-protection application name.</param>
    public AccountKeyRingSeal(AeadKey key, string applicationName)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentException.ThrowIfNullOrWhiteSpace(applicationName);
        _key = key;
        _associatedData = Encoding.UTF8.GetBytes("bam.useraccounts.keyring/v1/" + applicationName);
    }

    /// <summary>
    /// Seals <paramref name="plaintext"/>.  Internal, and <see cref="AtRestXmlEncryptor"/>'s constructor is too, so holding
    /// this public singleton isn't enough to seal anything (bam.useraccounts#52).  The encryptor seals only data-protection
    /// master keys.  Residual by design: the one encryptor <c>AddAccountKeyRing</c> configures is data protection's
    /// <c>KeyManagementOptions.XmlEncryptor</c>, which any code in the process can resolve through
    /// <c>IOptions&lt;KeyManagementOptions&gt;</c> and use to seal a master key; that is in-process code, which can also read
    /// the sealing key directly.
    /// </summary>
    /// <param name="plaintext">The secret's XML, as UTF-8.</param>
    /// <returns>The sealed value.</returns>
    internal byte[] Seal(byte[] plaintext)
    {
        ArgumentNullException.ThrowIfNull(plaintext);
        lock (_sync)
        {
            return AtRestValue.Seal(_key, plaintext, _associatedData);
        }
    }

    /// <summary>Opens a value <see cref="Seal"/> made.</summary>
    /// <param name="value">The sealed value.</param>
    /// <returns>The plaintext.</returns>
    /// <exception cref="CryptographicException">The value was altered, sealed with another key, or for another application.</exception>
    internal byte[] Open(byte[] value)
    {
        ArgumentNullException.ThrowIfNull(value);
        AtRestOpenResult result;
        lock (_sync)
        {
            result = AtRestValue.Open(_key, value, _associatedData);
        }
        if (!result.Succeeded || result.Plaintext is null)
        {
            throw new CryptographicException("A key in the account key ring could not be opened (" + result.Status + "): it was altered, or sealed with a different key.");
        }
        return result.Plaintext;
    }

    /// <inheritdoc />
    public void Dispose()
    {
        _key.Dispose();
    }
}
