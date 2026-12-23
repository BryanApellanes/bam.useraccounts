using System.Security.Cryptography;
using System.Text;
using Bam.Encryption;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The issuer's signing keys in <see cref="INamedKeyStorage"/>: the current one and, during a
/// rotation, the previous one (threeheadz-tracker#84, design A10).  This story publishes them
/// (JWKS); signing with them and staged rotation come with bam.useraccounts#111 and #112.
/// Keys are read from storage on every call, so a rotation shows without a restart.
/// </summary>
public sealed class OidcSigningKeys
{
    private readonly INamedKeyStorage _keys;
    private readonly OidcIssuerOptions _options;
    private readonly object _createLock = new object();

    /// <summary>Creates the key reader.</summary>
    /// <param name="keys">Where the keys are kept, as PEM bytes.</param>
    /// <param name="options">The key names and whether a missing key may be created.</param>
    public OidcSigningKeys(INamedKeyStorage keys, OidcIssuerOptions options)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        _keys = keys;
        _options = options;
    }

    /// <summary>
    /// Makes sure a usable current key exists, creating a P-256 key when none is stored and
    /// <see cref="OidcIssuerOptions.CreateSigningKeyIfMissing"/> allows it.
    /// </summary>
    /// <returns>Why there is no usable key, or <c>null</c> when there is one.</returns>
    public string? EnsureCurrent()
    {
        lock (_createLock)
        {
            byte[]? stored = _keys.GetNamedKey(_options.SigningKeyName);
            if ((stored is null || stored.Length == 0) && _options.CreateSigningKeyIfMissing)
            {
                using ECDsa created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                if (!_keys.SaveNamedKey(_options.SigningKeyName, Encoding.UTF8.GetBytes(created.ExportPkcs8PrivateKeyPem())))
                {
                    return $"The OpenID signing key '{_options.SigningKeyName}' could not be saved.";
                }
            }
        }
        try
        {
            Current();
            return null;
        }
        catch (InvalidOperationException e)
        {
            return e.Message;
        }
    }

    /// <summary>The current signing key's public JWK.</summary>
    /// <returns>The JWK.</returns>
    /// <exception cref="InvalidOperationException">No usable key is stored under the current name.</exception>
    public OidcJwk Current()
    {
        return Read(_options.SigningKeyName)
            ?? throw new InvalidOperationException($"No OpenID signing key is stored under '{_options.SigningKeyName}'; provision a P-256 key PEM in INamedKeyStorage, or turn on CreateSigningKeyIfMissing on dev and test.");
    }

    /// <summary>
    /// The JWKS to publish: the current key, then the previous key when one is stored and differs.
    /// A previous key that cannot be read is left out rather than failing the document.
    /// </summary>
    /// <returns>The document.</returns>
    /// <exception cref="InvalidOperationException">The current key is missing or unusable.</exception>
    public JwksDocument Jwks()
    {
        OidcJwk current = Current();
        List<OidcJwk> keys = new List<OidcJwk> { current };
        OidcJwk? previous = null;
        try
        {
            previous = Read(_options.PreviousSigningKeyName);
        }
        catch (InvalidOperationException)
        {
            previous = null;
        }
        if (previous is not null && previous.Kid != current.Kid)
        {
            keys.Add(previous);
        }
        return new JwksDocument { Keys = keys };
    }

    // Null when nothing is stored under the name; throws when something is stored but isn't a P-256 key.
    private OidcJwk? Read(string name)
    {
        byte[]? stored = _keys.GetNamedKey(name);
        if (stored is null || stored.Length == 0)
        {
            return null;
        }
        try
        {
            using ECDsa key = ECDsa.Create();
            key.ImportFromPem(Encoding.UTF8.GetString(stored));
            return OidcJwk.For(key);
        }
        catch (Exception e) when (e is ArgumentException || e is CryptographicException)
        {
            throw new InvalidOperationException($"The key stored under '{name}' is not a P-256 EC key PEM.");
        }
    }
}
