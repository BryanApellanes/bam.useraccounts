using System.Security.Cryptography;
using System.Text;
using Bam.Encryption;
using Bam.Logging;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// The issuer's signing keys in <see cref="INamedKeyStorage"/>: the current one and, during a
/// rotation, the previous one (threeheadz-tracker#84, design A10).  This story publishes them
/// (JWKS); signing with them and staged rotation come with bam.useraccounts#111 and #112.
/// <para>
/// The published JWKS is derived from storage at most once per <see cref="CacheWindow"/> (60
/// seconds, or <see cref="OidcIssuerOptions.MetadataMaxAge"/> when shorter), so the anonymous
/// JWKS route never reads and parses the private keys per request, and a rotation still shows
/// without a restart (bam.useraccounts#123 security review).
/// </para>
/// </summary>
public sealed class OidcSigningKeys
{
    /// <summary>The longest the derived JWKS is kept before storage is read again.</summary>
    public static readonly TimeSpan LongestCacheWindow = TimeSpan.FromSeconds(60);

    private readonly INamedKeyStorage _keys;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;
    private readonly object _lock = new object();
    private JwksDocument? _cached;
    private DateTimeOffset _cachedUntil;

    /// <summary>Creates the key reader.</summary>
    /// <param name="keys">Where the keys are kept, as PEM bytes.</param>
    /// <param name="options">The key names, cache age and whether a missing key may be created.</param>
    /// <param name="clock">The clock for the JWKS cache; the system clock when null.</param>
    public OidcSigningKeys(INamedKeyStorage keys, OidcIssuerOptions options, TimeProvider? clock = null)
    {
        ArgumentNullException.ThrowIfNull(keys);
        ArgumentNullException.ThrowIfNull(options);
        _keys = keys;
        _options = options;
        _clock = clock ?? TimeProvider.System;
    }

    /// <summary>How long a derived JWKS is served before storage is read again.</summary>
    public TimeSpan CacheWindow => _options.MetadataMaxAge < LongestCacheWindow ? _options.MetadataMaxAge : LongestCacheWindow;

    /// <summary>
    /// Makes sure a usable current key exists: a P-256 key with its private part.  Creates one
    /// when none is stored and <see cref="OidcIssuerOptions.CreateSigningKeyIfMissing"/> allows
    /// it, and logs a warning when it does.  Reads storage every time (it runs at start).
    /// </summary>
    /// <returns>Why there is no usable key, or <c>null</c> when there is one.</returns>
    public string? EnsureCurrent()
    {
        lock (_lock)
        {
            byte[]? stored = _keys.GetNamedKey(_options.SigningKeyName);
            if ((stored is null || stored.Length == 0) && _options.CreateSigningKeyIfMissing)
            {
                using ECDsa created = ECDsa.Create(ECCurve.NamedCurves.nistP256);
                if (!_keys.SaveNamedKey(_options.SigningKeyName, Encoding.UTF8.GetBytes(created.ExportPkcs8PrivateKeyPem())))
                {
                    return $"The OpenID signing key '{_options.SigningKeyName}' could not be saved.";
                }
                Log.Warn("Created a new OpenID signing key under '{0}' for {1} (CreateSigningKeyIfMissing is on; tokens signed by any earlier key under that name stop verifying)", _options.SigningKeyName, _options.Issuer);
                _cached = null;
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

    /// <summary>The current signing key's public JWK, read from storage.</summary>
    /// <returns>The JWK.</returns>
    /// <exception cref="InvalidOperationException">No usable key (P-256 with its private part) is stored under the current name.</exception>
    public OidcJwk Current()
    {
        return Read(_options.SigningKeyName, requirePrivate: true)
            ?? throw new InvalidOperationException($"No OpenID signing key is stored under '{_options.SigningKeyName}'; provision a P-256 key PEM in INamedKeyStorage, or turn on CreateSigningKeyIfMissing on dev and test.");
    }

    /// <summary>
    /// The JWKS to publish: the current key, then the previous key when one is stored and differs.
    /// A previous key that cannot be read is left out (and logged) rather than failing the
    /// document; it only has to be published, so a public-only previous key is fine.  Served from
    /// memory for <see cref="CacheWindow"/> after it is derived.
    /// </summary>
    /// <returns>The document.</returns>
    /// <exception cref="InvalidOperationException">The current key is missing or unusable.</exception>
    public JwksDocument Jwks()
    {
        lock (_lock)
        {
            DateTimeOffset now = _clock.GetUtcNow();
            if (_cached is not null && now < _cachedUntil)
            {
                return _cached;
            }
            JwksDocument document = Derive();
            _cached = document;
            _cachedUntil = now + CacheWindow;
            return document;
        }
    }

    private JwksDocument Derive()
    {
        OidcJwk current = Current();
        List<OidcJwk> keys = new List<OidcJwk> { current };
        OidcJwk? previous = null;
        try
        {
            previous = Read(_options.PreviousSigningKeyName, requirePrivate: false);
        }
        catch (InvalidOperationException)
        {
            Log.Warn("The previous OpenID signing key under '{0}' can't be read and is left out of the JWKS; tokens it signed will stop verifying", _options.PreviousSigningKeyName);
            previous = null;
        }
        if (previous is not null && previous.Kid != current.Kid)
        {
            keys.Add(previous);
        }
        return new JwksDocument { Keys = keys };
    }

    // Null when nothing is stored under the name; throws when something is stored but isn't a
    // P-256 key, or (for a key that must sign) carries no private part.
    private OidcJwk? Read(string name, bool requirePrivate)
    {
        byte[]? stored = _keys.GetNamedKey(name);
        if (stored is null || stored.Length == 0)
        {
            return null;
        }
        using ECDsa key = ECDsa.Create();
        OidcJwk jwk;
        try
        {
            key.ImportFromPem(Encoding.UTF8.GetString(stored));
            jwk = OidcJwk.For(key);
        }
        catch (Exception e) when (e is ArgumentException || e is CryptographicException)
        {
            throw new InvalidOperationException($"The key stored under '{name}' is not a P-256 EC key PEM.");
        }
        if (requirePrivate && !HasPrivatePart(key))
        {
            throw new InvalidOperationException($"The key stored under '{name}' has no private part, so it can't sign; store the key pair, not only its public key.");
        }
        return jwk;
    }

    private static bool HasPrivatePart(ECDsa key)
    {
        try
        {
            ECParameters parameters = key.ExportParameters(true);
            bool present = parameters.D is not null && parameters.D.Length > 0;
            if (parameters.D is not null)
            {
                CryptographicOperations.ZeroMemory(parameters.D);
            }
            return present;
        }
        catch (CryptographicException)
        {
            return false;
        }
    }
}
