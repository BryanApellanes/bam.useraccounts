using Bam.Encryption;
using Bam.Encryption.Cose;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// One passkey a host accepts without an account store (bam.useraccounts#43): its credential id, public key,
/// algorithm and RP id, set in configuration.  airroamer.co pins the owner's whoiam.is passkey this way, in the same
/// spirit as an <c>AdmittedHandles</c> <c>handle@fingerprint</c> entry.  Used by <see cref="PinnedPasskeySignIn"/>.
/// </summary>
public sealed class PinnedPasskeyCredential
{
    /// <summary>The name a successful sign-in reports as its person handle, e.g. <c>owner</c>.</summary>
    public string Name { get; set; } = null!;

    /// <summary>The credential id, base64url, as the authenticator reports it.</summary>
    public string CredentialId { get; set; } = null!;

    /// <summary>
    /// The user handle (WebAuthn <c>user.id</c>), base64url, that the credential was registered with.  A
    /// discoverable passkey returns it with every assertion, and an assertion whose user handle differs is refused.
    /// </summary>
    public string UserHandle { get; set; } = null!;

    /// <summary>The credential's public key, PEM.</summary>
    public string PublicKeyPem { get; set; } = null!;

    /// <summary>The credential's COSE algorithm.</summary>
    public CoseAlgorithm Algorithm { get; set; } = CoseAlgorithm.ES256;

    /// <summary>The RP id the credential was registered for, e.g. <c>whoiam.is</c>; must equal <see cref="PasskeyOptions.RpId"/>.</summary>
    public string RpId { get; set; } = null!;

    /// <summary>
    /// Checks the pinned credential is complete and agrees with the relying-party options: a name, a base64url
    /// credential id, a base64url user handle, a supported algorithm, a PEM that parses as a public (not private) key of that algorithm's
    /// type, and an RP id equal to <paramref name="options"/>' RP id.
    /// </summary>
    /// <param name="options">The relying-party options the credential is verified under.</param>
    /// <exception cref="ArgumentException">The pinned credential is not valid.</exception>
    public void Validate(PasskeyOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (string.IsNullOrWhiteSpace(Name))
        {
            throw new ArgumentException("PinnedPasskeyCredential.Name is required.");
        }
        if (string.IsNullOrWhiteSpace(CredentialId) || PasskeyEncoding.TryDecode(CredentialId) is not { Length: > 0 })
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' CredentialId must be base64url.");
        }
        if (string.IsNullOrWhiteSpace(UserHandle) || PasskeyEncoding.TryDecode(UserHandle) is not { Length: > 0 })
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' UserHandle must be base64url.");
        }
        if (!CoseAlgorithms.IsSupported((long)Algorithm))
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' Algorithm {Algorithm} is not supported.");
        }
        IPublicKey key;
        try
        {
            key = CoseAlgorithms.KeyType(Algorithm) == CoseAlgorithms.KeyTypeRsa ? new RsaPublicKey(PublicKeyPem) : new EccPublicKey(PublicKeyPem);
        }
        catch (Exception e)
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' PublicKeyPem does not parse as a {Algorithm} public key: {e.Message}");
        }
        if (key.Value is null || key.Value.IsPrivate)
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' PublicKeyPem must be a public key.");
        }
        if (!string.Equals(RpId, options.RpId, StringComparison.Ordinal))
        {
            throw new ArgumentException($"PinnedPasskeyCredential '{Name}' RpId '{RpId}' is not the options' RP id '{options.RpId}'.");
        }
    }

    /// <summary>The credential as the assertion verifier reads it, with the given stored sign counter.</summary>
    internal PasskeyCredentialData ToCredentialData(long signCount, DateTime createdUtc)
    {
        return new PasskeyCredentialData
        {
            PersonHandle = Name,
            CredentialId = CredentialId,
            UserHandle = UserHandle,
            PublicKeyPem = PublicKeyPem,
            Algorithm = (long)Algorithm,
            SignCount = signCount,
            CreatedUtc = createdUtc
        };
    }
}
