using System.Security.Cryptography;
using System.Text;
using Newtonsoft.Json;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// An EC P-256 public signing key as a JWK in the issuer's JWKS (RFC 7517, RFC 7518 §6.2).
/// Its <see cref="Kid"/> is its RFC 7638 thumbprint (design A10).  Carries no private part.
/// <para>
/// Interim: bam.protocol#315 (part of bam.useraccounts#111) adds the shared <c>Bam.Protocol.Jwk</c>
/// with the same thumbprint rule; this record moves onto it when that merges.
/// </para>
/// </summary>
public sealed record OidcJwk
{
    /// <summary>The key type, always <c>EC</c>.</summary>
    [JsonProperty("kty")]
    public string Kty { get; init; } = "EC";

    /// <summary>The curve, always <c>P-256</c>.</summary>
    [JsonProperty("crv")]
    public string Crv { get; init; } = "P-256";

    /// <summary>The x coordinate, 32 bytes, base64url without padding.</summary>
    [JsonProperty("x")]
    public required string X { get; init; }

    /// <summary>The y coordinate, 32 bytes, base64url without padding.</summary>
    [JsonProperty("y")]
    public required string Y { get; init; }

    /// <summary>The key id: the RFC 7638 thumbprint of the key.</summary>
    [JsonProperty("kid")]
    public required string Kid { get; init; }

    /// <summary>What the key is for, always <c>sig</c>.</summary>
    [JsonProperty("use")]
    public string Use { get; init; } = "sig";

    /// <summary>The algorithm the key signs with, always <c>ES256</c>.</summary>
    [JsonProperty("alg")]
    public string Alg { get; init; } = "ES256";

    /// <summary>Describes the public half of a P-256 key.</summary>
    /// <param name="key">A P-256 key; only its public point is read.</param>
    /// <returns>The JWK.</returns>
    /// <exception cref="ArgumentException">The key is not on P-256.</exception>
    public static OidcJwk For(ECDsa key)
    {
        ArgumentNullException.ThrowIfNull(key);
        ECParameters parameters = key.ExportParameters(false);
        if (!IsP256(parameters.Curve) || parameters.Q.X is null || parameters.Q.Y is null || parameters.Q.X.Length != 32 || parameters.Q.Y.Length != 32)
        {
            throw new ArgumentException("The issuer signing key must be an EC key on P-256.", nameof(key));
        }
        string x = Base64UrlEncoder.Default.Encode(parameters.Q.X);
        string y = Base64UrlEncoder.Default.Encode(parameters.Q.Y);
        return new OidcJwk { X = x, Y = y, Kid = Thumbprint(x, y) };
    }

    /// <summary>
    /// The RFC 7638 thumbprint of a P-256 public key: base64url SHA-256 over its required
    /// members in lexical order with no whitespace.
    /// </summary>
    /// <param name="x">The base64url x coordinate.</param>
    /// <param name="y">The base64url y coordinate.</param>
    /// <returns>The thumbprint, base64url without padding.</returns>
    public static string Thumbprint(string x, string y)
    {
        ArgumentNullException.ThrowIfNull(x);
        ArgumentNullException.ThrowIfNull(y);
        string canonical = "{\"crv\":\"P-256\",\"kty\":\"EC\",\"x\":\"" + x + "\",\"y\":\"" + y + "\"}";
        return Base64UrlEncoder.Default.Encode(SHA256.HashData(Encoding.UTF8.GetBytes(canonical)));
    }

    private static readonly ECCurve P256Explicit = ExplicitP256();

    // A named P-256 curve, or explicit parameters equal to P-256's: bam's own ECC tooling
    // (EccPublicPrivateKeyPair) writes SEC1 PEMs with explicit parameters.
    private static bool IsP256(ECCurve curve)
    {
        if (curve.IsNamed)
        {
            string? value = curve.Oid.Value;
            string? name = curve.Oid.FriendlyName;
            return value == "1.2.840.10045.3.1.7" || name == "nistP256" || name == "ECDSA_P256" || name == "secp256r1";
        }
        if (!curve.IsPrime)
        {
            return false;
        }
        return Same(curve.Prime, P256Explicit.Prime) && Same(curve.A, P256Explicit.A) && Same(curve.B, P256Explicit.B)
            && Same(curve.G.X, P256Explicit.G.X) && Same(curve.G.Y, P256Explicit.G.Y) && Same(curve.Order, P256Explicit.Order)
            && (curve.Cofactor is null || Same(curve.Cofactor, P256Explicit.Cofactor));
    }

    private static bool Same(byte[]? left, byte[]? right)
    {
        return left is not null && right is not null && left.AsSpan().SequenceEqual(right);
    }

    private static ECCurve ExplicitP256()
    {
        using ECDsa reference = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return reference.ExportExplicitParameters(false).Curve;
    }
}

/// <summary>The issuer's JWKS document (RFC 7517 §5).</summary>
public sealed record JwksDocument
{
    /// <summary>The published keys, current first.</summary>
    [JsonProperty("keys")]
    public required IReadOnlyList<OidcJwk> Keys { get; init; }
}
