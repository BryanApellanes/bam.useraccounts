using System.Security.Cryptography;
using System.Text;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// PKCE (RFC 7636), S256 only: <c>plain</c> is never accepted (threeheadz-tracker#84, threat
/// "PKCE downgrade").
/// </summary>
public static class PkceVerifier
{
    /// <summary>The only method the provider accepts.</summary>
    public const string S256 = "S256";

    /// <summary>Whether <paramref name="challenge"/> has the shape of an S256 challenge: 43 base64url characters (a SHA-256).</summary>
    /// <param name="challenge">The request's <c>code_challenge</c>.</param>
    /// <returns>True when well formed.</returns>
    public static bool IsChallenge(string? challenge)
    {
        return challenge is not null && challenge.Length == 43 && challenge.All(IsBase64Url);
    }

    /// <summary>Whether <paramref name="verifier"/> is a well-formed verifier: 43 to 128 unreserved characters.</summary>
    /// <param name="verifier">The token request's <c>code_verifier</c>.</param>
    /// <returns>True when well formed.</returns>
    public static bool IsVerifier(string? verifier)
    {
        return verifier is not null && verifier.Length >= 43 && verifier.Length <= 128 && verifier.All(IsUnreserved);
    }

    /// <summary>Whether <c>BASE64URL(SHA256(verifier))</c> equals <paramref name="challenge"/>, compared in constant time.</summary>
    /// <param name="verifier">The verifier.</param>
    /// <param name="challenge">The challenge bound into the code.</param>
    /// <returns>True when the verifier is well formed and matches.</returns>
    public static bool Matches(string? verifier, string? challenge)
    {
        if (!IsVerifier(verifier) || !IsChallenge(challenge))
        {
            return false;
        }
        byte[] computed = Encoding.ASCII.GetBytes(Challenge(verifier!));
        byte[] expected = Encoding.ASCII.GetBytes(challenge!);
        return CryptographicOperations.FixedTimeEquals(computed, expected);
    }

    /// <summary>The S256 challenge for a verifier.</summary>
    /// <param name="verifier">The verifier.</param>
    /// <returns><c>BASE64URL(SHA256(ASCII(verifier)))</c>.</returns>
    public static string Challenge(string verifier)
    {
        ArgumentNullException.ThrowIfNull(verifier);
        return Base64UrlEncoder.Default.Encode(SHA256.HashData(Encoding.ASCII.GetBytes(verifier)));
    }

    internal static bool IsBase64Url(char c)
    {
        return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
    }

    private static bool IsUnreserved(char c)
    {
        return IsBase64Url(c) || c == '.' || c == '~';
    }
}
