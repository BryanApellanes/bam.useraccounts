using System.Diagnostics.CodeAnalysis;
using System.Security.Cryptography;
using Bam.Encryption.WebAuthn;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The ceremony id every passkey begin issues (16 random bytes, base64url, 22 characters), and the shape check every
/// completion applies before it looks anything up, so a malformed id never reaches the challenge store.  Shared by
/// <see cref="PasskeyCeremony"/>, <see cref="PinnedPasskeySignIn"/> (bam.useraccounts#175), <see cref="KeySetHandover"/>
/// and <see cref="KeySetRecovery"/> (bam.useraccounts#177).
/// </summary>
internal static class PasskeyCeremonyId
{
    /// <summary>The length of an issued id.</summary>
    public const int Length = 22;

    /// <summary>Makes a new ceremony id.</summary>
    /// <returns>The id.</returns>
    public static string New()
    {
        return Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(16));
    }

    /// <summary>Whether the id has the shape <see cref="New"/> issues.</summary>
    /// <param name="ceremonyId">The id a completion carries.</param>
    /// <returns>True for 22 base64url characters.</returns>
    public static bool IsWellFormed([NotNullWhen(true)] string? ceremonyId)
    {
        return ceremonyId is { Length: Length } && ceremonyId.All(c => (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_');
    }
}
