namespace Bam.UserAccounts.Web;

/// <summary>
/// Where <see cref="AccountKeyRingRegistration.AddAccountKeyRing"/> keeps the host's sign-in key ring (the ASP.NET
/// data-protection keys behind the account cookie and antiforgery tokens) and the key that seals it (bam.useraccounts#47).
/// </summary>
/// <remarks>
/// <para>
/// Every new key in the ring is sealed with one AES-256 key through bam.encryption's <c>AtRestValue</c>. That key is made
/// once, on first start, in <see cref="SealKeyDirectory"/> (a <c>FileNamedKeyStorage</c>), and never leaves the host.
/// </para>
/// <para>
/// <b>What sealing protects:</b> a copy of <see cref="Directory"/> taken without <see cref="SealKeyDirectory"/>, such as
/// a backup of the ring alone, holds no usable key; it can't mint or read account cookies. Someone holding both
/// directories, for instance the whole volume when both sit on it, gets the ring in full, exactly as if it were unsealed.
/// Put <see cref="SealKeyDirectory"/> on a different mount from <see cref="Directory"/> when that matters.
/// </para>
/// <para>
/// <b>Fails closed:</b> if the ring already holds a sealed key and the sealing key is missing, the host refuses to start
/// rather than make a new, unsealed or differently sealed ring. Keys written unsealed before (for example by
/// lumberjack.live#138) stay readable; only keys made from now on are sealed.
/// </para>
/// </remarks>
public sealed class AccountKeyRingOptions
{
    /// <summary>The name of the sealing key in <see cref="SealKeyDirectory"/>.</summary>
    public const string SealKeyName = "account-key-ring";

    /// <summary>The absolute directory the ring's key files live in, on the host's data volume.</summary>
    public string Directory { get; set; } = string.Empty;

    /// <summary>The absolute directory the sealing key lives in.  It may be <see cref="Directory"/>'s sibling; see the remarks on what that protects.</summary>
    public string SealKeyDirectory { get; set; } = string.Empty;

    /// <summary>The data-protection application name; fixed per site so every container of the site reads the same ring.</summary>
    public string ApplicationName { get; set; } = string.Empty;

    /// <summary>Throws when a setting is missing or a directory isn't absolute.</summary>
    /// <exception cref="ArgumentException">A setting is missing or a directory is relative.</exception>
    public void Validate()
    {
        RequireAbsolute(Directory, nameof(Directory));
        RequireAbsolute(SealKeyDirectory, nameof(SealKeyDirectory));
        if (string.IsNullOrWhiteSpace(ApplicationName))
        {
            throw new ArgumentException("AccountKeyRingOptions.ApplicationName is required: a fixed name for the site, so every container reads the same ring.", nameof(ApplicationName));
        }
        if (string.Equals(Path.GetFullPath(Directory), Path.GetFullPath(SealKeyDirectory), StringComparison.OrdinalIgnoreCase))
        {
            throw new ArgumentException("AccountKeyRingOptions.SealKeyDirectory must not be the ring's own Directory.", nameof(SealKeyDirectory));
        }
    }

    private static void RequireAbsolute(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value))
        {
            throw new ArgumentException($"AccountKeyRingOptions.{name} must be an absolute path on the host's data volume.", name);
        }
    }
}
