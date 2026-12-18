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
/// <b>Fails closed:</b> if the ring holds sealed keys, the host opens every one at start and refuses to start when the
/// sealing key is missing or doesn't open them (a wrong key restored, a swapped mount, or a key altered on disk), rather
/// than mint a new key and sign everyone out.  The sealing key is made under an exclusive lock file, so containers starting
/// together on a fresh volume agree on one key; that lock is advisory on Linux and may not hold on NFS or some SMB mounts,
/// so keep <see cref="SealKeyDirectory"/> on a local volume until bam.encryption#65 lands.
/// </para>
/// <para>
/// <b>What it doesn't protect:</b> sealing gives the master keys confidentiality, and authenticates each sealed secret.
/// It doesn't authenticate the rest of a key's XML (its dates) or revocations, so someone who can write
/// <see cref="Directory"/> can still revoke keys or change their dates, signing users out, but can't add a key the host
/// will trust or read one it holds.  The seal binds the site, not the key id, so a sealed secret moved into another key
/// only repeats a key the host already has.
/// </para>
/// <para>
/// <b>Reads only keys it wrote:</b> the ring is read through <see cref="SealedOnlyXmlRepository"/>, which passes a key only
/// when it has exactly the shape this host writes, its one secret sealed inside the descriptor
/// (<see cref="KeyRingXml.IsSealed"/>).  A key in the clear, or one crafted around a copied sealed secret, is ignored on
/// every reload, and a restart refuses to start beside it, so writing to the ring can't add a key the host trusts.
/// Within one host's lifetime the filter checks the shape, not the seal; the seal is checked when the host starts.
/// A ring that already holds unsealed keys (as lumberjack.live#138 leaves it) refuses to start unless
/// <see cref="MigrateUnsealedKeys"/> is set.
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

    /// <summary>
    /// Reseals, in place, the unsealed keys found in the ring at start-up, logging each key's id and creation date, so a ring
    /// written before sealing keeps its sessions.  Off by default.
    /// <b>Warning:</b> while it is set, any unsealed key present at a restart is resealed and trusted, including one a writer
    /// to the volume planted; set it for one deploy, then remove it on the next.
    /// </summary>
    public bool MigrateUnsealedKeys { get; set; }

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
        string ring = Normalized(Directory);
        string seal = Normalized(SealKeyDirectory);
        if (Within(seal, ring) || Within(ring, seal))
        {
            throw new ArgumentException("AccountKeyRingOptions.SealKeyDirectory must be apart from the ring's Directory: neither may be the other or lie inside it.", nameof(SealKeyDirectory));
        }
    }

    private static string Normalized(string path)
    {
        return Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
    }

    // Case-insensitive, so a Windows path differing only in case counts as the same; on Linux that refuses a little more than it must.
    private static bool Within(string path, string directory)
    {
        return string.Equals(path, directory, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(directory + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase)
            || path.StartsWith(directory + Path.AltDirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }

    private static void RequireAbsolute(string value, string name)
    {
        if (string.IsNullOrWhiteSpace(value) || !Path.IsPathFullyQualified(value))
        {
            throw new ArgumentException($"AccountKeyRingOptions.{name} must be an absolute path on the host's data volume.", name);
        }
    }
}
