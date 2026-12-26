using Bam.Encryption.Cose;
using Microsoft.Extensions.Configuration;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Settings for an owner-only admin sign-in with one pinned passkey (moved from airroamer's Server1#226/#325 so every
/// product's admin page signs in the same way, bam.useraccounts#86).  The owner's passkey lives at the RP id named
/// here (whoiam.is). A product on another host signs in from one of <see cref="RelatedOrigins"/>; the RP id's own host
/// (or a subdomain of it) signs in from one of <see cref="AllowedOrigins"/> (bam.useraccounts#183).
/// </summary>
public sealed class AdminPasskeySettings
{
    /// <summary>The configuration section a host reads these from by default, e.g. <c>AdminPasskey__RpId</c>.</summary>
    public const string SectionName = "AdminPasskey";

    /// <summary>The RP id the pinned passkey was registered at.</summary>
    public string? RpId { get; set; }

    /// <summary>The RP name shown by the browser.</summary>
    public string RpName { get; set; } = "whoiam.is";

    /// <summary>This product's origins, which the RP id lists as related origins.  None may be on the RP id's host.</summary>
    public List<string> RelatedOrigins { get; set; } = new List<string>();

    /// <summary>
    /// Origins on the RP id's own host or a subdomain of it, e.g. <c>https://test.whoiam.is</c> when the admin page runs
    /// at the RP id itself.  Empty by default: nothing is assumed from <see cref="RpId"/>.
    /// </summary>
    public List<string> AllowedOrigins { get; set; } = new List<string>();

    /// <summary>Whether the authenticator must verify the user (PIN or biometric).  On by default.</summary>
    public bool RequireUserVerification { get; set; } = true;

    /// <summary>Where the pinned credential's signature counter is kept, relative to the content root.</summary>
    public string CounterDirectory { get; set; } = "data/admin-passkey-counters";

    /// <summary>The pinned credential, or null when none is pinned and passkey sign-in is off.</summary>
    public PinnedPasskeyCredential? Credential { get; set; }

    /// <summary>
    /// Reads the settings from a configuration section.  A host passes every key through, so a level with no pin
    /// gets the credential keys present but blank: a blank credential id means no pin, whatever the other keys say.
    /// <c>Credential:Algorithm</c> takes the COSE number (<c>-7</c>) or its name (<c>ES256</c>).
    /// </summary>
    /// <param name="section">The section, usually <c>configuration.GetSection(SectionName)</c>.</param>
    /// <returns>The settings.</returns>
    /// <exception cref="InvalidOperationException">A value is set but can't be read.</exception>
    public static AdminPasskeySettings Read(IConfiguration section)
    {
        ArgumentNullException.ThrowIfNull(section);
        string name = section is IConfigurationSection named ? named.Path : SectionName;
        AdminPasskeySettings settings = new AdminPasskeySettings();
        if (!string.IsNullOrWhiteSpace(section["RpId"]))
        {
            settings.RpId = section["RpId"];
        }
        if (!string.IsNullOrWhiteSpace(section["RpName"]))
        {
            settings.RpName = section["RpName"]!;
        }
        if (!string.IsNullOrWhiteSpace(section["CounterDirectory"]))
        {
            settings.CounterDirectory = section["CounterDirectory"]!;
        }
        string? verification = section["RequireUserVerification"];
        if (!string.IsNullOrWhiteSpace(verification))
        {
            settings.RequireUserVerification = bool.TryParse(verification, out bool required)
                ? required
                : throw new InvalidOperationException($"{name}:RequireUserVerification '{verification}' is not true or false.");
        }

        settings.RelatedOrigins.AddRange(ReadList(section.GetSection(nameof(RelatedOrigins))));
        settings.AllowedOrigins.AddRange(ReadList(section.GetSection(nameof(AllowedOrigins))));

        IConfigurationSection credential = section.GetSection(nameof(Credential));
        if (!string.IsNullOrWhiteSpace(credential["CredentialId"]))
        {
            settings.Credential = new PinnedPasskeyCredential
            {
                Name = credential["Name"] ?? string.Empty,
                CredentialId = credential["CredentialId"]!,
                UserHandle = credential["UserHandle"] ?? string.Empty,
                PublicKeyPem = credential["PublicKeyPem"] ?? string.Empty,
                Algorithm = ReadAlgorithm(credential["Algorithm"], name),
                RpId = credential["RpId"] ?? string.Empty,
            };
        }

        return settings;
    }

    private static IEnumerable<string> ReadList(IConfigurationSection list) =>
        list.GetChildren()
            .OrderBy(child => int.TryParse(child.Key, out int index) ? index : int.MaxValue)
            .Where(child => child.Value is not null)
            .Select(child => child.Value!);

    private static CoseAlgorithm ReadAlgorithm(string? value, string name)
    {
        if (string.IsNullOrWhiteSpace(value))
        {
            return CoseAlgorithm.ES256;
        }
        // Enum.TryParse reads the number (-7) as well as the name (ES256); IsDefined refuses a number that isn't one.
        return Enum.TryParse(value.Trim(), ignoreCase: true, out CoseAlgorithm algorithm) && Enum.IsDefined(algorithm)
            ? algorithm
            : throw new InvalidOperationException($"{name}:Credential:Algorithm '{value}' is not a COSE algorithm.");
    }
}
