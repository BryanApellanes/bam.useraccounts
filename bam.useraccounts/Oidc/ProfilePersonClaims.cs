using Bam.Protocol.Data;
using Bam.Protocol.Data.Profile;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Reads a person's display name and email from the profile repository for ID tokens and userinfo
/// (bam.useraccounts#111): the name from their profile (by profile handle, then person handle, as
/// <c>PasskeyAccountConfirmation</c> resolves it) and the email from their person record.  The
/// <c>profile</c> and <c>email</c> scopes are the person's consent to release them.
/// </summary>
public sealed class ProfilePersonClaims : IOidcPersonClaims
{
    private readonly IProfileRepository _profiles;

    /// <summary>Creates the reader.</summary>
    /// <param name="profiles">The profile repository.</param>
    public ProfilePersonClaims(IProfileRepository profiles)
    {
        ArgumentNullException.ThrowIfNull(profiles);
        _profiles = profiles;
    }

    /// <inheritdoc />
    public OidcPersonClaims? Find(string handle)
    {
        if (string.IsNullOrEmpty(handle))
        {
            return null;
        }

        ProfileData? profile = _profiles.FindProfileByHandle(handle) ?? _profiles.FindProfileByPersonHandle(handle);
        PersonData? person = _profiles.FindPersonByHandle(handle);
        if (profile is null && person is null)
        {
            return null;
        }

        return new OidcPersonClaims(
            string.IsNullOrWhiteSpace(profile?.Name) ? null : profile.Name,
            string.IsNullOrWhiteSpace(person?.Email) ? null : person.Email);
    }
}
