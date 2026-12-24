namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Whether a person still holds a passkey: the one predicate the cookie session, consent and the
/// token endpoint share, so a change to what "held" means reaches every path that issues on it
/// (bam.useraccounts#144 review).
/// </summary>
public static class PasskeyHold
{
    /// <summary>Whether <paramref name="personHandle"/> still holds an active passkey with this credential id.</summary>
    /// <param name="credentials">The credential repository.</param>
    /// <param name="personHandle">The person's handle.</param>
    /// <param name="credentialId">The credential id.</param>
    /// <returns>True when the credential exists, isn't pending and belongs to the person.</returns>
    public static bool StillHeld(this IPasskeyCredentialRepository credentials, string personHandle, string credentialId)
    {
        ArgumentNullException.ThrowIfNull(credentials);
        if (string.IsNullOrEmpty(personHandle) || string.IsNullOrEmpty(credentialId))
        {
            return false;
        }

        PasskeyCredentialData? credential = credentials.FindByCredentialId(credentialId);
        return credential is not null && !credential.Pending && string.Equals(credential.PersonHandle, personHandle, StringComparison.Ordinal);
    }
}
