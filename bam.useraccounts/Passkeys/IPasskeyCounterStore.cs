namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The last signature counter accepted for each pinned credential (bam.useraccounts#43).  A host with no account
/// store still has to remember the counter, or a cloned authenticator could replay a lower one.
/// </summary>
public interface IPasskeyCounterStore
{
    /// <summary>The last counter accepted for the credential, or 0 when none has been.</summary>
    /// <param name="credentialId">The base64url credential id.</param>
    long Read(string credentialId);

    /// <summary>
    /// Moves the credential's counter from <paramref name="expected"/> to <paramref name="next"/>, only if it is
    /// still <paramref name="expected"/>.  Returns false, changing nothing, when another sign-in moved it first or
    /// the store could not be written.
    /// </summary>
    /// <param name="credentialId">The base64url credential id.</param>
    /// <param name="expected">The counter the sign-in was verified against.</param>
    /// <param name="next">The counter the authenticator reported.</param>
    bool TryAdvance(string credentialId, long expected, long next);
}
