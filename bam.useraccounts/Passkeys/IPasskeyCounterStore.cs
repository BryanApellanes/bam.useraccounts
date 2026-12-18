namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// The last signature counter accepted for each pinned credential (bam.useraccounts#43).  A host with no account
/// store still has to remember the counter, or a cloned authenticator could replay a lower one.
/// </summary>
public interface IPasskeyCounterStore
{
    /// <summary>
    /// The last counter accepted for the credential, or 0 when none has been.  Throws when the store can't be read
    /// or holds a value that isn't a counter; it never reports 0 for a counter it couldn't read.
    /// </summary>
    /// <param name="credentialId">The base64url credential id.</param>
    long Read(string credentialId);

    /// <summary>
    /// Moves the credential's counter from <paramref name="expected"/> to <paramref name="next"/>, only if it is
    /// still <paramref name="expected"/>.  Returns false, changing nothing, only when the counter is no longer
    /// <paramref name="expected"/>.  Throws, leaving the old counter in place, when the store can't be read or
    /// written or another writer holds the counter right now: neither is a moved counter, and callers report the two
    /// differently.
    /// </summary>
    /// <param name="credentialId">The base64url credential id.</param>
    /// <param name="expected">The counter the sign-in was verified against.</param>
    /// <param name="next">The counter the authenticator reported.</param>
    bool TryAdvance(string credentialId, long expected, long next);
}
