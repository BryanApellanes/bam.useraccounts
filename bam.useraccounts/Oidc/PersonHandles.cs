using Bam.Protocol.Data;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Tells client authentication whether a person holds a handle, so an actor client whose id a person took is refused
/// (bam.useraccounts#158).  An actor client authenticates with the key set registered under its client id; on a host
/// that keeps people's key sets in the same registry, a person who holds that handle would hold that key set.
/// </summary>
public interface IPersonHandles
{
    /// <summary>Whether a person holds the handle.</summary>
    /// <param name="handle">The normalized handle.</param>
    /// <returns>True when a person holds it.</returns>
    bool HeldByAPerson(string handle);
}

/// <summary>
/// <see cref="IPersonHandles"/> over the account site's stores: a person holds a handle when it has a passkey or a person
/// profile.  The profile counts too because a key set can outlive its last passkey.  An agent profile doesn't count: an
/// actor client may be an agent with a profile under its own id.
/// </summary>
public sealed class AccountPersonHandles : IPersonHandles
{
    private readonly IProfileRepository? _profiles;
    private readonly IPasskeyCredentialRepository? _credentials;

    /// <summary>Reads both stores, either of which may be missing.</summary>
    /// <param name="profiles">Person profiles; null when the host has none.</param>
    /// <param name="credentials">Passkeys; null when the host has none.</param>
    public AccountPersonHandles(IProfileRepository? profiles, IPasskeyCredentialRepository? credentials)
    {
        _profiles = profiles;
        _credentials = credentials;
    }

    /// <inheritdoc />
    public bool HeldByAPerson(string handle)
    {
        return (_credentials is not null && _credentials.FindByHandle(handle).Count > 0)
            || (_profiles is not null && _profiles.FindPersonByHandle(handle) is not null);
    }
}
