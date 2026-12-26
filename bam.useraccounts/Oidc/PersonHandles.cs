using Bam.Protocol.Data;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Tells client authentication whether an actor client's key is a person's (bam.useraccounts#158).  An actor client
/// authenticates with the key set registered under its client id; on a host that keeps people's key sets in the same
/// store, a person who holds that handle holds that key set.
/// </summary>
public interface IPersonHandles
{
    /// <summary>Whether a person holds the handle and the key the client would authenticate with is theirs.</summary>
    /// <param name="handle">The client id, as a handle.</param>
    /// <param name="actorKeyFingerprint">The fingerprint of the ECC key the client's key set holds.</param>
    /// <returns>True when the key is a person's, or when that can't be ruled out.</returns>
    bool HoldsTheKey(string handle, string actorKeyFingerprint);
}

/// <summary>
/// <see cref="IPersonHandles"/> over the account site's stores.  A person holds a handle when it has a passkey or a person
/// profile; the profile counts too because a key set can outlive its last passkey, and an agent profile doesn't, since an
/// actor client may be an agent.  The key is theirs when the account site's key set for the handle has the same ECC key.
/// On a host whose OpenID registry keeps its own actor key sets, a stranger who signs up with an actor client's id holds a
/// different key, so the real client isn't locked out; on a host sharing one store, the keys match and the client is refused.
/// </summary>
public sealed class AccountPersonHandles : IPersonHandles
{
    private readonly IProfileRepository? _profiles;
    private readonly IPasskeyCredentialRepository? _credentials;
    private readonly IPublicKeySetResolver? _accountKeys;

    /// <summary>Reads the account site's stores, any of which may be missing.</summary>
    /// <param name="profiles">Person profiles; null when the host has none.</param>
    /// <param name="credentials">Passkeys; null when the host has none.</param>
    /// <param name="accountKeys">The account site's key sets; null when it can't be asked, which counts any held handle's key as the person's.</param>
    public AccountPersonHandles(IProfileRepository? profiles, IPasskeyCredentialRepository? credentials, IPublicKeySetResolver? accountKeys)
    {
        _profiles = profiles;
        _credentials = credentials;
        _accountKeys = accountKeys;
    }

    /// <inheritdoc />
    public bool HoldsTheKey(string handle, string actorKeyFingerprint)
    {
        bool held = (_credentials is not null && _credentials.FindByHandle(handle).Count > 0)
            || (_profiles is not null && _profiles.FindPersonByHandle(handle) is not null);
        if (!held)
        {
            return false;
        }
        if (_accountKeys is null)
        {
            return true;
        }
        PublicKeySetData? theirs = _accountKeys.ResolveByHandle(handle);
        return theirs is not null && !string.IsNullOrEmpty(theirs.PublicEccKey)
            && string.Equals(PublicKeyFingerprint.Of(theirs.PublicEccKey), actorKeyFingerprint, StringComparison.Ordinal);
    }
}
