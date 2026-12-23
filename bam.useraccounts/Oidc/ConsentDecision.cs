namespace Bam.UserAccounts.Oidc;

/// <summary>Whether a signed-in person has already approved what a client asks for.</summary>
public enum ConsentAnswer
{
    /// <summary>Approved before for this client, resource and scopes: issue the code.</summary>
    Approved,

    /// <summary>The person has to be asked.</summary>
    Ask,
}

/// <summary>
/// Decides whether the authorize endpoint may issue a code without asking (design A11).  The
/// consent screen and its store come with bam.sites#193; until then the default,
/// <see cref="ConsentNotAvailable"/>, always says <see cref="ConsentAnswer.Ask"/> and the
/// endpoint answers <c>consent_required</c>, so no code is issued without a person's approval.
/// </summary>
public interface IConsentDecision
{
    /// <summary>Decides for one request.</summary>
    /// <param name="handle">The signed-in person.</param>
    /// <param name="request">The validated request.</param>
    /// <returns>The answer.</returns>
    Task<ConsentAnswer> DecideAsync(string handle, AuthorizationRequest request);
}

/// <summary>The default decision until the consent screen exists: always ask.</summary>
public sealed class ConsentNotAvailable : IConsentDecision
{
    /// <inheritdoc />
    public Task<ConsentAnswer> DecideAsync(string handle, AuthorizationRequest request)
    {
        return Task.FromResult(ConsentAnswer.Ask);
    }
}
