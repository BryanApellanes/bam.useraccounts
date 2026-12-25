using Bam.Protocol;

namespace Bam.UserAccounts.Oidc;

/// <summary>Whether an end-session request can be honoured.</summary>
public enum EndSessionCheckKind
{
    /// <summary>Valid: sign the person out, then go to <see cref="EndSessionCheck.NextUrl"/>.</summary>
    Valid,

    /// <summary>Refused: say why on the provider, sign nobody out and redirect nowhere.</summary>
    Invalid,
}

/// <summary>
/// The outcome of checking an RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0;
/// bam.useraccounts#161).
/// </summary>
public sealed record EndSessionCheck
{
    /// <summary>Valid or refused.</summary>
    public required EndSessionCheckKind Kind { get; init; }

    /// <summary>The error code when refused.</summary>
    public string? Error { get; init; }

    /// <summary>Why it was refused, for the page that says so.</summary>
    public string? ErrorDescription { get; init; }

    /// <summary>The client named by <c>id_token_hint</c> or <c>client_id</c>, when either was sent.</summary>
    public OidcClientRecord? Client { get; init; }

    /// <summary>True when the request carried an <c>id_token_hint</c> this provider issued.</summary>
    public bool HasHint { get; init; }

    /// <summary>The hint's <c>sub</c>: whose sign-in the client is ending.</summary>
    public string? HintSubject { get; init; }

    /// <summary>The client's registered <c>post_logout_redirect_uri</c>, when it sent one that matched.</summary>
    public string? RedirectUri { get; init; }

    /// <summary>The client's <c>state</c>, returned with <see cref="RedirectUri"/>.</summary>
    public string? State { get; init; }

    /// <summary>
    /// Where to go after signing out: <see cref="RedirectUri"/> with <c>state</c>, or
    /// <paramref name="signedOutUrl"/>, the provider's own signed-out page, when the client gave none.
    /// </summary>
    /// <param name="signedOutUrl">The provider's signed-out page.</param>
    /// <returns>The URL.</returns>
    public string NextUrl(string signedOutUrl)
    {
        if (RedirectUri is null)
        {
            return signedOutUrl;
        }

        return State is null
            ? RedirectUri
            : RedirectUri + (RedirectUri.Contains('?', StringComparison.Ordinal) ? "&" : "?") + "state=" + Uri.EscapeDataString(State);
    }

    /// <summary>Whether the request proves it ends <paramref name="handle"/>'s own sign-in, so it needn't ask the person.</summary>
    /// <param name="handle">The signed-in person.</param>
    /// <returns>True when the hint names that person.</returns>
    public bool EndsSignInOf(string handle) => HasHint && string.Equals(HintSubject, handle, StringComparison.Ordinal);

    internal static EndSessionCheck Refused(string description) => new EndSessionCheck
    {
        Kind = EndSessionCheckKind.Invalid,
        Error = AuthorizationErrors.InvalidRequest,
        ErrorDescription = description,
    };
}

/// <summary>
/// Checks an RP-initiated logout request (OpenID Connect RP-Initiated Logout 1.0 section 2;
/// bam.useraccounts#161).  <c>id_token_hint</c> must be an ID token this provider signed for a client
/// it knows; its expiry is ignored, since a client ends sign-ins whose tokens have long expired.
/// <c>client_id</c>, when sent with it, must be the hint's audience.  A <c>post_logout_redirect_uri</c>
/// needs one of the two to name the client, and must be one of that client's
/// <see cref="OidcClientRecord.PostLogoutRedirectUris"/> exactly; a registered client has none, so it
/// always ends on the provider's signed-out page.  Anything else is refused without redirecting, so a
/// logout link can never send someone to a page the client didn't register.  <c>logout_hint</c> and
/// <c>ui_locales</c> are accepted and ignored.
/// </summary>
public sealed class EndSessionRequestValidator
{
    /// <summary>The longest <c>id_token_hint</c> accepted, well above any ID token this provider signs.</summary>
    public const int MaxHintLength = 8192;

    /// <summary>The longest of any other parameter.</summary>
    public const int MaxParameterLength = 2048;

    private static readonly string[] Parameters = { "id_token_hint", "client_id", "post_logout_redirect_uri", "state", "logout_hint", "ui_locales" };

    private readonly IOidcClientStore _clients;
    private readonly OidcSigningKeys _keys;
    private readonly OidcIssuerOptions _options;

    /// <summary>Creates the validator.</summary>
    /// <param name="clients">The clients.</param>
    /// <param name="keys">The issuer's keys, to verify <c>id_token_hint</c>.</param>
    /// <param name="options">The issuer options.</param>
    public EndSessionRequestValidator(IOidcClientStore clients, OidcSigningKeys keys, OidcIssuerOptions options)
    {
        _clients = clients ?? throw new ArgumentNullException(nameof(clients));
        _keys = keys ?? throw new ArgumentNullException(nameof(keys));
        _options = options ?? throw new ArgumentNullException(nameof(options));
    }

    /// <summary>Checks the request's parameters (the query for a GET, the form for a POST).</summary>
    /// <param name="parameters">The parameters, each with every value it was sent with.</param>
    /// <returns>The outcome.</returns>
    public async Task<EndSessionCheck> ValidateAsync(IReadOnlyDictionary<string, IReadOnlyList<string>> parameters)
    {
        ArgumentNullException.ThrowIfNull(parameters);
        foreach (string name in Parameters)
        {
            if (parameters.TryGetValue(name, out IReadOnlyList<string>? values))
            {
                if (values.Count > 1)
                {
                    return EndSessionCheck.Refused($"{name} is repeated.");
                }

                int longest = name == "id_token_hint" ? MaxHintLength : MaxParameterLength;
                if (values.Count == 1 && values[0].Length > longest)
                {
                    return EndSessionCheck.Refused($"{name} is too long.");
                }
            }
        }

        string? hint = One(parameters, "id_token_hint");
        string? clientId = One(parameters, "client_id");
        string? redirectUri = One(parameters, "post_logout_redirect_uri");
        string? state = One(parameters, "state");

        string? subject = null;
        if (hint is not null)
        {
            CompactJws? token = _keys.Verify(hint, OidcTokenIssuer.IdTokenType);
            string? audience = token?.PayloadString("aud");
            subject = token?.PayloadString("sub");
            if (token is null || token.PayloadString("iss") != _options.Issuer || string.IsNullOrEmpty(audience) || string.IsNullOrEmpty(subject))
            {
                return EndSessionCheck.Refused("id_token_hint isn't an ID token this provider issued.");
            }

            if (clientId is not null && !string.Equals(clientId, audience, StringComparison.Ordinal))
            {
                return EndSessionCheck.Refused("client_id isn't the client id_token_hint was issued to.");
            }

            clientId = audience;
        }

        OidcClientRecord? client = null;
        if (clientId is not null)
        {
            client = await _clients.FindAsync(clientId).ConfigureAwait(false);
            if (client is null || client.Blocked)
            {
                return EndSessionCheck.Refused("The client isn't known to this provider.");
            }
        }

        if (redirectUri is not null)
        {
            if (client is null)
            {
                return EndSessionCheck.Refused("post_logout_redirect_uri needs id_token_hint or client_id to say which client it belongs to.");
            }

            if (!client.AllowsAfterLogout(redirectUri))
            {
                return EndSessionCheck.Refused("post_logout_redirect_uri isn't registered for this client.");
            }
        }

        return new EndSessionCheck
        {
            Kind = EndSessionCheckKind.Valid,
            Client = client,
            HasHint = hint is not null,
            HintSubject = subject,
            RedirectUri = redirectUri,
            State = redirectUri is null ? null : state,
        };
    }

    private static string? One(IReadOnlyDictionary<string, IReadOnlyList<string>> parameters, string name)
    {
        return parameters.TryGetValue(name, out IReadOnlyList<string>? values) && values.Count == 1 && values[0].Length > 0 ? values[0] : null;
    }
}
