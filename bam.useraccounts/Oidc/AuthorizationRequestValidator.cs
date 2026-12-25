namespace Bam.UserAccounts.Oidc;

/// <summary>
/// Validates an authorize request in two stages (threeheadz-tracker#84, Recommended Design and
/// threat "redirect URI validation").  First the client and its redirect URI: until both are
/// trusted, an error is shown on the provider and the browser is never redirected.  Then
/// everything else, with errors sent back to the trusted redirect URI.
/// <para>
/// Organization sign-in (<c>tenant</c>, design A13) is refused until bam.protocol#301 lands; so
/// are the <c>prompt</c> values other than <c>none</c>, <c>login</c> and <c>consent</c>
/// (<c>select_account</c>).  A client that asks for them is told so rather than silently given
/// less than it asked for.  <c>max_age</c> and <c>prompt=login</c> ask the person to sign in again
/// (bam.useraccounts#124); <c>prompt=consent</c> asks for consent again (bam.useraccounts#134).
/// </para>
/// </summary>
public sealed class AuthorizationRequestValidator
{
    /// <summary>The longest value accepted for any one parameter.</summary>
    public const int MaxParameterLength = 2048;

    private static readonly string[] Unique =
    {
        "client_id", "redirect_uri", "response_type", "scope", "state", "nonce", "code_challenge", "code_challenge_method",
        "resource", "dpop_jkt", "prompt", "max_age", "response_mode", "tenant", "request", "request_uri"
    };

    private readonly IOidcClientStore _clients;
    private readonly IProtectedResourceRegistry _resources;

    /// <summary>Creates the validator.</summary>
    /// <param name="clients">The provider's clients.</param>
    /// <param name="resources">The provider's resources.</param>
    public AuthorizationRequestValidator(IOidcClientStore clients, IProtectedResourceRegistry resources)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(resources);
        _clients = clients;
        _resources = resources;
    }

    /// <summary>Validates the request's query parameters.</summary>
    /// <param name="query">Each parameter's values, as received; a parameter given twice is refused.</param>
    /// <returns>The decision.</returns>
    public async Task<AuthorizationRequestCheck> ValidateAsync(IReadOnlyDictionary<string, IReadOnlyList<string>> query)
    {
        ArgumentNullException.ThrowIfNull(query);
        // Stage 1: the client and redirect URI. Nothing goes back to the redirect URI until both hold.
        if (!TryOne(query, "client_id", out string? clientId) || string.IsNullOrEmpty(clientId))
        {
            return AuthorizationRequestCheck.Show(AuthorizationErrors.InvalidRequest, "client_id is missing or given more than once.");
        }
        OidcClientRecord? client = clientId.Length > MaxParameterLength ? null : await _clients.FindAsync(clientId);
        if (client is null || client.Blocked)
        {
            return AuthorizationRequestCheck.Show(AuthorizationErrors.UnauthorizedClient, "The client is not known here.");
        }
        if (!TryOne(query, "redirect_uri", out string? redirectUri) || string.IsNullOrEmpty(redirectUri) || !client.Allows(redirectUri))
        {
            return AuthorizationRequestCheck.Show(AuthorizationErrors.InvalidRequest, "redirect_uri is missing, given more than once, or not registered for this client.");
        }

        // Stage 2: trusted from here; errors go back to the client with its state.
        string? state = query.TryGetValue("state", out IReadOnlyList<string>? states) && states.Count == 1 ? states[0] : null;
        if (state is not null && state.Length > MaxParameterLength)
        {
            state = null;
        }
        foreach (string name in Unique)
        {
            if (query.TryGetValue(name, out IReadOnlyList<string>? values) && (values.Count > 1 || values.Any(value => value.Length > MaxParameterLength)))
            {
                return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, $"{name} is given more than once or is too long.");
            }
        }
        if (Has(query, "request"))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.RequestNotSupported, "Request objects are not supported.");
        }
        if (Has(query, "request_uri"))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.RequestUriNotSupported, "request_uri is not supported.");
        }
        if (One(query, "response_type") != "code")
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.UnsupportedResponseType, "Only response_type=code is supported.");
        }
        string? responseMode = One(query, "response_mode");
        if (responseMode is not null && responseMode != "query")
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "Only response_mode=query is supported.");
        }
        string? challenge = One(query, "code_challenge");
        if (One(query, "code_challenge_method") != PkceVerifier.S256 || !PkceVerifier.IsChallenge(challenge))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "A code_challenge with code_challenge_method=S256 is required.");
        }
        if (Has(query, "tenant"))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "Organization sign-in is not available yet.");
        }
        string? prompt = One(query, "prompt");
        List<string> prompts = prompt is null ? new List<string>() : prompt.Split(' ', StringSplitOptions.RemoveEmptyEntries).Distinct(StringComparer.Ordinal).ToList();
        if (prompts.Any(value => value != "none" && value != "login" && value != "consent"))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "Only the prompt values none, login and consent are supported.");
        }
        if (prompts.Contains("none") && prompts.Count > 1)
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "prompt=none can't be combined with other prompt values.");
        }
        int? maxAge = null;
        if (Has(query, "max_age"))
        {
            string? maxAgeText = One(query, "max_age");
            if (maxAgeText is null || maxAgeText.Length > 9 || !int.TryParse(maxAgeText, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out int parsed))
            {
                return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "max_age must be a whole number of seconds.");
            }
            maxAge = parsed;
        }
        string? dpopJkt = One(query, "dpop_jkt");
        if (dpopJkt is not null && (dpopJkt.Length != 43 || !dpopJkt.All(PkceVerifier.IsBase64Url)))
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidRequest, "dpop_jkt is not a JWK thumbprint.");
        }
        string? resourceIndicator = One(query, "resource");
        ProtectedResourceRecord? resource = string.IsNullOrEmpty(resourceIndicator) ? null : _resources.Find(resourceIndicator);
        if (resource is null)
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidTarget, "resource is missing or not a resource this provider issues tokens for.");
        }
        List<string> scopes = new List<string>();
        foreach (string scope in (One(query, "scope") ?? string.Empty).Split(' '))
        {
            if (scope.Length == 0 || scopes.Contains(scope, StringComparer.Ordinal))
            {
                continue;
            }
            if (!OidcScopes.All.Contains(scope) && !resource.Scopes.ContainsKey(scope))
            {
                return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidScope, "A requested scope is not offered for this resource.");
            }
            scopes.Add(scope);
        }
        if (scopes.Count == 0)
        {
            return AuthorizationRequestCheck.Back(redirectUri, state, AuthorizationErrors.InvalidScope, "scope is missing.");
        }
        return new AuthorizationRequestCheck
        {
            Kind = AuthorizationCheckKind.Valid,
            RedirectUri = redirectUri,
            State = state,
            Request = new AuthorizationRequest
            {
                Client = client,
                RedirectUri = redirectUri,
                CodeChallenge = challenge!,
                Scopes = scopes,
                Resource = resource,
                State = state,
                Nonce = One(query, "nonce"),
                DpopJkt = dpopJkt,
                PromptNone = prompts.Contains("none"),
                PromptLogin = prompts.Contains("login"),
                PromptConsent = prompts.Contains("consent"),
                MaxAge = maxAge
            }
        };
    }

    private static bool TryOne(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string name, out string? value)
    {
        value = null;
        if (!query.TryGetValue(name, out IReadOnlyList<string>? values) || values.Count != 1)
        {
            return false;
        }
        value = values[0];
        return true;
    }

    private static string? One(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string name)
    {
        return TryOne(query, name, out string? value) && !string.IsNullOrEmpty(value) ? value : null;
    }

    private static bool Has(IReadOnlyDictionary<string, IReadOnlyList<string>> query, string name)
    {
        return query.TryGetValue(name, out IReadOnlyList<string>? values) && values.Count > 0;
    }
}
