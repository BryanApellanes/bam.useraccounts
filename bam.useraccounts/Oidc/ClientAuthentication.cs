using System.Text.Json;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Org.BouncyCastle.Crypto;

namespace Bam.UserAccounts.Oidc;

/// <summary>The outcome of <see cref="ClientAuthentication.AuthenticateAsync"/>.</summary>
/// <param name="Client">The authenticated client, or null when authentication failed.</param>
/// <param name="ActorKfp">For an actor client, the fingerprint of its registered ECC key, which its DPoP key must match (design A4).</param>
/// <param name="Failure">Why it failed, as a token result to return; null on success.</param>
public sealed record ClientCheck(OidcClientRecord? Client, string? ActorKfp, TokenResult? Failure);

/// <summary>
/// Authenticates the client at the token endpoint (design A6; bam.useraccounts#111).  A
/// <b>public</b> client (<c>none</c>) only has to be known and not blocked, and must not send an
/// assertion: PKCE and DPoP prove possession.  An <b>actor</b> client (<c>private_key_jwt</c>)
/// sends an RFC 7523 assertion signed (ES256, raw r‖s) by the ECC key its handle has registered,
/// with <c>iss</c> = <c>sub</c> = <c>client_id</c>, <c>aud</c> the token endpoint or issuer, an
/// <c>exp</c> at most five minutes ahead, and a <c>jti</c> claimed once.  No client secrets.
/// </summary>
public sealed class ClientAuthentication
{
    /// <summary>The nonce-store scope prefix for assertion <c>jti</c>s, followed by the client id.</summary>
    public const string AssertionScopePrefix = "client-assertion:";

    /// <summary>The longest an assertion may live, which bounds how long its <c>jti</c> is held.</summary>
    public static readonly TimeSpan LongestAssertionLifetime = TimeSpan.FromMinutes(5);

    /// <summary>How far ahead of this server's clock an assertion's <c>exp</c> may reach beyond <see cref="LongestAssertionLifetime"/>, for an actor whose clock runs fast.</summary>
    public static readonly TimeSpan ClockLeeway = TimeSpan.FromSeconds(30);

    private readonly IOidcClientStore _clients;
    private readonly IPublicKeySetResolver? _actorKeys;
    private readonly IRequestProofNonceStore _assertionNonces;
    private readonly OidcIssuerOptions _options;
    private readonly TimeProvider _clock;
    private readonly IPersonHandles? _people;

    /// <summary>Creates the authenticator.</summary>
    /// <param name="clients">The registered clients.</param>
    /// <param name="actorKeys">Resolves an actor client's registered keys; null where no actor clients are configured, which refuses them.</param>
    /// <param name="assertionNonces">Where assertion <c>jti</c>s are claimed once.</param>
    /// <param name="options">The issuer, for the accepted audiences.</param>
    /// <param name="clock">The clock.</param>
    /// <param name="people">Whether an actor client's key is a person's: a person holds its id and the key is theirs, so the client is refused (bam.useraccounts#158).  Null checks nothing.</param>
    public ClientAuthentication(IOidcClientStore clients, IPublicKeySetResolver? actorKeys, IRequestProofNonceStore assertionNonces, OidcIssuerOptions options, TimeProvider clock, IPersonHandles? people = null)
    {
        ArgumentNullException.ThrowIfNull(clients);
        ArgumentNullException.ThrowIfNull(assertionNonces);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        _clients = clients;
        _actorKeys = actorKeys;
        _assertionNonces = assertionNonces;
        _options = options;
        _clock = clock;
        _people = people;
    }

    /// <summary>Authenticates the request's client.</summary>
    /// <param name="request">The token request.</param>
    /// <param name="cancellationToken">The caller's token.</param>
    /// <returns>The client, or the failure to return.</returns>
    public async Task<ClientCheck> AuthenticateAsync(TokenRequest request, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(request);
        OidcClientRecord? client = string.IsNullOrEmpty(request.ClientId) ? null : await _clients.FindAsync(request.ClientId).ConfigureAwait(false);
        if (client is null || client.Blocked)
        {
            return Refused("The client is unknown.");
        }

        if (client.TokenEndpointAuthMethod == OidcClientRecord.PublicClient)
        {
            return request.ClientAssertion is null && request.ClientAssertionType is null
                ? new ClientCheck(client, null, null)
                : Refused("A public client doesn't send a client assertion.");
        }

        if (client.TokenEndpointAuthMethod != OidcClientRecord.ActorClient
            || request.ClientAssertionType != TokenRequest.JwtBearerAssertionType
            || _actorKeys is null)
        {
            return Refused("The client must authenticate with a private_key_jwt assertion.");
        }

        PublicKeySetData? keySet = _actorKeys.ResolveByHandle(client.ClientId);
        string? kfp = keySet is null || string.IsNullOrEmpty(keySet.PublicEccKey) ? null : PublicKeyFingerprint.Of(keySet.PublicEccKey);
        if (kfp is not null && KeyIsAPersons(client.ClientId, kfp))
        {
            return Refused("The client assertion isn't valid.");
        }
        if (kfp is null || !Es256CompactJws.TryParse(request.ClientAssertion, out CompactJws? assertion) || !Verifies(assertion!, keySet!.PublicEccKey))
        {
            return Refused("The client assertion isn't valid.");
        }

        DateTimeOffset now = _clock.GetUtcNow();
        if (assertion!.PayloadString("iss") != client.ClientId
            || assertion.PayloadString("sub") != client.ClientId
            || !NamesThisServer(assertion.Payload)
            || !TryExpiry(assertion.Payload, now, out DateTimeOffset expiresAt)
            || assertion.PayloadString("jti") is not string jti
            || jti.Length == 0 || jti.Length > 256 || !jti.All(c => c > ' ' && c < '\u007f'))
        {
            return Refused("The client assertion isn't valid.");
        }

        NonceClaimResult claim;
        try
        {
            claim = await _assertionNonces.TryClaimAsync(AssertionScopePrefix + client.ClientId, jti, expiresAt, now, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is not OperationCanceledException || !cancellationToken.IsCancellationRequested)
        {
            return new ClientCheck(null, null, TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5), e));
        }

        return claim switch
        {
            NonceClaimResult.Claimed => new ClientCheck(client, kfp, null),
            NonceClaimResult.AlreadyUsed => Refused("The client assertion was already used."),
            NonceClaimResult.KeyFull => new ClientCheck(null, null, TokenResult.Failed(429, TokenErrors.InvalidRequest, "Too many requests.", TimeSpan.FromSeconds(10))),
            _ => new ClientCheck(null, null, TokenResult.Failed(503, TokenErrors.TemporarilyUnavailable, "Try again shortly.", TimeSpan.FromSeconds(5))),
        };
    }

    // Checked at each use, so it holds whatever order the person and the client arrived in and wherever the client is
    // configured.  Asked for the id as it is and as sign-up writes handles, since stores find handles exactly.  A lookup
    // that fails refuses: the key can't be shown not to be someone's.
    private bool KeyIsAPersons(string clientId, string kfp)
    {
        if (_people is null)
        {
            return false;
        }
        try
        {
            string normalized = Bam.UserAccounts.Passkeys.SignUpPolicy.NormalizeHandle(clientId);
            if (!_people.HoldsTheKey(clientId, kfp) && (normalized == clientId || !_people.HoldsTheKey(normalized, kfp)))
            {
                return false;
            }
            Bam.Logging.Log.Warn("Actor client {0} refused: a person holds its id and the key it would authenticate with (bam.useraccounts#158).", clientId);
            return true;
        }
        catch (Exception ex)
        {
            Bam.Logging.Log.Warn("Actor client {0} refused: who holds its id couldn't be checked ({1}).", clientId, ex.GetType().Name);
            return true;
        }
    }

    private static ClientCheck Refused(string description) => new ClientCheck(null, null, TokenResult.Failed(401, TokenErrors.InvalidClient, description));

    private static bool Verifies(CompactJws assertion, string publicKeyPem)
    {
        try
        {
            AsymmetricKeyParameter key = publicKeyPem.PemToKey();
            return Es256CompactJws.Verify(assertion, key);
        }
        catch (Exception e) when (e is InvalidCastException || e is IOException || e is ArgumentException)
        {
            return false;
        }
    }

    private bool NamesThisServer(JsonElement payload)
    {
        string tokenEndpoint = _options.Url(OidcRoutes.Token);
        if (!payload.TryGetProperty("aud", out JsonElement aud))
        {
            return false;
        }

        if (aud.ValueKind == JsonValueKind.String)
        {
            return Accepted(aud.GetString(), tokenEndpoint);
        }

        return aud.ValueKind == JsonValueKind.Array && aud.EnumerateArray().Any(entry => entry.ValueKind == JsonValueKind.String && Accepted(entry.GetString(), tokenEndpoint));
    }

    private bool Accepted(string? audience, string tokenEndpoint) =>
        string.Equals(audience, tokenEndpoint, StringComparison.Ordinal) || string.Equals(audience, _options.Issuer, StringComparison.Ordinal);

    private static bool TryExpiry(JsonElement payload, DateTimeOffset now, out DateTimeOffset expiresAt)
    {
        expiresAt = default;
        if (!payload.TryGetProperty("exp", out JsonElement exp) || exp.ValueKind != JsonValueKind.Number || !exp.TryGetInt64(out long seconds)
            || seconds <= now.ToUnixTimeSeconds() || seconds > (now + LongestAssertionLifetime + ClockLeeway).ToUnixTimeSeconds())
        {
            return false;
        }

        expiresAt = DateTimeOffset.FromUnixTimeSeconds(seconds);
        return true;
    }
}
