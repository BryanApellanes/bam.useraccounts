using System.Security.Cryptography;
using System.Text;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

/// <summary>
/// Builds a token exchange with in-memory stores, a fixed clock, a public client ("sample"), an actor
/// client ("bambot") and one signed-in person, for the bam.useraccounts#111 tests.
/// </summary>
internal sealed class OidcTokenKit
{
    public const string Issuer = "https://test.whoiam.is";
    public const string Handle = "alice";
    public const string CredentialId = "cred-1";
    public const string Verifier = "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk";
    public const string ActorHandle = "bambot";
    public const string OtherRedirect = "https://test.bamapps.net/samples/other/callback";

    public const string SignedOutRedirect = "https://test.bamapps.net/samples/oidc/signedout";
    public const string ThirdRedirect = "https://test.bamapps.net/samples/third/callback";

    public static readonly DateTimeOffset Now = new DateTimeOffset(2026, 12, 24, 12, 0, 0, TimeSpan.Zero);

    public OidcTokenKit(NonceClaimResult? forcedDpopClaim = null, bool actorKeysRegistered = true, NonceClaimResult? forcedAssertionClaim = null, bool assertionStoreThrows = false, InMemoryRefreshTokenStore? refreshStore = null, Func<IRefreshTokenStore, IRefreshTokenStore>? wrapRefreshStore = null, int maxGrantsPerPerson = InMemoryGrantStore.DefaultMaxGrantsPerPerson)
    {
        Clock = new FixedClock(Now);
        Options = new OidcIssuerOptions
        {
            Issuer = Issuer,
            Clients = new[]
            {
                new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { OidcAuthorizationShould.Redirect }, AllowOfflineAccess = true, PostLogoutRedirectUris = new[] { SignedOutRedirect } },
                new OidcClientRecord { ClientId = "other", Name = "Other", RedirectUris = new[] { OtherRedirect }, AllowOfflineAccess = true },
                new OidcClientRecord { ClientId = "plain", Name = "Plain", RedirectUris = new[] { OtherRedirect } },
                new OidcClientRecord { ClientId = "third", Name = "Third", RedirectUris = new[] { ThirdRedirect }, AllowOfflineAccess = true },
                new OidcClientRecord { ClientId = "blocked", Name = "Blocked", RedirectUris = new[] { OidcAuthorizationShould.Redirect }, Blocked = true },
                new OidcClientRecord { ClientId = ActorHandle, Name = "bambot", RedirectUris = new[] { OidcAuthorizationShould.Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient, AllowOfflineAccess = true },
            },
        };
        Storage = new MemoryNamedKeyStorage();
        using (ECDsa issuerKey = ECDsa.Create(ECCurve.NamedCurves.nistP256))
        {
            Storage.SaveNamedKey(Options.SigningKeyName, Encoding.UTF8.GetBytes(issuerKey.ExportPkcs8PrivateKeyPem()));
        }

        Keys = new OidcSigningKeys(Storage, Options, Clock);
        CodeStore = new InMemoryAuthorizationCodeStore();
        Codes = new AuthorizationCodes(CodeStore, Options, Clock);
        Grants = new InMemoryGrantStore(maxGrantsPerPerson);
        Credentials = new InMemoryPasskeyCredentialRepository();
        Credentials.Save(new PasskeyCredentialData { PersonHandle = Handle, CredentialId = CredentialId, UserHandle = "u-1", PublicKeyPem = "pem" });
        DpopNonces = new KitNonceStore { Forced = forcedDpopClaim };
        AssertionNonces = new KitNonceStore { Forced = forcedAssertionClaim, Throws = assertionStoreThrows };
        ActorKey = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        KeySetResolver = new KitKeySetResolver(actorKeysRegistered ? ActorKey.ExportSubjectPublicKeyInfoPem() : null);
        People = new KitPeople();
        RefreshStore = refreshStore ?? new InMemoryRefreshTokenStore();
        RefreshTokens refresh = new RefreshTokens(wrapRefreshStore is null ? RefreshStore : wrapRefreshStore(RefreshStore));
        OidcTokenIssuer issuer = new OidcTokenIssuer(Keys, Options, People, Clock);
        ClientStore = new KitClientStore(new ConfiguredOidcClients(Options.Clients));
        ClientAuthentication clients = new ClientAuthentication(ClientStore, KeySetResolver, AssertionNonces, Options, Clock);
        DpopProofVerifier dpop = new DpopProofVerifier(DpopNonces, Clock);
        Exchange = new TokenExchange(clients, dpop, Codes, Grants, Credentials, issuer, refresh, Options, Clock);
        Refresh = new RefreshExchange(clients, dpop, refresh, Grants, Credentials, issuer, Options, Clock);
    }

    public InMemoryRefreshTokenStore RefreshStore { get; }

    /// <summary>The clients, where a test can withdraw a client's <c>AllowOfflineAccess</c> (bam.useraccounts#160).</summary>
    public KitClientStore ClientStore { get; }

    public RefreshExchange Refresh { get; }

    public FixedClock Clock { get; }

    public OidcIssuerOptions Options { get; }

    public MemoryNamedKeyStorage Storage { get; }

    public OidcSigningKeys Keys { get; }

    public InMemoryAuthorizationCodeStore CodeStore { get; }

    public AuthorizationCodes Codes { get; }

    public InMemoryGrantStore Grants { get; }

    public InMemoryPasskeyCredentialRepository Credentials { get; }

    public KitNonceStore DpopNonces { get; }

    public KitNonceStore AssertionNonces { get; }

    public ECDsa ActorKey { get; }

    public KitKeySetResolver KeySetResolver { get; }

    public KitPeople People { get; }

    public TokenExchange Exchange { get; }

    public string TokenEndpoint => Options.Url(OidcRoutes.Token);

    /// <summary>Issues a code for the signed-in person.</summary>
    public string Code(string clientId = "sample", IReadOnlyList<string>? scopes = null, string? dpopJkt = null, string? nonce = "n-1", string? tenant = null, string redirect = OidcAuthorizationShould.Redirect)
    {
        AuthorizationCodeContext context = new AuthorizationCodeContext
        {
            ClientId = clientId,
            RedirectUri = redirect,
            CodeChallenge = PkceVerifier.Challenge(Verifier),
            DpopJkt = dpopJkt,
            Nonce = nonce,
            Scopes = scopes ?? new[] { OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.Email },
            Resource = OidcAuthorizationShould.Resource,
            Tenant = tenant,
            Handle = Handle,
            CredentialId = CredentialId,
            AuthTime = Now.AddMinutes(-3),
        };
        return Codes.IssueAsync(context).GetAwaiter().GetResult() ?? throw new InvalidOperationException("no code");
    }

    /// <summary>The form for redeeming a code as the public client.</summary>
    public static TokenRequest Form(string code, string clientId = "sample", string redirect = OidcAuthorizationShould.Redirect, string verifier = Verifier) => new TokenRequest
    {
        GrantType = TokenRequest.AuthorizationCodeGrant,
        Code = code,
        RedirectUri = redirect,
        CodeVerifier = verifier,
        ClientId = clientId,
    };

    /// <summary>A DPoP proof for the token endpoint, signed by <paramref name="key"/>.</summary>
    public string Proof(ECDsa key, string? htu = null, long? iat = null)
    {
        Dictionary<string, object> jwk = new Dictionary<string, object>();
        foreach (KeyValuePair<string, string> member in Jwk.FromPem(key.ExportSubjectPublicKeyInfoPem()).ToMembers())
        {
            jwk[member.Key] = member.Value;
        }

        Dictionary<string, object> header = new Dictionary<string, object> { ["typ"] = DpopProofVerifier.ProofType, ["alg"] = Es256CompactJws.Algorithm, ["jwk"] = jwk };
        Dictionary<string, object> claims = new Dictionary<string, object>
        {
            ["htm"] = "POST",
            ["htu"] = htu ?? TokenEndpoint,
            ["iat"] = iat ?? Now.ToUnixTimeSeconds(),
            ["jti"] = Guid.NewGuid().ToString("N"),
        };
        return Es256CompactJws.Sign(header, claims, key.ExportPkcs8PrivateKeyPem().PemToKey());
    }

    /// <summary>An RFC 7523 client assertion signed by <paramref name="key"/>.</summary>
    public string Assertion(ECDsa key, string? audience = null, long? exp = null, string? jti = null, string issuer = ActorHandle)
    {
        Dictionary<string, object> claims = new Dictionary<string, object>
        {
            ["iss"] = issuer,
            ["sub"] = issuer,
            ["aud"] = audience ?? TokenEndpoint,
            ["exp"] = exp ?? Now.AddMinutes(1).ToUnixTimeSeconds(),
            ["jti"] = jti ?? Guid.NewGuid().ToString("N"),
        };
        return Es256CompactJws.Sign(new Dictionary<string, object> { ["alg"] = Es256CompactJws.Algorithm, ["typ"] = "JWT" }, claims, key.ExportPkcs8PrivateKeyPem().PemToKey());
    }

    /// <summary>Redeems as the actor client with an assertion.</summary>
    public static TokenRequest ActorForm(string code, string assertion) => Form(code, ActorHandle) with
    {
        ClientAssertionType = TokenRequest.JwtBearerAssertionType,
        ClientAssertion = assertion,
    };

    public TokenResult Redeem(TokenRequest form, string? proof) => Exchange.ExchangeAsync(form, proof).GetAwaiter().GetResult();

    /// <summary>The form for the refresh grant as the public client (bam.useraccounts#112).</summary>
    public static TokenRequest RefreshForm(string refreshToken, string clientId = "sample", string? scope = null) => new TokenRequest
    {
        GrantType = TokenRequest.RefreshTokenGrant,
        RefreshToken = refreshToken,
        ClientId = clientId,
        Scope = scope,
    };

    /// <summary>Uses a refresh token, with a fresh proof made at the kit clock's current time.</summary>
    public TokenResult UseRefresh(TokenRequest form, string? proof) => Refresh.RefreshAsync(form, proof).GetAwaiter().GetResult();

    /// <summary>A DPoP proof at the clock's current time.</summary>
    public string ProofNow(ECDsa key) => Proof(key, iat: Clock.GetUtcNow().ToUnixTimeSeconds());

    /// <summary>Redeems a code with <c>offline_access</c> and returns its tokens.</summary>
    public TokenSet RedeemOffline(ECDsa key, IReadOnlyList<string>? scopes = null)
    {
        string code = Code(scopes: scopes ?? new[] { OidcScopes.OpenId, OidcScopes.Profile, OidcScopes.OfflineAccess });
        return Redeem(Form(code), ProofNow(key)).Tokens ?? throw new InvalidOperationException("no tokens");
    }
}

/// <summary>The configured clients, with <c>AllowOfflineAccess</c> withdrawn from the ones a test names.</summary>
internal sealed class KitClientStore : IOidcClientStore
{
    private readonly IOidcClientStore _inner;

    public KitClientStore(IOidcClientStore inner) => _inner = inner;

    public HashSet<string> OfflineWithdrawn { get; } = new HashSet<string>(StringComparer.Ordinal);

    public async Task<OidcClientRecord?> FindAsync(string clientId)
    {
        OidcClientRecord? client = await _inner.FindAsync(clientId);
        return client is not null && OfflineWithdrawn.Contains(clientId) ? client with { AllowOfflineAccess = false } : client;
    }
}

internal sealed class FixedClock : TimeProvider
{
    private DateTimeOffset _now;

    public FixedClock(DateTimeOffset now)
    {
        _now = now;
    }

    /// <summary>Moves the clock on (refresh tests need time to pass).</summary>
    public void Advance(TimeSpan by) => _now += by;

    public override DateTimeOffset GetUtcNow() => _now;
}

internal sealed class KitNonceStore : IRequestProofNonceStore
{
    private readonly HashSet<string> _used = new HashSet<string>(StringComparer.Ordinal);

    public NonceClaimResult? Forced { get; set; }

    public bool Throws { get; set; }

    public List<string> Scopes { get; } = new List<string>();

    public NonceClaimResult TryClaim(string scope, string nonce, DateTimeOffset expiresAt, DateTimeOffset now)
    {
        if (Throws)
        {
            throw new TimeoutException("the store didn't answer");
        }

        if (Forced is NonceClaimResult forced)
        {
            return forced;
        }

        Scopes.Add(scope);
        return _used.Add(scope + "|" + nonce) ? NonceClaimResult.Claimed : NonceClaimResult.AlreadyUsed;
    }
}

internal sealed class KitKeySetResolver : IPublicKeySetResolver
{
    public KitKeySetResolver(string? eccPem)
    {
        EccPem = eccPem;
    }

    /// <summary>The actor's registered ECC key; settable so a test can rotate it (bam.useraccounts#112).</summary>
    public string? EccPem { get; set; }

    public PublicKeySetData? ResolveByHandle(string keySetHandle) =>
        EccPem is not null && keySetHandle == OidcTokenKit.ActorHandle ? new PublicKeySetData { KeySetHandle = keySetHandle, PublicEccKey = EccPem, PublicRsaKey = string.Empty } : null;

    public PublicKeySetData? ResolveByKeyMaterial(string publicKeyPem) => null;

    public IEnumerable<PublicKeySetData> FindKeyMaterialClaims(PublicKeySetData candidate) => Array.Empty<PublicKeySetData>();
}

internal sealed class KitPeople : IOidcPersonClaims
{
    /// <summary>How many of the next reads throw, as a profile store that's briefly unreachable does.</summary>
    public int FailNext { get; set; }

    public OidcPersonClaims? Find(string handle)
    {
        if (FailNext > 0)
        {
            FailNext--;
            throw new InvalidOperationException("The profile store is unreachable.");
        }

        return handle == OidcTokenKit.Handle ? new OidcPersonClaims("Alice A", "alice@example.test") : null;
    }
}

/// <summary>
/// A refresh store where another refresh spends the token between a lookup and the take, the race the
/// commit point must still treat as reuse (#159 review).
/// </summary>
internal sealed class RacingRefreshStore : IRefreshTokenStore
{
    private readonly IRefreshTokenStore _inner;

    public RacingRefreshStore(IRefreshTokenStore inner)
    {
        _inner = inner;
    }

    /// <summary>Whether the next lookup is followed at once by a concurrent spend.</summary>
    public bool Armed { get; set; }

    public async Task<RefreshTake> FindAsync(string tokenHash, DateTimeOffset now)
    {
        RefreshTake found = await _inner.FindAsync(tokenHash, now).ConfigureAwait(false);
        if (Armed && found.Outcome == RefreshTakeOutcome.Found)
        {
            Armed = false;
            await _inner.TakeAsync(tokenHash, now).ConfigureAwait(false);
        }

        return found;
    }

    public Task<RefreshRoomResult> RoomAsync(RefreshTokenRecord record, DateTimeOffset now) => _inner.RoomAsync(record, now);

    public Task<RefreshAddResult> AddAsync(RefreshTokenRecord record, DateTimeOffset now) => _inner.AddAsync(record, now);

    public Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now) => _inner.TakeAsync(tokenHash, now);

    public Task RevokeFamilyAsync(string familyId, DateTimeOffset now) => _inner.RevokeFamilyAsync(familyId, now);

    public Task RevokeGrantAsync(string grantId, DateTimeOffset now) => _inner.RevokeGrantAsync(grantId, now);
}

/// <summary>A refresh store that refuses adds once told to, as a store that filled a limit since the room check would (#159 review r2).</summary>
internal sealed class RefusingAddStore : IRefreshTokenStore
{
    private readonly IRefreshTokenStore _inner;

    public RefusingAddStore(IRefreshTokenStore inner)
    {
        _inner = inner;
    }

    public bool Refuse { get; set; }

    public Task<RefreshTake> FindAsync(string tokenHash, DateTimeOffset now) => _inner.FindAsync(tokenHash, now);

    public Task<RefreshRoomResult> RoomAsync(RefreshTokenRecord record, DateTimeOffset now) => _inner.RoomAsync(record, now);

    public Task<RefreshAddResult> AddAsync(RefreshTokenRecord record, DateTimeOffset now) =>
        Refuse ? Task.FromResult(new RefreshAddResult(false, Array.Empty<RefreshTokenRecord>())) : _inner.AddAsync(record, now);

    public Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now) => _inner.TakeAsync(tokenHash, now);

    public Task RevokeFamilyAsync(string familyId, DateTimeOffset now) => _inner.RevokeFamilyAsync(familyId, now);

    public Task RevokeGrantAsync(string grantId, DateTimeOffset now) => _inner.RevokeGrantAsync(grantId, now);
}

/// <summary>A refresh store whose next add also reports a family as shed, as a concurrent fill between the room check and the add would (#159 review r2).</summary>
internal sealed class ShedOnAddStore : IRefreshTokenStore
{
    private readonly IRefreshTokenStore _inner;

    public ShedOnAddStore(IRefreshTokenStore inner)
    {
        _inner = inner;
    }

    public RefreshTokenRecord? ShedNext { get; set; }

    public Task<RefreshTake> FindAsync(string tokenHash, DateTimeOffset now) => _inner.FindAsync(tokenHash, now);

    public Task<RefreshRoomResult> RoomAsync(RefreshTokenRecord record, DateTimeOffset now) => _inner.RoomAsync(record, now);

    public async Task<RefreshAddResult> AddAsync(RefreshTokenRecord record, DateTimeOffset now)
    {
        RefreshAddResult added = await _inner.AddAsync(record, now).ConfigureAwait(false);
        RefreshTokenRecord? shed = ShedNext;
        ShedNext = null;
        return shed is null ? added : added with { Shed = new[] { shed } };
    }

    public Task<RefreshTake> TakeAsync(string tokenHash, DateTimeOffset now) => _inner.TakeAsync(tokenHash, now);

    public Task RevokeFamilyAsync(string familyId, DateTimeOffset now) => _inner.RevokeFamilyAsync(familyId, now);

    public Task RevokeGrantAsync(string grantId, DateTimeOffset now) => _inner.RevokeGrantAsync(grantId, now);
}
