using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC authorization Should", Selector = "oidca")]
public class OidcAuthorizationShould : UnitTestMenuContainer
{
    internal const string Redirect = "https://test.bamapps.net/samples/oidc/callback";
    internal const string Resource = "https://test.whoiam.is/oauth/userinfo";
    internal const string McpResource = "https://test.bambot.net/mcp";
    internal const string WriteLine = "Change files in your bambot folder (each change still asks you first)";
    internal const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    public OidcAuthorizationShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void MatchAVerifierTheWayRfc7636Does()
    {
        // RFC 7636 Appendix B.
        When.A<string>("checks the RFC 7636 verifier and some that must fail", () => "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk", (verifier) =>
            new PkceOutcome(
                PkceVerifier.Challenge(verifier),
                PkceVerifier.Matches(verifier, Challenge),
                PkceVerifier.Matches(verifier + "x", Challenge),
                PkceVerifier.Matches(verifier.Substring(0, 42), PkceVerifier.Challenge(verifier.Substring(0, 42))),
                PkceVerifier.Matches(verifier + "!", PkceVerifier.Challenge(verifier + "!")),
                PkceVerifier.Matches(verifier, verifier)))
        .TheTest
        .ShouldPass<PkceOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the challenge is the RFC's ({outcome.Challenge})", outcome.Challenge == Challenge);
            because.ItsTrue("the verifier matches it", outcome.Matches);
            because.ItsTrue("a different verifier doesn't", !outcome.OtherMatches);
            because.ItsTrue("a 42-character verifier is refused even with its own challenge", !outcome.ShortMatches);
            because.ItsTrue("so is one with a reserved character", !outcome.ReservedMatches);
            because.ItsTrue("and a plain challenge (the verifier itself) never matches", !outcome.PlainMatches);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AcceptAGoodRequest()
    {
        When.A<AuthorizationRequestValidator>("validates a complete request", Validator, (validator) =>
            validator.ValidateAsync(Query()).GetAwaiter().GetResult())
        .TheTest
        .ShouldPass<AuthorizationRequestCheck>((because, check) =>
        {
            AuthorizationRequest? request = check.Request;
            because.ItsTrue($"it's valid ({check.Kind} {check.Error} {check.ErrorDescription})", check.Kind == AuthorizationCheckKind.Valid && request is not null);
            because.ItsTrue("with the client, redirect URI, challenge, resource, state and nonce carried",
                request!.Client.ClientId == "sample" && request.RedirectUri == Redirect && request.CodeChallenge == Challenge
                && request.Resource.Resource == Resource && request.State == "s-1" && request.Nonce == "n-1" && !request.PromptNone);
            because.ItsTrue($"and the scopes in order, once each ({string.Join(" ", request.Scopes)})", string.Join(" ", request.Scopes) == "openid profile");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void DropOfflineAccessForAClientNotAllowedIt()
    {
        When.A<AuthorizationRequestValidator>("validates offline_access for a client without AllowOfflineAccess and one with it (bam.useraccounts#160)", () =>
        {
            OidcIssuerOptions options = Options(Client(), Client() with { ClientId = "offline", AllowOfflineAccess = true });
            return new AuthorizationRequestValidator(new ConfiguredOidcClients(options.Clients), new ConfiguredProtectedResources(options.Resources));
        }, (validator) => new OfflineScopeOutcome(
            Check(validator, QueryWith(("scope", "openid offline_access"))),
            Check(validator, QueryWith(("scope", "offline_access"))),
            Check(validator, QueryWith(("scope", "openid offline_access"), ("client_id", "offline")))))
        .TheTest
        .ShouldPass<OfflineScopeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the client not allowed it still signs in, without the scope ({outcome.Dropped.Kind} {string.Join(" ", outcome.Dropped.Request?.Scopes ?? new List<string>())})",
                outcome.Dropped.Kind == AuthorizationCheckKind.Valid && string.Join(" ", outcome.Dropped.Request!.Scopes) == "openid");
            because.ItsTrue($"asking for nothing else is invalid_scope, saying why ({outcome.Alone.Error}: {outcome.Alone.ErrorDescription})",
                outcome.Alone.Error == AuthorizationErrors.InvalidScope && outcome.Alone.ErrorDescription!.Contains("offline_access isn't available", StringComparison.Ordinal));
            because.ItsTrue($"the client allowed it keeps it ({string.Join(" ", outcome.Kept.Request?.Scopes ?? new List<string>())})",
                outcome.Kept.Kind == AuthorizationCheckKind.Valid && string.Join(" ", outcome.Kept.Request!.Scopes) == "openid offline_access");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AcceptTheWriteScopeOnlyForTheResourceThatHasIt()
    {
        When.A<AuthorizationRequestValidator>("validates mcp:read mcp:write for bambot's MCP resource, and mcp:write for userinfo", Validator, (validator) =>
            new WriteScopeOutcome(
                validator.ValidateAsync(QueryWith(("scope", "openid mcp:read mcp:write"), ("resource", McpResource))).GetAwaiter().GetResult(),
                validator.ValidateAsync(QueryWith(("scope", "openid mcp:write"))).GetAwaiter().GetResult()))
        .TheTest
        .ShouldPass<WriteScopeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"mcp:write is accepted for bambot's MCP resource ({outcome.Mcp.Kind} {outcome.Mcp.Error})", outcome.Mcp.Kind == AuthorizationCheckKind.Valid
                && outcome.Mcp.Request is not null && string.Join(" ", outcome.Mcp.Request.Scopes) == "openid mcp:read mcp:write");
            because.ItsTrue($"and refused for a resource without it ({outcome.Userinfo.Kind} {outcome.Userinfo.Error})", outcome.Userinfo.Kind == AuthorizationCheckKind.RedirectError && outcome.Userinfo.Error == AuthorizationErrors.InvalidScope);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ShowRatherThanRedirectWhenTheClientOrRedirectIsNotTrusted()
    {
        When.A<AuthorizationRequestValidator>("validates unknown, blocked and lookalike requests", Validator, (validator) =>
        {
            Dictionary<string, AuthorizationRequestCheck> checks = new Dictionary<string, AuthorizationRequestCheck>
            {
                ["no client"] = Check(validator, Query(without: "client_id")),
                ["unknown client"] = Check(validator, QueryWith(("client_id", "nobody"))),
                ["blocked client"] = Check(validator, QueryWith(("client_id", "blocked"))),
                ["two client ids"] = Check(validator, Query(extra: ("client_id", "sample"))),
                ["no redirect"] = Check(validator, Query(without: "redirect_uri")),
                ["two redirects"] = Check(validator, Query(extra: ("redirect_uri", Redirect)))
            };
            string[] lookalikes =
            {
                Redirect + "/", "https://TEST.bamapps.net/samples/oidc/callback", Redirect + "/more", "https://test.bamapps.net@evil.example/samples/oidc/callback",
                "https://test.bamapps.net%2eevil.example/samples/oidc/callback", "https://test.bamapps.net:444/samples/oidc/callback", Redirect + "?x=1",
                "http://test.bamapps.net/samples/oidc/callback", "https://evil.example/samples/oidc/callback", Redirect + "#f"
            };
            foreach (string lookalike in lookalikes)
            {
                checks["lookalike " + lookalike] = Check(validator, QueryWith(("redirect_uri", lookalike)));
            }
            return checks;
        })
        .TheTest
        .ShouldPass<Dictionary<string, AuthorizationRequestCheck>>((because, checks) =>
        {
            List<string> redirected = checks.Where(pair => pair.Value.Kind != AuthorizationCheckKind.ShowError || pair.Value.RedirectUri is not null).Select(pair => pair.Key).ToList();
            because.ItsTrue($"every one is shown on the provider and none is redirected ({string.Join(", ", redirected)})", redirected.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SendOtherErrorsBackWithTheState()
    {
        When.A<AuthorizationRequestValidator>("validates requests with each kind of trusted-stage error", Validator, (validator) =>
            new Dictionary<string, AuthorizationRequestCheck>
            {
                ["plain pkce"] = Check(validator, QueryWith(("code_challenge_method", "plain"))),
                ["no method"] = Check(validator, Query(without: "code_challenge_method")),
                ["no challenge"] = Check(validator, Query(without: "code_challenge")),
                ["short challenge"] = Check(validator, QueryWith(("code_challenge", Challenge.Substring(1)))),
                ["token response"] = Check(validator, QueryWith(("response_type", "token"))),
                ["hybrid response"] = Check(validator, QueryWith(("response_type", "code id_token"))),
                ["fragment mode"] = Check(validator, QueryWith(("response_mode", "fragment"))),
                ["unknown scope"] = Check(validator, QueryWith(("scope", "openid admin"))),
                ["another resource's scope"] = Check(validator, QueryWith(("scope", "openid mcp:execute"))),
                ["another resource's write scope"] = Check(validator, QueryWith(("scope", "openid mcp:write"))),
                ["no scope"] = Check(validator, Query(without: "scope")),
                ["no resource"] = Check(validator, Query(without: "resource")),
                ["unknown resource"] = Check(validator, QueryWith(("resource", "https://evil.example/"))),
                ["tenant"] = Check(validator, Query(extra: ("tenant", "threeheadz"))),
                ["negative max_age"] = Check(validator, Query(extra: ("max_age", "-1"))),
                ["max_age in words"] = Check(validator, Query(extra: ("max_age", "ten"))),
                ["huge max_age"] = Check(validator, Query(extra: ("max_age", "99999999999"))),
                ["empty max_age"] = Check(validator, Query(extra: ("max_age", ""))),
                ["prompt select_account"] = Check(validator, Query(extra: ("prompt", "select_account"))),
                ["prompt none and consent"] = Check(validator, Query(extra: ("prompt", "none consent"))),
                ["prompt none and login"] = Check(validator, Query(extra: ("prompt", "none login"))),
                ["request object"] = Check(validator, Query(extra: ("request", "eyJ"))),
                ["request uri"] = Check(validator, Query(extra: ("request_uri", "urn:x"))),
                ["bad dpop_jkt"] = Check(validator, Query(extra: ("dpop_jkt", "short"))),
                ["two scopes"] = Check(validator, Query(extra: ("scope", "openid"))),
                ["two nonces"] = Check(validator, Query(extra: ("nonce", "n-2"))),
                ["long nonce"] = Check(validator, QueryWith(("nonce", new string('n', AuthorizationRequestValidator.MaxParameterLength + 1))))
            })
        .TheTest
        .ShouldPass<Dictionary<string, AuthorizationRequestCheck>>((because, checks) =>
        {
            List<string> wrong = checks.Where(pair => pair.Value.Kind != AuthorizationCheckKind.RedirectError || pair.Value.RedirectUri != Redirect || pair.Value.State != "s-1")
                .Select(pair => $"{pair.Key}={pair.Value.Kind}").ToList();
            because.ItsTrue($"each goes back to the registered redirect URI with the state ({string.Join(", ", wrong)})", wrong.Count == 0);
            because.ItsTrue("PKCE downgrades are invalid_request",
                new[] { "plain pkce", "no method", "no challenge", "short challenge" }.All(key => checks[key].Error == AuthorizationErrors.InvalidRequest));
            because.ItsTrue("other response types are unsupported_response_type", checks["token response"].Error == AuthorizationErrors.UnsupportedResponseType && checks["hybrid response"].Error == AuthorizationErrors.UnsupportedResponseType);
            because.ItsTrue("unknown scopes, another resource's scope and no scope are invalid_scope",
                checks["unknown scope"].Error == AuthorizationErrors.InvalidScope && checks["another resource's scope"].Error == AuthorizationErrors.InvalidScope && checks["another resource's write scope"].Error == AuthorizationErrors.InvalidScope && checks["no scope"].Error == AuthorizationErrors.InvalidScope);
            because.ItsTrue("a missing or unknown resource is invalid_target", checks["no resource"].Error == AuthorizationErrors.InvalidTarget && checks["unknown resource"].Error == AuthorizationErrors.InvalidTarget);
            because.ItsTrue("request objects are refused by name", checks["request object"].Error == AuthorizationErrors.RequestNotSupported && checks["request uri"].Error == AuthorizationErrors.RequestUriNotSupported);
            because.ItsTrue("tenant, bad max_age values, prompt=select_account, and none with login or consent are refused, not ignored",
                new[] { "tenant", "negative max_age", "max_age in words", "huge max_age", "empty max_age", "prompt select_account", "prompt none and login", "prompt none and consent" }.All(key => checks[key].Error == AuthorizationErrors.InvalidRequest));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IssueCodesThatCanBeTakenOnlyOnce()
    {
        When.A<ManualClock>("issues a code, races eight takers, takes it again, and lets another expire", () => new ManualClock(), (clock) =>
        {
            InMemoryAuthorizationCodeStore store = new InMemoryAuthorizationCodeStore();
            AuthorizationCodes codes = new AuthorizationCodes(store, Options(), clock);
            string code = codes.IssueAsync(Context()).GetAwaiter().GetResult()!;
            bool storesPlainCode = store.HoldsKey(code);
            Task<CodeTake>[] takers = Enumerable.Range(0, 8).Select(_ => Task.Run(() => codes.TakeAsync(code))).ToArray();
            Task.WaitAll(takers);
            CodeTake again = codes.TakeAsync(code).GetAwaiter().GetResult();
            string late = codes.IssueAsync(Context()).GetAwaiter().GetResult()!;
            clock.Advance(TimeSpan.FromSeconds(59));
            string onTime = codes.IssueAsync(Context()).GetAwaiter().GetResult()!;
            clock.Advance(TimeSpan.FromSeconds(1));
            CodeTake expired = codes.TakeAsync(late).GetAwaiter().GetResult();
            CodeTake expiredAgain = codes.TakeAsync(late).GetAwaiter().GetResult();
            CodeTake replayedLate = codes.TakeAsync(code).GetAwaiter().GetResult();
            CodeTake fresh = codes.TakeAsync(onTime).GetAwaiter().GetResult();
            CodeTake unknown = codes.TakeAsync("never-issued").GetAwaiter().GetResult();
            return new CodeOutcome(code, storesPlainCode, takers.Select(t => t.Result.Outcome).ToList(), again, expired, expiredAgain, replayedLate, fresh, unknown);
        })
        .TheTest
        .ShouldPass<CodeOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a code is 32 random bytes, base64url ({outcome.Code.Length})", outcome.Code.Length == 43);
            because.ItsTrue("and only its hash is stored", !outcome.StoresPlainCode);
            because.ItsTrue($"of eight concurrent takers exactly one takes it ({string.Join(",", outcome.Racers)})",
                outcome.Racers.Count(r => r == CodeTakeOutcome.Taken) == 1 && outcome.Racers.Count(r => r == CodeTakeOutcome.Reused) == 7);
            because.ItsTrue("taking it again is a reuse that names the context to revoke", outcome.Again.Outcome == CodeTakeOutcome.Reused && outcome.Again.Context?.Handle == "alice");
            because.ItsTrue("at 60 seconds a code has expired and gives no context", outcome.Expired.Outcome == CodeTakeOutcome.Expired && outcome.Expired.Context is null);
            because.ItsTrue($"a late code tried again is still expired, not a reuse ({outcome.ExpiredAgain.Outcome})", outcome.ExpiredAgain.Outcome == CodeTakeOutcome.Expired && outcome.ExpiredAgain.Context is null);
            because.ItsTrue($"a redeemed code replayed after its lifetime is still a reuse ({outcome.ReplayedLate.Outcome})", outcome.ReplayedLate.Outcome == CodeTakeOutcome.Reused && outcome.ReplayedLate.Context?.Handle == "alice");
            because.ItsTrue("a younger code is still good", outcome.Fresh.Outcome == CodeTakeOutcome.Taken);
            because.ItsTrue("an unknown code is unknown", outcome.Unknown.Outcome == CodeTakeOutcome.Unknown);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CapEachPersonsLiveCodesAndForgetOldOnesCheaply()
    {
        When.A<ManualClock>("issues codes for one person past the cap, for another, then after a take, after expiry and after the remember window", () => new ManualClock(), (clock) =>
        {
            InMemoryAuthorizationCodeStore store = new InMemoryAuthorizationCodeStore();
            AuthorizationCodes codes = new AuthorizationCodes(store, Options() with { MaxLiveCodesPerPerson = 3 }, clock);
            List<string?> alice = Enumerable.Range(0, 4).Select(_ => codes.IssueAsync(Context()).GetAwaiter().GetResult()).ToList();
            string? bob = codes.IssueAsync(Context() with { Handle = "bob" }).GetAwaiter().GetResult();
            CodeTake taken = codes.TakeAsync(alice[0]).GetAwaiter().GetResult();
            string? afterTake = codes.IssueAsync(Context()).GetAwaiter().GetResult();
            string? stillFull = codes.IssueAsync(Context()).GetAwaiter().GetResult();
            clock.Advance(TimeSpan.FromSeconds(60));
            string? afterExpiry = codes.IssueAsync(Context()).GetAwaiter().GetResult();
            int heldAfterExpiry = store.Count;
            CodeTake reusedLate = codes.TakeAsync(alice[0]).GetAwaiter().GetResult();
            clock.Advance(InMemoryAuthorizationCodeStore.RememberAfterExpiry + TimeSpan.FromSeconds(60));
            string? muchLater = codes.IssueAsync(Context() with { Handle = "carol" }).GetAwaiter().GetResult();
            CodeTake forgotten = codes.TakeAsync(alice[0]).GetAwaiter().GetResult();
            return new CapOutcome(alice, bob, taken.Outcome, afterTake, stillFull, afterExpiry, heldAfterExpiry, reusedLate.Outcome, muchLater, store.Count, store.People, forgotten.Outcome);
        })
        .TheTest
        .ShouldPass<CapOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a person gets codes up to the cap and no more ({string.Join(",", outcome.Alice.Select(code => code is null ? "refused" : "issued"))})",
                outcome.Alice.Take(3).All(code => code is not null) && outcome.Alice[3] is null);
            because.ItsTrue("another person isn't held back by the first one's codes", outcome.Bob is not null);
            because.ItsTrue("taking a code frees its place, once", outcome.Taken == CodeTakeOutcome.Taken && outcome.AfterTake is not null && outcome.StillFull is null);
            because.ItsTrue($"expired codes free their places too, but are still held to catch reuse ({outcome.HeldAfterExpiry})", outcome.AfterExpiry is not null && outcome.HeldAfterExpiry == 6 && outcome.ReusedLate == CodeTakeOutcome.Reused);
            because.ItsTrue($"after the remember window old codes are forgotten ({outcome.HeldLater} held, {outcome.People} people)",
                outcome.MuchLater is not null && outcome.HeldLater == 1 && outcome.People == 1 && outcome.Forgotten == CodeTakeOutcome.Unknown);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ReadMaxAgeAndPromptLoginAndSayWhenASignInIsTooOld()
    {
        When.A<AuthorizationRequestValidator>("validates max_age and prompt values and asks each request about sign-ins of different ages", () => new AuthorizationRequestValidator(new ConfiguredOidcClients(Options().Clients), new ConfiguredProtectedResources(Options().Resources)), (validator) =>
        {
            DateTimeOffset now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
            AuthorizationRequest plain = Check(validator, Query()).Request!;
            AuthorizationRequest zero = Check(validator, Query(extra: ("max_age", "0"))).Request!;
            AuthorizationRequest hour = Check(validator, Query(extra: ("max_age", "3600"))).Request!;
            AuthorizationRequest login = Check(validator, Query(extra: ("prompt", "login login"))).Request!;
            AuthorizationRequest none = Check(validator, Query(extra: ("prompt", "none"))).Request!;
            Dictionary<string, bool> needs = new Dictionary<string, bool>
            {
                ["plain, a day old"] = plain.NeedsFreshSignIn(now.AddDays(-1), now),
                ["max_age=0, just now"] = zero.NeedsFreshSignIn(now, now),
                ["max_age=3600, an hour old"] = hour.NeedsFreshSignIn(now.AddSeconds(-3600), now),
                ["max_age=3600, an hour and a second old"] = hour.NeedsFreshSignIn(now.AddSeconds(-3601), now),
                ["prompt=login, just now"] = login.NeedsFreshSignIn(now, now),
                ["prompt=none, a day old"] = none.NeedsFreshSignIn(now.AddDays(-1), now)
            };
            return new FreshOutcome(zero.MaxAge, hour.MaxAge, login.PromptLogin && !login.PromptNone, none.PromptNone && !none.PromptLogin, needs);
        })
        .TheTest
        .ShouldPass<FreshOutcome>((because, outcome) =>
        {
            because.ItsTrue($"max_age is read in seconds ({outcome.Zero}, {outcome.Hour})", outcome.Zero == 0 && outcome.Hour == 3600);
            because.ItsTrue("prompt=login (even repeated) and prompt=none are read", outcome.Login && outcome.None);
            List<string> wrong = outcome.Needs.Where(pair => pair.Value != (pair.Key.StartsWith("max_age=0", StringComparison.Ordinal) || pair.Key.StartsWith("prompt=login", StringComparison.Ordinal) || pair.Key.EndsWith("and a second old", StringComparison.Ordinal)))
                .Select(pair => $"{pair.Key}={pair.Value}").ToList();
            because.ItsTrue($"only max_age=0, prompt=login and a sign-in past max_age need a fresh one ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseClientsAndResourcesThatCannotBeTrusted()
    {
        When.A<string[]>("validates options with bad clients and resources", () => new[] { "" }, (_) =>
        {
            Dictionary<string, bool> accepted = new Dictionary<string, bool>
            {
                ["good"] = Valid(Options()),
                ["secret client"] = Valid(Options(Client() with { TokenEndpointAuthMethod = "client_secret_basic" })),
                ["wildcard redirect"] = Valid(Options(Client() with { RedirectUris = new[] { "https://*.bamapps.net/cb" } })),
                ["http redirect"] = Valid(Options(Client() with { RedirectUris = new[] { "http://test.bamapps.net/cb" } })),
                ["loopback without port"] = Valid(Options(Client() with { RedirectUris = new[] { "http://127.0.0.1/cb" } })),
                ["fragment redirect"] = Valid(Options(Client() with { RedirectUris = new[] { Redirect + "#x" } })),
                ["internationalized host"] = Valid(Options(Client() with { RedirectUris = new[] { "https://b\u00fccher.example/cb" } })),
                ["non-ascii path"] = Valid(Options(Client() with { RedirectUris = new[] { "https://test.bamapps.net/caf\u00e9" } })),
                ["no live codes allowed"] = Valid(Options() with { MaxLiveCodesPerPerson = 0 }),
                ["too many live codes"] = Valid(Options() with { MaxLiveCodesPerPerson = 101 }),
                ["no redirect"] = Valid(Options(Client() with { RedirectUris = Array.Empty<string>() })),
                ["duplicate client"] = Valid(Options(Client(), Client())),
                ["http post-logout redirect"] = Valid(Options(Client() with { PostLogoutRedirectUris = new[] { "http://test.bamapps.net/out" } })),
                ["wildcard post-logout redirect"] = Valid(Options(Client() with { PostLogoutRedirectUris = new[] { "https://*.bamapps.net/out" } })),
                ["offline flag its scopes can't use"] = Valid(Options(Client() with { AllowOfflineAccess = true, AllowedScopes = new[] { "openid" } })),
                ["http resource"] = Valid(new OidcIssuerOptions { Issuer = "https://test.whoiam.is", Resources = new[] { new ProtectedResourceRecord { Resource = "http://x.example/", Name = "x" } } }),
                ["description for a scope it lacks"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:admin"] = "Run anything" } } } }),
                ["blank description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = "  " } } } }),
                ["long description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = new string('w', ProtectedResourceRecord.MaxScopeDescriptionLength + 1) } } } }),
                ["right-to-left override in a description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = "Read files\u202E ,etirw dna" } } } }),
                ["line separator in a description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = "Change files\u2028and more" } } } }),
                ["zero-width space in a description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = "Change\u200Bfiles" } } } }),
                ["two-line description"] = Valid(Options() with { Resources = new[] { Mcp() with { ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = "Change files\nand more" } } } }),
                ["openid as resource scope"] = Valid(new OidcIssuerOptions { Issuer = "https://test.whoiam.is", Resources = new[] { new ProtectedResourceRecord { Resource = "https://x.example/", Name = "x", Scopes = new Dictionary<string, BamAccess> { ["openid"] = BamAccess.Read } } } })
            };
            accepted["post-logout redirect"] = Valid(Options(Client() with { PostLogoutRedirectUris = new[] { "https://test.bamapps.net/out" } }));
            accepted["offline flag with offline_access listed"] = Valid(Options(Client() with { AllowOfflineAccess = true, AllowedScopes = new[] { "openid", "offline_access" } }));
            bool loopbackWithPort = Valid(Options(Client() with { RedirectUris = new[] { "http://127.0.0.1:8123/cb", "http://[::1]:8123/cb", "https://xn--bcher-kva.example/caf%C3%A9" } }));
            return new OptionsOutcome(accepted, loopbackWithPort);
        })
        .TheTest
        .ShouldPass<OptionsOutcome>((because, outcome) =>
        {
            because.ItsTrue("good options are accepted", outcome.Accepted["good"] && outcome.LoopbackWithPort && outcome.Accepted["offline flag with offline_access listed"] && outcome.Accepted["post-logout redirect"]);
            List<string> wrong = outcome.Accepted.Where(pair => pair.Key != "good" && pair.Key != "offline flag with offline_access listed" && pair.Key != "post-logout redirect" && pair.Value).Select(pair => pair.Key).ToList();
            because.ItsTrue($"every bad one is refused ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    internal static OidcClientRecord Client()
    {
        return new OidcClientRecord { ClientId = "sample", Name = "OIDC sample", RedirectUris = new[] { Redirect }, Verified = true };
    }

    private static ProtectedResourceRecord Mcp()
    {
        return Options().Resources[1];
    }

    internal static OidcIssuerOptions Options(params OidcClientRecord[] clients)
    {
        return new OidcIssuerOptions
        {
            Issuer = "https://test.whoiam.is",
            Clients = clients.Length == 0 ? new[] { Client(), Client() with { ClientId = "blocked", Blocked = true } } : clients,
            Resources = new[]
            {
                new ProtectedResourceRecord { Resource = Resource, Name = "whoiam.is userinfo" },
                new ProtectedResourceRecord { Resource = McpResource, Name = "bambot MCP", Scopes = new Dictionary<string, BamAccess> { ["mcp:read"] = BamAccess.Read, ["mcp:execute"] = BamAccess.Execute, ["mcp:write"] = BamAccess.Write },
                    ScopeDescriptions = new Dictionary<string, string> { ["mcp:write"] = WriteLine } }
            }
        };
    }

    internal static Dictionary<string, IReadOnlyList<string>> QueryWith(params (string Name, string Value)[] replace)
    {
        return Query(null, null, replace);
    }

    internal static Dictionary<string, IReadOnlyList<string>> Query(string? without = null, (string Name, string Value)? extra = null, params (string Name, string Value)[] replace)
    {
        Dictionary<string, IReadOnlyList<string>> query = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            ["client_id"] = new[] { "sample" },
            ["redirect_uri"] = new[] { Redirect },
            ["response_type"] = new[] { "code" },
            ["scope"] = new[] { "openid profile openid" },
            ["state"] = new[] { "s-1" },
            ["nonce"] = new[] { "n-1" },
            ["code_challenge"] = new[] { Challenge },
            ["code_challenge_method"] = new[] { "S256" },
            ["resource"] = new[] { Resource }
        };
        foreach ((string name, string value) in replace)
        {
            query[name] = new[] { value };
        }
        if (without is not null)
        {
            query.Remove(without);
        }
        if (extra is (string extraName, string extraValue))
        {
            query[extraName] = query.TryGetValue(extraName, out IReadOnlyList<string>? existing) ? existing.Append(extraValue).ToList() : new[] { extraValue };
        }
        return query;
    }

    private static AuthorizationRequestValidator Validator()
    {
        OidcIssuerOptions options = Options();
        return new AuthorizationRequestValidator(new ConfiguredOidcClients(options.Clients), new ConfiguredProtectedResources(options.Resources));
    }

    private static AuthorizationRequestCheck Check(AuthorizationRequestValidator validator, Dictionary<string, IReadOnlyList<string>> query)
    {
        return validator.ValidateAsync(query).GetAwaiter().GetResult();
    }

    private static AuthorizationCodeContext Context()
    {
        return new AuthorizationCodeContext
        {
            ClientId = "sample", RedirectUri = Redirect, CodeChallenge = Challenge, Scopes = new[] { "openid" }, Resource = Resource,
            Handle = "alice", CredentialId = "cred-1", AuthTime = DateTimeOffset.UnixEpoch
        };
    }

    private static bool Valid(OidcIssuerOptions options)
    {
        try
        {
            options.Validate();
            return true;
        }
        catch (ArgumentException)
        {
            return false;
        }
    }

    internal sealed class ManualClock : TimeProvider
    {
        private DateTimeOffset _now = new DateTimeOffset(2026, 12, 23, 12, 0, 0, TimeSpan.Zero);

        public override DateTimeOffset GetUtcNow() => _now;

        public void Advance(TimeSpan by) => _now += by;
    }

    private sealed record PkceOutcome(string Challenge, bool Matches, bool OtherMatches, bool ShortMatches, bool ReservedMatches, bool PlainMatches);

    private sealed record FreshOutcome(int? Zero, int? Hour, bool Login, bool None, Dictionary<string, bool> Needs);

    private sealed record CapOutcome(List<string?> Alice, string? Bob, CodeTakeOutcome Taken, string? AfterTake, string? StillFull, string? AfterExpiry, int HeldAfterExpiry, CodeTakeOutcome ReusedLate, string? MuchLater, int HeldLater, int People, CodeTakeOutcome Forgotten);

    private sealed record CodeOutcome(string Code, bool StoresPlainCode, List<CodeTakeOutcome> Racers, CodeTake Again, CodeTake Expired, CodeTake ExpiredAgain, CodeTake ReplayedLate, CodeTake Fresh, CodeTake Unknown);

    private sealed record OptionsOutcome(Dictionary<string, bool> Accepted, bool LoopbackWithPort);

    private sealed record WriteScopeOutcome(AuthorizationRequestCheck Mcp, AuthorizationRequestCheck Userinfo);

    private sealed record OfflineScopeOutcome(AuthorizationRequestCheck Dropped, AuthorizationRequestCheck Alone, AuthorizationRequestCheck Kept);
}
