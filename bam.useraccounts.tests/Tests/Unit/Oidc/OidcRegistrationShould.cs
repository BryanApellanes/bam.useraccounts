using Bam.Data.Repositories;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Tests.TestClasses;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

/// <summary>
/// Dynamic client registration (bam.useraccounts#113): the owner's policy, loopback redirect ports, how registered
/// clients are stored, found, kept alive and expired, and how authorize treats them.
/// </summary>
[UnitTestMenu("Oidc Registration Should", Selector = "oidcreg")]
public class OidcRegistrationShould : UnitTestMenuContainer
{
    private const string Mcp = "https://test.bambot.net/mcp";
    private const string UserInfo = "https://test.whoiam.is/oauth/userinfo";
    private const string Loopback = "http://127.0.0.1:4321/callback";
    private const string Challenge = "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM";

    public OidcRegistrationShould(ServiceRegistry serviceRegistry) : base(serviceRegistry)
    {
    }

    [UnitTest]
    public void AcceptOnlyWhatTheOwnersPolicyAllows()
    {
        When.A<ClientRegistrationPolicy>("checks registrations that keep and break each rule", () => new ClientRegistrationPolicy(Options(), new ConfiguredProtectedResources(Options().Resources)), (policy) =>
        {
            ClientRegistrationRequest good = new ClientRegistrationRequest { RedirectUris = new[] { Loopback, "https://app.example/cb" }, ClientName = "  Claude Desktop  ", Scope = "openid mcp:read" };
            Dictionary<string, ClientRegistrationRequest> rows = new Dictionary<string, ClientRegistrationRequest>
            {
                ["accepted: good"] = good,
                ["accepted: only redirect_uris"] = new ClientRegistrationRequest { RedirectUris = new[] { "https://app.example/cb" } },
                ["accepted: none, both grants, code, dpop true"] = good with { TokenEndpointAuthMethod = "none", GrantTypes = new[] { "authorization_code", "refresh_token" }, ResponseTypes = new[] { "code" }, DpopBoundAccessTokens = true },
                ["accepted: [::1] with a port"] = good with { RedirectUris = new[] { "http://[::1]:8080/cb" } },
                ["accepted: five redirect URIs"] = good with { RedirectUris = Enumerable.Range(1, 5).Select(n => $"https://app.example/cb{n}").ToList() },
                ["no redirect URIs"] = good with { RedirectUris = Array.Empty<string>() },
                ["missing redirect URIs"] = good with { RedirectUris = null },
                ["six redirect URIs"] = good with { RedirectUris = Enumerable.Range(1, 6).Select(n => $"https://app.example/cb{n}").ToList() },
                ["plain http"] = good with { RedirectUris = new[] { "http://app.example/cb" } },
                ["loopback without a port"] = good with { RedirectUris = new[] { "http://127.0.0.1/cb" } },
                ["localhost"] = good with { RedirectUris = new[] { "http://localhost:4321/cb" } },
                ["a wildcard"] = good with { RedirectUris = new[] { "https://*.example/cb" } },
                ["a fragment"] = good with { RedirectUris = new[] { "https://app.example/cb#x" } },
                ["user info"] = good with { RedirectUris = new[] { "https://me@app.example/cb" } },
                ["a custom scheme"] = good with { RedirectUris = new[] { "com.example.app:/cb" } },
                ["a redirect URI twice"] = good with { RedirectUris = new[] { Loopback, Loopback } },
                ["a client secret"] = good with { TokenEndpointAuthMethod = "client_secret_basic" },
                ["an actor client"] = good with { TokenEndpointAuthMethod = "private_key_jwt" },
                ["dpop false"] = good with { DpopBoundAccessTokens = false },
                ["implicit grant"] = good with { GrantTypes = new[] { "authorization_code", "implicit" } },
                ["refresh only"] = good with { GrantTypes = new[] { "refresh_token" } },
                ["no grants"] = good with { GrantTypes = Array.Empty<string>() },
                ["token response"] = good with { ResponseTypes = new[] { "token" } },
                ["a long name"] = good with { ClientName = new string('a', ClientRegistrationPolicy.MaxNameLength + 1) },
                ["a control character in the name"] = good with { ClientName = "Claude\nDesktop" },
                ["a right-to-left override in the name"] = good with { ClientName = "Claude \u202EetkseD" },
                ["a left-to-right embedding in the name"] = good with { ClientName = "Claude \u202ADesktop" },
                ["a right-to-left embedding in the name"] = good with { ClientName = "Claude \u202BDesktop" },
                ["a right-to-left mark in the name"] = good with { ClientName = "Claude\u200F Desktop" },
                ["a line separator in the name"] = good with { ClientName = "Claude\u2028Desktop" },
                ["a private-use character in the name"] = good with { ClientName = "Claude \uE000" },
                ["accepted: an accented name"] = good with { ClientName = "Caf\u00E9 \u00D1and\u00FA" },
                ["only offline_access without the refresh grant"] = good with { Scope = "offline_access" },
                ["accepted: offline_access with the refresh grant"] = good with { Scope = "offline_access", GrantTypes = new[] { "authorization_code", "refresh_token" } },
                ["a scope for a resource it may not use"] = good with { Scope = "openid admin:all" },
                ["an unknown scope"] = good with { Scope = "openid launch-missiles" },
                ["a blank scope"] = good with { Scope = "  " }
            };
            Dictionary<string, RegistrationCheck> checks = rows.ToDictionary(row => row.Key, row => policy.Check(row.Value));
            return new PolicyOutcome(checks, policy.Check(good).Accepted!, policy.Check(new ClientRegistrationRequest { RedirectUris = new[] { Loopback } }).Accepted!,
                policy.Check(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, GrantTypes = new[] { "authorization_code", "refresh_token" } }).Accepted!);
        })
        .TheTest
        .ShouldPass<PolicyOutcome>((because, outcome) =>
        {
            List<string> wrong = outcome.Checks.Where(pair => (pair.Value.Accepted is not null) != pair.Key.StartsWith("accepted", StringComparison.Ordinal)).Select(pair => pair.Key).ToList();
            because.ItsTrue($"each rule accepts and refuses what it should ({string.Join(", ", wrong)})", wrong.Count == 0);
            because.ItsTrue("a bad redirect URI is invalid_redirect_uri", outcome.Checks["plain http"].Refused!.Error == ClientRegistrationPolicy.InvalidRedirectUri);
            because.ItsTrue("a secret is invalid_client_metadata", outcome.Checks["a client secret"].Refused!.Error == ClientRegistrationPolicy.InvalidClientMetadata);
            because.ItsTrue($"the name is trimmed ({outcome.Good.Name})", outcome.Good.Name == "Claude Desktop");
            because.ItsTrue($"the registered scopes are kept ({string.Join(" ", outcome.Good.Scopes)})", string.Join(" ", outcome.Good.Scopes) == "openid mcp:read");
            because.ItsTrue($"the client may use only the registration resources ({string.Join(" ", outcome.Good.Resources)})", string.Join(" ", outcome.Good.Resources) == Mcp);
            because.ItsTrue($"no name gets the unnamed label ({outcome.Defaults.Name})", outcome.Defaults.Name == ClientRegistrationPolicy.UnnamedClient);
            because.ItsTrue($"no scope means the OpenID scopes and the resource's, without offline_access ({string.Join(" ", outcome.Defaults.Scopes)})",
                string.Join(" ", outcome.Defaults.Scopes) == "openid profile email mcp:read mcp:write");
            because.ItsTrue($"asking for refresh tokens keeps offline_access ({string.Join(" ", outcome.WithRefresh.Scopes)})", outcome.WithRefresh.Scopes.Contains(OidcScopes.OfflineAccess));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void LetTheOperatorKeepRefreshTokensFromRegisteredClients()
    {
        When.A<OidcAuthorizationShould.ManualClock>("registers clients asking for offline_access with the setting on and off, then turns it off under an earlier one (bam.useraccounts#170)", () => new OidcAuthorizationShould.ManualClock(), (clock) =>
        {
            OidcIssuerOptions on = Options();
            OidcIssuerOptions off = Options() with { RegistrationOfflineAccess = false };
            InMemoryDynamicClientStore store = new InMemoryDynamicClientStore();
            ClientRegistration openRegistration = new ClientRegistration(new ClientRegistrationPolicy(on, new ConfiguredProtectedResources(on.Resources)), store, on, clock);
            ClientRegistration closedRegistration = new ClientRegistration(new ClientRegistrationPolicy(off, new ConfiguredProtectedResources(off.Resources)), store, off, clock);
            string[] withRefresh = { "authorization_code", "refresh_token" };
            ClientRegistrationResponse kept = openRegistration.Register(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, GrantTypes = withRefresh, Scope = "openid offline_access mcp:read" }).Registered!;
            ClientRegistrationResponse stripped = closedRegistration.Register(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, GrantTypes = withRefresh, Scope = "openid offline_access mcp:read" }).Registered!;
            ClientRegistrationResponse defaulted = closedRegistration.Register(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, GrantTypes = withRefresh }).Registered!;
            RegistrationRefusal? onlyOffline = closedRegistration.Register(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, GrantTypes = withRefresh, Scope = "offline_access" }).Refused;
            OidcClientRecord keptWhileOn = new RegisteredOidcClients(on, store, clock).FindAsync(kept.ClientId).GetAwaiter().GetResult()!;
            OidcClientRecord keptAfterOff = new RegisteredOidcClients(off, store, clock).FindAsync(kept.ClientId).GetAwaiter().GetResult()!;
            OidcClientRecord strippedClient = new RegisteredOidcClients(on, store, clock).FindAsync(stripped.ClientId).GetAwaiter().GetResult()!;
            return new OfflineRegistrationOutcome(kept, stripped, defaulted, onlyOffline, keptWhileOn.AllowOfflineAccess, keptAfterOff.AllowOfflineAccess, strippedClient.AllowOfflineAccess, Options().RegistrationOfflineAccess);
        })
        .TheTest
        .ShouldPass<OfflineRegistrationOutcome>((because, outcome) =>
        {
            because.ItsTrue("the setting is on by default, so MCP clients stay connected", outcome.OnByDefault);
            because.ItsTrue($"with it on, a registration keeps offline_access and the refresh_token grant ({outcome.Kept.Scope}; {string.Join(" ", outcome.Kept.GrantTypes)})",
                outcome.Kept.Scope.Split(' ').Contains("offline_access") && outcome.Kept.GrantTypes.Contains("refresh_token") && outcome.KeptWhileOn);
            because.ItsTrue($"with it off, the registration response lists neither ({outcome.Stripped.Scope}; {string.Join(" ", outcome.Stripped.GrantTypes)})",
                !outcome.Stripped.Scope.Split(' ').Contains("offline_access") && !outcome.Stripped.GrantTypes.Contains("refresh_token") && outcome.Stripped.Scope.Split(' ').Contains("mcp:read"));
            because.ItsTrue("and the client doesn't get AllowOfflineAccess", !outcome.StrippedAllowed);
            because.ItsTrue($"a registration without scope gets every other scope, but not offline_access ({outcome.Defaulted.Scope})",
                !outcome.Defaulted.Scope.Split(' ').Contains("offline_access") && outcome.Defaulted.Scope.Split(' ').Contains("openid") && !outcome.Defaulted.GrantTypes.Contains("refresh_token"));
            because.ItsTrue($"one asking only for offline_access is refused ({outcome.OnlyOffline?.Description})", outcome.OnlyOffline?.Error == "invalid_client_metadata" && outcome.OnlyOffline.Description.Contains("isn't offered", StringComparison.Ordinal));
            because.ItsTrue("a client registered while it was on loses AllowOfflineAccess once it's off", !outcome.KeptAfterOff);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MatchALoopbackRedirectOnAnyPortAndEverythingElseExactly()
    {
        When.A<OidcClientRecord>("compares redirect URIs against loopback and https registrations", () => new OidcClientRecord
        {
            ClientId = "dyn_x", Name = "x", RedirectUris = new[] { Loopback, "https://app.example/cb", "http://[::1]:8080/cb", "https://app.example:8443/cb" }
        }, (client) => new Dictionary<string, bool>
        {
            ["allowed: the registered loopback URI"] = client.Allows(Loopback),
            ["allowed: the loopback URI on another port"] = client.Allows("http://127.0.0.1:55123/callback"),
            ["allowed: [::1] on another port"] = client.Allows("http://[::1]:9/cb"),
            ["allowed: the https URI"] = client.Allows("https://app.example/cb"),
            ["the loopback URI without a port"] = client.Allows("http://127.0.0.1/callback"),
            ["another path"] = client.Allows("http://127.0.0.1:4321/other"),
            ["an added query"] = client.Allows("http://127.0.0.1:5555/callback?x=1"),
            ["user info after the port"] = client.Allows("http://127.0.0.1:4321@evil.example/callback"),
            ["a port past 65535"] = client.Allows("http://127.0.0.1:99999/callback"),
            ["port zero"] = client.Allows("http://127.0.0.1:0/callback"),
            ["localhost"] = client.Allows("http://localhost:4321/callback"),
            ["https on another port"] = client.Allows("https://app.example:444/cb"),
            ["allowed: https on its registered port"] = client.Allows("https://app.example:8443/cb"),
            ["https registered with a port, asked on another"] = client.Allows("https://app.example:9443/cb"),
            ["https loopback"] = client.Allows("https://127.0.0.1:4321/callback"),
            ["a different case"] = client.Allows("HTTP://127.0.0.1:4321/callback")
        })
        .TheTest
        .ShouldPass<Dictionary<string, bool>>((because, answers) =>
        {
            List<string> wrong = answers.Where(pair => pair.Value != pair.Key.StartsWith("allowed", StringComparison.Ordinal)).Select(pair => pair.Key).ToList();
            because.ItsTrue($"only the port of a loopback redirect may differ ({string.Join(", ", wrong)})", wrong.Count == 0);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void StoreFindKeepAliveAndExpireRegisteredClients()
    {
        foreach (string kind in new[] { "in memory", "persisted", "in the object store" })
        {
            When.A<OidcAuthorizationShould.ManualClock>($"registers, looks up, uses, blocks and outlives clients {kind}", () => new OidcAuthorizationShould.ManualClock(), (clock) =>
            {
                OidcIssuerOptions options = Options();
                IDynamicClientStore store = kind switch
                {
                    "in memory" => new InMemoryDynamicClientStore(),
                    // The repository whoiam.is binds (bam.protocol's persistent actor stores); a fake one hid bam.data.objects#32 (a computed property dropped every read).
                    "in the object store" => new PersistedDynamicClientStore(HandoverFixture.CreateObjectDataRepository(nameof(StoreFindKeepAliveAndExpireRegisteredClients))),
                    _ => new PersistedDynamicClientStore(FakeRepository(new List<DynamicClientRecord>()))
                };
                RegisteredOidcClients clients = new RegisteredOidcClients(options, store, clock);
                ClientRegistration registration = new ClientRegistration(new ClientRegistrationPolicy(options, new ConfiguredProtectedResources(options.Resources)), store, options, clock);
                ClientRegistrationResponse first = registration.Register(new ClientRegistrationRequest { RedirectUris = new[] { Loopback }, ClientName = "First", Scope = "openid mcp:read" }).Registered!;
                OidcClientRecord found = clients.FindAsync(first.ClientId).GetAwaiter().GetResult()!;
                store.Add(new DynamicClientRecord { ClientId = "sample", Name = "Impostor", RedirectUris = "https://evil.example/cb", CreatedUtc = clock.GetUtcNow().UtcDateTime });
                OidcClientRecord configuredWins = clients.FindAsync("sample").GetAwaiter().GetResult()!;
                clock.Advance(TimeSpan.FromMinutes(5));
                clients.MarkUsed(first.ClientId);
                DateTime? usedAt = store.Find(first.ClientId)!.LastUsedUtc;
                clock.Advance(TimeSpan.FromMinutes(10));
                clients.MarkUsed(first.ClientId);
                DateTime? usedAgainSoon = store.Find(first.ClientId)!.LastUsedUtc;
                ClientRegistrationResponse second = registration.Register(new ClientRegistrationRequest { RedirectUris = new[] { "https://app.example/cb" } }).Registered!;
                store.SetBlocked(second.ClientId, true);
                OidcClientRecord? blocked = clients.FindAsync(second.ClientId).GetAwaiter().GetResult();
                clock.Advance(TimeSpan.FromDays(29));
                clients.MarkUsed(first.ClientId);
                clock.Advance(TimeSpan.FromDays(2));
                OidcClientRecord? keptAlive = clients.FindAsync(first.ClientId).GetAwaiter().GetResult();
                OidcClientRecord? expired = clients.FindAsync(second.ClientId).GetAwaiter().GetResult();
                bool expiredStillStored = store.Find(second.ClientId) is not null;
                registration.Register(new ClientRegistrationRequest { RedirectUris = new[] { "https://third.example/cb" } });
                bool sweptOnRegistration = store.Find(second.ClientId) is null;
                return new StoreOutcome(first, found, configuredWins, usedAt, usedAgainSoon, blocked, keptAlive, expired, expiredStillStored, sweptOnRegistration, store.List().Count,
                    clients.FindAsync("dyn_unknown").GetAwaiter().GetResult(), clock.GetUtcNow().UtcDateTime);
            })
            .TheTest
            .ShouldPass<StoreOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the provider makes a dyn_ id of 128 random bits ({outcome.First.ClientId})", outcome.First.ClientId.StartsWith(ClientRegistration.ClientIdPrefix, StringComparison.Ordinal) && outcome.First.ClientId.Length == 26);
                because.ItsTrue("the response describes a public, DPoP-bound client", outcome.First.TokenEndpointAuthMethod == "none" && outcome.First.DpopBoundAccessTokens && outcome.First.Scope == "openid mcp:read");
                because.ItsTrue("the registered client is found as dynamic, public and never verified",
                    outcome.Found.Origin == OidcClientOrigin.Dynamic && !outcome.Found.Verified && !outcome.Found.ShownAsVerified && outcome.Found.TokenEndpointAuthMethod == OidcClientRecord.PublicClient);
                because.ItsTrue("with its redirect URIs, scopes and resource", outcome.Found.Allows(Loopback) && outcome.Found.MayAskFor("mcp:read") && !outcome.Found.MayAskFor("mcp:write") && outcome.Found.MayUseResource(Mcp) && !outcome.Found.MayUseResource(UserInfo));
                because.ItsTrue("a configured id always wins over a stored one", outcome.ConfiguredWins.Origin == OidcClientOrigin.Static && outcome.ConfiguredWins.Name == "OIDC sample");
                because.ItsTrue($"using it records when ({outcome.UsedAt})", outcome.UsedAt is not null);
                because.ItsTrue("but not again within the hour", outcome.UsedAgainSoon == outcome.UsedAt);
                because.ItsTrue("a blocked client is found blocked, so authorize refuses it", outcome.Blocked is not null && outcome.Blocked.Blocked);
                because.ItsTrue("a client used within its lifetime stays", outcome.KeptAlive is not null);
                because.ItsTrue("a client unused for 30 days is gone at once", outcome.Expired is null);
                because.ItsTrue("even while still stored", outcome.ExpiredStillStored);
                because.ItsTrue("and the next registration sweeps it out", outcome.SweptOnRegistration);
                because.ItsTrue($"leaving only the kept client and the new one: the old impostor row is swept too ({outcome.Remaining})", outcome.Remaining == 2);
                because.ItsTrue("an unknown id isn't found", outcome.Unknown is null);
            })
            .SoBeHappy()
            .UnlessItFailed();
        }
    }

    [UnitTest]
    public void ShowARegisteredClientsErrorsAndHoldItToItsResourcesAndScopes()
    {
        When.A<AuthorizationRequestValidator>("validates requests from a registered client and from a configured one", () =>
        {
            OidcIssuerOptions options = Options();
            InMemoryDynamicClientStore store = new InMemoryDynamicClientStore();
            store.Add(new DynamicClientRecord { ClientId = "dyn_a", Name = "A", RedirectUris = Loopback, AllowedScopes = "openid mcp:read", AllowedResources = Mcp, CreatedUtc = DateTime.UtcNow });
            return new AuthorizationRequestValidator(new RegisteredOidcClients(options, store, TimeProvider.System), new ConfiguredProtectedResources(options.Resources));
        }, (validator) =>
        {
            Dictionary<string, AuthorizationRequestCheck> checks = new Dictionary<string, AuthorizationRequestCheck>
            {
                ["registered, allowed, another port"] = Check(validator, Query("dyn_a", "http://127.0.0.1:60000/callback", Mcp, "openid mcp:read")),
                ["registered, bad response_type"] = Check(validator, Query("dyn_a", Loopback, Mcp, "openid", ("response_type", "token"))),
                ["registered, resource it may not use"] = Check(validator, Query("dyn_a", Loopback, UserInfo, "openid")),
                ["registered, scope it didn't register"] = Check(validator, Query("dyn_a", Loopback, Mcp, "openid mcp:write")),
                ["configured, bad response_type"] = Check(validator, Query("sample", OidcAuthorizationShould.Client().RedirectUris[0], Mcp, "openid", ("response_type", "token"))),
                ["configured, any resource and scope"] = Check(validator, Query("sample", OidcAuthorizationShould.Client().RedirectUris[0], Mcp, "openid mcp:write"))
            };
            return checks;
        })
        .TheTest
        .ShouldPass<Dictionary<string, AuthorizationRequestCheck>>((because, checks) =>
        {
            because.ItsTrue($"a registered client's allowed request is valid ({checks["registered, allowed, another port"].Kind})", checks["registered, allowed, another port"].Kind == AuthorizationCheckKind.Valid);
            because.ItsTrue("a registered client's error is shown, not redirected", checks["registered, bad response_type"].Kind == AuthorizationCheckKind.ShowError && checks["registered, bad response_type"].Error == AuthorizationErrors.UnsupportedResponseType);
            because.ItsTrue("a resource outside its list is shown as invalid_target", checks["registered, resource it may not use"].Kind == AuthorizationCheckKind.ShowError && checks["registered, resource it may not use"].Error == AuthorizationErrors.InvalidTarget);
            because.ItsTrue("a scope it didn't register is shown as invalid_scope", checks["registered, scope it didn't register"].Kind == AuthorizationCheckKind.ShowError && checks["registered, scope it didn't register"].Error == AuthorizationErrors.InvalidScope);
            because.ItsTrue("a configured client's error still goes back to it", checks["configured, bad response_type"].Kind == AuthorizationCheckKind.RedirectError);
            because.ItsTrue("and a configured client keeps every resource and scope", checks["configured, any resource and scope"].Kind == AuthorizationCheckKind.Valid);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AdvertiseAndCheckRegistrationOnlyWhenTheOwnerOpensIt()
    {
        When.A<OidcIssuerOptions>("composes discovery with and without registration resources, and validates bad settings", () => Options(), (options) =>
        {
            OidcIssuerOptions closed = options with { RegistrationResources = Array.Empty<string>() };
            return new SettingsOutcome(
                DiscoveryDocument.Compose(options).RegistrationEndpoint,
                DiscoveryDocument.Compose(closed).RegistrationEndpoint,
                closed.RegistrationEnabled,
                Valid(options with { RegistrationResources = new[] { "https://unknown.example/" } }),
                Valid(options with { UnusedClientLifetime = TimeSpan.FromHours(12) }),
                Valid(options with { UnusedClientLifetime = TimeSpan.FromDays(366) }),
                Valid(options));
        })
        .TheTest
        .ShouldPass<SettingsOutcome>((because, outcome) =>
        {
            because.ItsTrue($"discovery advertises registration when it's open ({outcome.Open})", outcome.Open == "https://test.whoiam.is" + OidcRoutes.Register);
            because.ItsTrue("and not when it's closed, the default", outcome.Closed is null && !outcome.ClosedEnabled);
            because.ItsTrue("a registration resource must be a configured resource", !outcome.UnknownResource);
            because.ItsTrue("the unused lifetime is from 1 to 365 days", !outcome.HalfDay && !outcome.OverAYear && outcome.Good);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static OidcIssuerOptions Options()
    {
        return OidcAuthorizationShould.Options() with
        {
            Resources = OidcAuthorizationShould.Options().Resources
                .Select(resource => resource.Resource == Mcp ? resource with { Scopes = new Dictionary<string, BamAccess> { ["mcp:read"] = BamAccess.Read, ["mcp:write"] = BamAccess.Write } } : resource)
                .Append(new ProtectedResourceRecord { Resource = "https://admin.example/", Name = "admin", Scopes = new Dictionary<string, BamAccess> { ["admin:all"] = BamAccess.Write } })
                .ToList(),
            RegistrationResources = new[] { Mcp }
        };
    }

    private static Dictionary<string, IReadOnlyList<string>> Query(string clientId, string redirectUri, string resource, string scope, params (string Name, string Value)[] replace)
    {
        Dictionary<string, IReadOnlyList<string>> query = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal)
        {
            ["client_id"] = new[] { clientId },
            ["redirect_uri"] = new[] { redirectUri },
            ["response_type"] = new[] { "code" },
            ["scope"] = new[] { scope },
            ["state"] = new[] { "s-1" },
            ["code_challenge"] = new[] { Challenge },
            ["code_challenge_method"] = new[] { "S256" },
            ["resource"] = new[] { resource }
        };
        foreach ((string name, string value) in replace)
        {
            query[name] = new[] { value };
        }
        return query;
    }

    private static AuthorizationRequestCheck Check(AuthorizationRequestValidator validator, Dictionary<string, IReadOnlyList<string>> query)
    {
        return validator.ValidateAsync(query).GetAwaiter().GetResult();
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

    // Answers client-id queries the way the repository does (case-insensitively, so the store's ordinal filter is
    // exercised); Create, Delete and RetrieveAll work on the list.
    private static IRepository FakeRepository(List<DynamicClientRecord> rows)
    {
        IRepository backing = Substitute.For<IRepository>();
        backing.Query<DynamicClientRecord>(Arg.Any<Dictionary<string, object>>())
            .Returns(callInfo =>
            {
                KeyValuePair<string, object> key = callInfo.Arg<Dictionary<string, object>>().Single();
                if (key.Key != nameof(DynamicClientRecord.ClientId))
                {
                    throw new ArgumentException("unexpected query property " + key.Key);
                }
                return rows.Where(row => string.Equals(row.ClientId, (string)key.Value, StringComparison.OrdinalIgnoreCase)).ToList();
            });
        backing.RetrieveAll<DynamicClientRecord>().Returns(callInfo => rows.ToList());
        backing.Create(Arg.Any<DynamicClientRecord>()).Returns(callInfo =>
        {
            rows.Add(callInfo.Arg<DynamicClientRecord>());
            return callInfo.Arg<DynamicClientRecord>();
        });
        backing.Delete(typeof(DynamicClientRecord), Arg.Any<object>()).Returns(callInfo => rows.Remove((DynamicClientRecord)callInfo.ArgAt<object>(1)));
        return backing;
    }

    private sealed record OfflineRegistrationOutcome(ClientRegistrationResponse Kept, ClientRegistrationResponse Stripped, ClientRegistrationResponse Defaulted, RegistrationRefusal? OnlyOffline,
        bool KeptWhileOn, bool KeptAfterOff, bool StrippedAllowed, bool OnByDefault);

    private sealed record PolicyOutcome(Dictionary<string, RegistrationCheck> Checks, AcceptedRegistration Good, AcceptedRegistration Defaults, AcceptedRegistration WithRefresh);

    private sealed record StoreOutcome(ClientRegistrationResponse First, OidcClientRecord Found, OidcClientRecord ConfiguredWins, DateTime? UsedAt, DateTime? UsedAgainSoon,
        OidcClientRecord? Blocked, OidcClientRecord? KeptAlive, OidcClientRecord? Expired, bool ExpiredStillStored, bool SweptOnRegistration, int Remaining, OidcClientRecord? Unknown, DateTime Now);

    private sealed record SettingsOutcome(string? Open, string? Closed, bool ClosedEnabled, bool UnknownResource, bool HalfDay, bool OverAYear, bool Good);
}
