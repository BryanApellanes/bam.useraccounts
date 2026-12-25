using System.Net;
using System.Security.Cryptography;
using Bam.Encryption;
using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("AccountEndpoints Should", Selector = "acep")]
public class AccountEndpointsShould : UnitTestMenuContainer
{
    private const string Evil = "https://evil.example";

    public AccountEndpointsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void OpenASessionAtSignUp()
    {
        When.A<AccountHost>("signs a person up through the endpoints",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator authenticator = new SyntheticAuthenticator();
                    AccountReply completed = host.SignUp("alice", "Alice Example", authenticator);
                    string? cookie = completed.SessionCookie;
                    AccountReply listed = host.Get("/account/passkeys", cookie);
                    AccountReply anonymous = host.Get("/account/passkeys");
                    AccountReply again = host.SignUp("alice", "Alice Again", new SyntheticAuthenticator());
                    return new SignUpOutcome(completed, completed.Status == HttpStatusCode.OK ? completed.As<SignedInResponse>() : null,
                        listed, listed.Status == HttpStatusCode.OK ? listed.As<PasskeyListResponse>() : null, anonymous, again,
                        host.Fixture.RegisteredPersons.Count, authenticator.CredentialIdBase64Url);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<SignUpOutcome>((because, outcome) =>
            {
                because.ItsTrue($"registration completes ({outcome.Completed.Status}: {outcome.Completed.Body})", outcome.Completed.Status == HttpStatusCode.OK);
                because.ItsTrue("the reply names the person and a local next URL", outcome.SignedIn?.Handle == "alice" && outcome.SignedIn.DisplayName == "Alice Example" && outcome.SignedIn.NextUrl == "/account" && outcome.SignedIn.ProfileCreated);
                because.ItsTrue("a session cookie is issued", outcome.Completed.SessionCookie is not null);
                string setCookie = (outcome.Completed.SetCookie ?? string.Empty).ToLowerInvariant();
                because.ItsTrue($"the cookie is HttpOnly, Secure and SameSite=Lax ({setCookie})", setCookie.Contains("httponly") && setCookie.Contains("secure") && setCookie.Contains("samesite=lax"));
                because.ItsTrue("the person's profile was registered once", outcome.RegisteredPersons == 1);
                because.ItsTrue($"the session lists the person's passkey ({outcome.Listed.Status})", outcome.Passkeys?.Passkeys.Count == 1 && outcome.Passkeys.Passkeys[0].Id == outcome.CredentialId);
                because.ItsTrue("and marks it as the session's own and the registered key set", outcome.Passkeys?.Passkeys[0].Current == true && outcome.Passkeys.Passkeys[0].RegisteredKeySet);
                because.ItsTrue("the list carries no key material", !outcome.Listed.Body.Contains("BEGIN", StringComparison.Ordinal) && !outcome.Listed.Body.Contains("publicKey", StringComparison.OrdinalIgnoreCase));
                because.ItsTrue($"without the cookie the list is 401, not a redirect ({outcome.Anonymous.Status})", outcome.Anonymous.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue($"a second sign-up for the handle is refused as taken ({outcome.Again.Status} {outcome.Again.ErrorCode})", outcome.Again.Status == HttpStatusCode.Conflict && outcome.Again.ErrorCode == AccountErrorCodes.HandleTaken);
                because.ItsTrue("and issues no cookie", outcome.Again.SessionCookie is null);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void SignInWithARegisteredPasskeyOnly()
    {
        When.A<AccountHost>("signs in through the endpoints",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator authenticator = new SyntheticAuthenticator();
                    host.SignUp("alice", "Alice Example", authenticator);
                    AccountReply scoped = host.SignIn(authenticator, "alice", "/app/start");
                    AccountReply discoverable = host.SignIn(authenticator, null, Evil + "/landing");
                    AccountReply schemeRelative = host.SignIn(authenticator, null, "//evil.example/landing");
                    AccountReply wrongOrigin = host.SignIn(authenticator, "alice", null, Evil);
                    AccountReply stranger = host.SignIn(new SyntheticAuthenticator(), "alice");
                    AccountReply unknownHandle = host.SignIn(authenticator, "nobody-here");
                    AccountReply malformed = host.Post("/account/passkey/assertion/complete", new AssertionBeginRequest { Handle = "alice" });
                    return new SignInOutcome(scoped, Parsed(scoped), discoverable, Parsed(discoverable), Parsed(schemeRelative), wrongOrigin, stranger, unknownHandle, malformed, host.Site.Strings.SignInFailedMessage);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<SignInOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a handle-scoped sign-in succeeds ({outcome.Scoped.Status}: {outcome.Scoped.Body})", outcome.Scoped.Status == HttpStatusCode.OK && outcome.Scoped.SessionCookie is not null);
                because.ItsTrue("and goes to the local return URL", outcome.ScopedBody?.Handle == "alice" && outcome.ScopedBody.NextUrl == "/app/start");
                because.ItsTrue($"a sign-in without a handle succeeds ({outcome.Discoverable.Status}: {outcome.Discoverable.Body})", outcome.Discoverable.Status == HttpStatusCode.OK && outcome.Discoverable.SessionCookie is not null);
                because.ItsTrue("an absolute return URL is replaced by the default", outcome.DiscoverableBody?.NextUrl == "/account");
                because.ItsTrue("a scheme-relative return URL is replaced by the default", outcome.SchemeRelativeBody?.NextUrl == "/account");
                Refused(because, "an assertion made for another origin", outcome.WrongOrigin, outcome.GenericMessage);
                Refused(because, "an assertion from a passkey that was never registered", outcome.Stranger, outcome.GenericMessage);
                Refused(because, "a sign-in for an unknown handle", outcome.UnknownHandle, outcome.GenericMessage);
                because.ItsTrue($"a body without a credential is a bad request ({outcome.Malformed.Status})", outcome.Malformed.Status == HttpStatusCode.BadRequest && outcome.Malformed.ErrorCode == AccountErrorCodes.BadRequest);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void NeverStoreAHandleNoSignUpCouldHaveMade()
    {
        When.A<AccountHost>("begins a sign-in for a 60,000-character handle, one with a reserved prefix, an unknown acceptable one, and a known one (bam.useraccounts#61)",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    host.SignUp("alice", "Alice Example", new SyntheticAuthenticator());
                    HandleBinding huge = Begin(host, new string('a', 60000));
                    HandleBinding reserved = Begin(host, host.Site.SignUp.ReservedHandlePrefixes.First() + "xyz");
                    HandleBinding unknown = Begin(host, "nobody-here");
                    HandleBinding known = Begin(host, "alice");
                    return new HandleBindingOutcome(huge, reserved, unknown, known);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<HandleBindingOutcome>((because, outcome) =>
            {
                because.ItsTrue($"an oversized handle gets options ({outcome.Huge.Status})", outcome.Huge.Status == HttpStatusCode.OK);
                because.ItsTrue($"and only the one-byte discoverable binding is stored ({outcome.Huge.BindingLength})", outcome.Huge.BindingLength == 1);
                because.ItsTrue($"a reserved-prefix handle gets the same ({outcome.Reserved.BindingLength})", outcome.Reserved.Status == HttpStatusCode.OK && outcome.Reserved.BindingLength == 1);
                because.ItsTrue($"both list no credentials, like an unknown acceptable handle ({outcome.Huge.Allowed}, {outcome.Reserved.Allowed}, {outcome.Unknown.Allowed})",
                    outcome.Huge.Allowed == 0 && outcome.Reserved.Allowed == 0 && outcome.Unknown.Allowed == 0);
                because.ItsTrue($"an acceptable handle is still bound to the ceremony ({outcome.Unknown.BindingLength}, {outcome.Known.BindingLength})",
                    outcome.Unknown.BindingLength == 1 + "nobody-here".Length && outcome.Known.BindingLength == 1 + "alice".Length);
                because.ItsTrue($"and a known handle still lists its passkey ({outcome.Known.Allowed})", outcome.Known.Allowed == 1);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void CapAHandleWhateverTheHostsPatternAllows()
    {
        When.A<AccountHost>("begins sign-ins under an unbounded handle pattern for handles of 60,000, 65 and 64 characters (bam.useraccounts#61)",
            () => new AccountHost(site => site.SignUp.HandlePattern = "^[a-z]+$"),
            (host) =>
            {
                try
                {
                    return new CapOutcome(Begin(host, new string('a', 60000)), Begin(host, new string('b', SignUpPolicy.MaxHandleLength + 1)),
                        Begin(host, new string('c', SignUpPolicy.MaxHandleLength)));
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<CapOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a 60,000-character handle stores only the one-byte binding ({outcome.Huge.Status}, {outcome.Huge.BindingLength})",
                    outcome.Huge.Status == HttpStatusCode.OK && outcome.Huge.BindingLength == 1);
                because.ItsTrue($"so does one a character over the cap ({outcome.OverCap.BindingLength})", outcome.OverCap.BindingLength == 1);
                because.ItsTrue($"a handle at the cap is bound ({outcome.AtCap.BindingLength})", outcome.AtCap.BindingLength == 1 + SignUpPolicy.MaxHandleLength);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static HandleBinding Begin(AccountHost host, string handle)
    {
        AccountReply reply = host.Post("/account/passkey/assertion/begin", new AssertionBeginRequest { Handle = handle });
        RequestOptionsResponse? body = reply.Status == HttpStatusCode.OK ? reply.As<RequestOptionsResponse>() : null;
        string ceremonyId = body?.CeremonyId ?? string.Empty;
        ConfirmationChallenge? binding = ceremonyId.Length == 0 ? null : host.Fixture.Passkeys.Challenges.Take("passkey-assertion-handle:" + ceremonyId);
        return new HandleBinding(reply.Status, binding?.ChallengeBytes?.Length ?? -1, body?.Options?.AllowCredentials?.Count ?? -1);
    }

    private sealed record HandleBinding(HttpStatusCode Status, int BindingLength, int Allowed);

    private sealed record CapOutcome(HandleBinding Huge, HandleBinding OverCap, HandleBinding AtCap);

    private sealed record HandleBindingOutcome(HandleBinding Huge, HandleBinding Reserved, HandleBinding Unknown, HandleBinding Known);

    [UnitTest]
    public void RefuseRequestsFromARelatedOrigin()
    {
        When.A<AccountHost>("lists a related origin, then receives requests from it (bam.useraccounts#50 review)",
            () => new AccountHost(passkeys: options =>
            {
                // The airroamer shape: no allowed origins of its own, only its related https origin.
                options.AllowedOrigins = new List<string>();
                options.RelatedOrigins = new List<string> { "https://test.airroamer.co" };
            }),
            (host) =>
            {
                try
                {
                    PasskeySignUpRequest request = new PasskeySignUpRequest { Handle = "bob", DisplayName = "Bob" };
                    AccountReply related = host.Post("/account/passkey/registration/begin", request, null, true, "https://test.airroamer.co");
                    AccountReply own = host.Post("/account/passkey/registration/begin", request, null, true, host.BaseUrl.TrimEnd('/'));
                    AssertionBeginRequest signIn = new AssertionBeginRequest();
                    AccountReply relatedHost = host.Post("/account/passkey/assertion/begin", signIn, null, true, "https://test.airroamer.co", "test.airroamer.co");
                    AccountReply otherPort = host.Post("/account/passkey/assertion/begin", signIn, null, true, "https://test.airroamer.co", "test.airroamer.co:8443");
                    AccountReply otherHost = host.Post("/account/passkey/assertion/begin", signIn, null, true, "https://test.airroamer.co", "whoiam.example");
                    return new RelatedGuardOutcome(related, own, relatedHost, otherPort, otherHost);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<RelatedGuardOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a POST from a related origin is refused: the request guard admits only the site's own and allowed origins ({outcome.Related.Status})",
                    outcome.Related.Status == HttpStatusCode.Forbidden && outcome.Related.ErrorCode == AccountErrorCodes.RequestRefused);
                because.ItsTrue($"a POST from the site's own origin is still accepted ({outcome.Own.Status})", outcome.Own.Status == HttpStatusCode.OK);
                because.ItsTrue($"the related site's own pages reach its sign-in behind a proxy that doesn't forward https ({outcome.RelatedHost.Status} {outcome.RelatedHost.ErrorCode})",
                    outcome.RelatedHost.Status == HttpStatusCode.OK);
                because.ItsTrue($"but not when the Host's port differs ({outcome.OtherPort.Status})", outcome.OtherPort.Status == HttpStatusCode.Forbidden);
                because.ItsTrue($"and not for another host's requests ({outcome.OtherHost.Status})", outcome.OtherHost.Status == HttpStatusCode.Forbidden && outcome.OtherHost.ErrorCode == AccountErrorCodes.RequestRefused);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseStateChangingRequestsThatAreNotTheSitesOwn()
    {
        When.A<AccountHost>("receives requests without the header or from another origin",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator authenticator = new SyntheticAuthenticator();
                    string cookie = host.SignUp("alice", "Alice Example", authenticator).SessionCookie!;
                    PasskeySignUpRequest request = new PasskeySignUpRequest { Handle = "bob", DisplayName = "Bob" };
                    AccountReply noHeader = host.Post("/account/passkey/registration/begin", request, null, false);
                    AccountReply foreign = host.Post("/account/passkey/registration/begin", request, null, true, Evil);
                    AccountReply own = host.Post("/account/passkey/registration/begin", request, null, true, host.BaseUrl.TrimEnd('/'));
                    AccountReply relyingParty = host.Post("/account/passkey/registration/begin", request, null, true, "https://lumberjack.live");
                    AccountReply signOutNoHeader = host.Post("/account/signout", new AssertionBeginRequest(), cookie, false);
                    AccountReply addForeign = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), cookie, true, Evil);
                    AccountReply stillSignedIn = host.Get("/account/passkeys", cookie);
                    return new GuardOutcome(noHeader, foreign, own, relyingParty, signOutNoHeader, addForeign, stillSignedIn);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<GuardOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a POST without the header is refused ({outcome.NoHeader.Status})", outcome.NoHeader.Status == HttpStatusCode.Forbidden && outcome.NoHeader.ErrorCode == AccountErrorCodes.RequestRefused);
                because.ItsTrue($"a POST from another origin is refused ({outcome.Foreign.Status})", outcome.Foreign.Status == HttpStatusCode.Forbidden && outcome.Foreign.ErrorCode == AccountErrorCodes.RequestRefused);
                because.ItsTrue($"a POST from the host's own origin is served ({outcome.Own.Status})", outcome.Own.Status == HttpStatusCode.OK);
                because.ItsTrue($"a POST from an allowed relying-party origin is served ({outcome.RelyingParty.Status})", outcome.RelyingParty.Status == HttpStatusCode.OK);
                because.ItsTrue($"a sign-out without the header is refused ({outcome.SignOutNoHeader.Status})", outcome.SignOutNoHeader.Status == HttpStatusCode.Forbidden && !outcome.SignOutNoHeader.ClearsSession);
                because.ItsTrue($"a signed-in POST from another origin is refused ({outcome.AddForeign.Status})", outcome.AddForeign.Status == HttpStatusCode.Forbidden);
                because.ItsTrue("and the session is untouched", outcome.StillSignedIn.Status == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ManagePasskeysForTheSessionsPersonOnly()
    {
        When.A<AccountHost>("adds, renames and removes passkeys through the endpoints",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    SyntheticAuthenticator bobs = new SyntheticAuthenticator();
                    string alice = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    string bob = host.SignUp("bob", "Bob Example", bobs).SessionCookie!;

                    AccountReply anonymousBegin = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest());
                    AccountReply anonymousRemove = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url);
                    AccountReply removeOnly = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, alice);

                    AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), alice);
                    byte[] challenge = Base64UrlEncoder.Default.Decode(begun.As<CreationOptionsResponse>().Options.Challenge);
                    AccountReply added = host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = begun.As<CreationOptionsResponse>().CeremonyId, Credential = second.Register(challenge), Name = "  phone  " }, alice);
                    AccountReply renamed = host.Post("/account/passkeys/" + first.CredentialIdBase64Url + "/name", new RenameRequest { Name = "laptop" }, alice);
                    AccountReply bobRenames = host.Post("/account/passkeys/" + first.CredentialIdBase64Url + "/name", new RenameRequest { Name = "mine now" }, bob);
                    AccountReply bobRemoves = host.Delete("/account/passkeys/" + second.CredentialIdBase64Url, bob);
                    PasskeyListResponse listed = host.Get("/account/passkeys", alice).As<PasskeyListResponse>();
                    PasskeyListResponse bobsList = host.Get("/account/passkeys", bob).As<PasskeyListResponse>();

                    AccountReply removeOther = host.Delete("/account/passkeys/" + second.CredentialIdBase64Url, alice);
                    AccountReply afterOther = host.Get("/account/passkeys", alice);
                    AccountReply secondSignsIn = host.SignIn(second, "alice");
                    return new ManageOutcome(anonymousBegin, anonymousRemove, removeOnly, added, renamed, bobRenames, bobRemoves, listed, bobsList, removeOther, afterOther, secondSignsIn,
                        first.CredentialIdBase64Url, second.CredentialIdBase64Url);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<ManageOutcome>((because, outcome) =>
            {
                because.ItsTrue($"adding a passkey needs a session ({outcome.AnonymousBegin.Status})", outcome.AnonymousBegin.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue($"removing a passkey needs a session ({outcome.AnonymousRemove.Status})", outcome.AnonymousRemove.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue($"a person's only passkey cannot be removed ({outcome.RemoveOnly.Status})", outcome.RemoveOnly.Status == HttpStatusCode.Conflict && outcome.RemoveOnly.ErrorCode == AccountErrorCodes.LastPasskey);
                because.ItsTrue($"a signed-in person adds a passkey ({outcome.Added.Status}: {outcome.Added.Body})", outcome.Added.Status == HttpStatusCode.OK && outcome.Added.As<PasskeyAddedResponse>().CredentialId == outcome.SecondId);
                because.ItsTrue($"and renames one ({outcome.Renamed.Status})", outcome.Renamed.Status == HttpStatusCode.NoContent);
                because.ItsTrue($"another person cannot rename it ({outcome.BobRenames.Status})", outcome.BobRenames.Status == HttpStatusCode.NotFound);
                because.ItsTrue($"or remove it ({outcome.BobRemoves.Status})", outcome.BobRemoves.Status == HttpStatusCode.NotFound);
                because.ItsTrue("the list shows both passkeys under their names", outcome.Listed.Passkeys.Count == 2
                    && outcome.Listed.Passkeys.Single(passkey => passkey.Id == outcome.FirstId).Name == "laptop"
                    && outcome.Listed.Passkeys.Single(passkey => passkey.Id == outcome.SecondId).Name == "phone");
                because.ItsTrue("only the session's own passkey is marked current", outcome.Listed.Passkeys.Single(passkey => passkey.Current).Id == outcome.FirstId);
                because.ItsTrue("another person's list holds only their own passkey", outcome.BobsList.Passkeys.Count == 1 && outcome.BobsList.Passkeys[0].Id != outcome.FirstId && outcome.BobsList.Passkeys[0].Id != outcome.SecondId);
                because.ItsTrue($"removing another of one's passkeys keeps the session ({outcome.RemoveOther.Status})", outcome.RemoveOther.Status == HttpStatusCode.OK && !outcome.RemoveOther.As<SignedOutResponse>().SignedOut && outcome.AfterOther.Status == HttpStatusCode.OK);
                because.ItsTrue($"the removed passkey no longer signs in ({outcome.SecondSignsIn.Status})", outcome.SecondSignsIn.Status == HttpStatusCode.BadRequest && outcome.SecondSignsIn.ErrorCode == AccountErrorCodes.SignInFailed);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ExportPinSettingsForTheSessionsOwnPasskeysOnly()
    {
        When.A<AccountHost>("asks for the pin settings of its own passkeys, another person's, an unknown one and without a session",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    SyntheticAuthenticator bobs = new SyntheticAuthenticator();
                    string alice = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    string bob = host.SignUp("bob", "Bob Example", bobs).SessionCookie!;
                    CreationOptionsResponse adding = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), alice).As<CreationOptionsResponse>();
                    byte[] challenge = Base64UrlEncoder.Default.Decode(adding.Options.Challenge);
                    host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = adding.CeremonyId, Credential = second.Register(challenge), Name = "phone" }, alice);

                    AccountReply own = host.Get("/account/passkeys/" + first.CredentialIdBase64Url + "/pin", alice);
                    AccountReply secondPin = host.Get("/account/passkeys/" + second.CredentialIdBase64Url + "/pin", alice);
                    AccountReply bobsPin = host.Get("/account/passkeys/" + first.CredentialIdBase64Url + "/pin", bob);
                    AccountReply unknown = host.Get("/account/passkeys/" + Base64UrlEncoder.Default.Encode(new byte[] { 9, 9, 9 }) + "/pin", alice);
                    AccountReply anonymous = host.Get("/account/passkeys/" + first.CredentialIdBase64Url + "/pin");
                    AccountReply page = host.Get("/account", alice);

                    // The exported JSON, bound as is, configures a pinned sign-in that accepts this passkey (#51).
                    PinnedPasskeyCredential bound = PasskeyJson.Deserialize<PinnedPasskeyCredential>(System.Text.Encoding.UTF8.GetBytes(own.Body));
                    PasskeyOptions options = PasskeyFixture.DefaultOptions();
                    string? invalid = null;
                    try
                    {
                        bound.Validate(options);
                    }
                    catch (Exception e)
                    {
                        invalid = e.Message;
                    }
                    PinnedPasskeySignIn pinnedSignIn = new PinnedPasskeySignIn(options, bound, new InMemoryConfirmationChallengeRepository(), new InMemoryPasskeyCounterStore(), new DetachedSignatureVerifier());
                    PasskeyRequestOptions begun = pinnedSignIn.Begin();
                    PasskeySignInResult pinned = pinnedSignIn.Complete(first.Assert(Base64UrlEncoder.Default.Decode(begun.Challenge), ceremonyId: begun.CeremonyId,
                        userHandle: own.As<PasskeyPinSettings>().UserHandle));
                    return new PinOutcome(own, secondPin, bobsPin, unknown, anonymous, page, first.CredentialIdBase64Url, second.CredentialIdBase64Url,
                        first.PublicKeyPem, (long)first.Algorithm, invalid, pinned.Success, pinned.PersonHandle);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<PinOutcome>((because, outcome) =>
            {
                PasskeyPinSettings own = outcome.Own.As<PasskeyPinSettings>();
                PasskeyPinSettings second = outcome.Second.As<PasskeyPinSettings>();
                because.ItsTrue($"a person gets the pin settings of their own passkey ({outcome.Own.Status}: {outcome.Own.Body})", outcome.Own.Status == HttpStatusCode.OK);
                because.ItsTrue("with its credential id", own.CredentialId == outcome.FirstId);
                because.ItsTrue("its public key", SamePublicKey(own.PublicKeyPem, outcome.FirstPem));
                because.ItsTrue($"its algorithm ({own.Algorithm})", own.Algorithm == outcome.FirstAlgorithm);
                because.ItsTrue($"its user handle, base64url ({own.UserHandle})", own.UserHandle.Length > 0 && Base64UrlEncoder.Default.Decode(own.UserHandle).Length > 0);
                because.ItsTrue($"this host's RP id ({own.RpId})", own.RpId == "lumberjack.live");
                because.ItsTrue($"with the person's handle as the default name ({own.Name})", own.Name == "alice");
                because.ItsTrue($"the JSON binds into a PinnedPasskeyCredential that validates as is ({outcome.PinInvalid ?? "valid"})", outcome.PinInvalid is null);
                because.ItsTrue($"a pinned sign-in built from it accepts the passkey, as the default name ({outcome.PinnedAs})", outcome.PinnedSignedIn && outcome.PinnedAs == "alice");
                because.ItsTrue("the person's other passkey carries the same user handle", second.CredentialId == outcome.SecondId && second.UserHandle == own.UserHandle);
                because.ItsTrue($"the settings are never cached ({outcome.Own.CacheControl})", outcome.Own.CacheControl == "no-store");
                because.ItsTrue($"another person gets 404 for it ({outcome.Bobs.Status})", outcome.Bobs.Status == HttpStatusCode.NotFound);
                because.ItsTrue($"so does an unknown passkey ({outcome.Unknown.Status})", outcome.Unknown.Status == HttpStatusCode.NotFound);
                because.ItsTrue($"no session, no settings ({outcome.Anonymous.Status})", outcome.Anonymous.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue("the manage page puts a Copy pin settings control on each passkey",
                    outcome.Page.Body.Split("data-account-action=\"pin\"").Length - 1 == 2
                    && outcome.Page.Body.Contains("data-account-credential=\"" + outcome.FirstId + "\"", StringComparison.Ordinal)
                    && outcome.Page.Body.Contains("Copy pin settings", StringComparison.Ordinal));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void EndTheSessionsOfARemovedPasskey()
    {
        When.A<AccountHost>("removes the passkey a session was opened with",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    string firstSession = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession);
                    byte[] challenge = Base64UrlEncoder.Default.Decode(begun.As<CreationOptionsResponse>().Options.Challenge);
                    host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = begun.As<CreationOptionsResponse>().CeremonyId, Credential = second.Register(challenge) }, firstSession);
                    string secondSession = host.SignIn(second, "alice").SessionCookie!;

                    // The second session removes the first passkey: the first session's cookie is still held by its browser.
                    AccountReply removedElsewhere = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, secondSession);
                    AccountReply staleSession = host.Get("/account/passkeys", firstSession);
                    AccountReply stalePage = host.Get("/account", firstSession);
                    AccountReply survivor = host.Get("/account/passkeys", secondSession);

                    AccountReply signedOut = host.Post("/account/signout", new AssertionBeginRequest(), secondSession);
                    return new RevocationOutcome(removedElsewhere, staleSession, stalePage, survivor, signedOut);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<RevocationOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the passkey is removed from another session ({outcome.RemovedElsewhere.Status}: {outcome.RemovedElsewhere.Body})", outcome.RemovedElsewhere.Status == HttpStatusCode.OK && !outcome.RemovedElsewhere.As<SignedOutResponse>().SignedOut);
                because.ItsTrue($"the session opened with it is refused at its next request ({outcome.StaleSession.Status})", outcome.StaleSession.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue("and its cookie is cleared", outcome.StaleSession.ClearsSession);
                because.ItsTrue($"its page request is sent to sign-in ({outcome.StalePage.Status} {outcome.StalePage.Location})", outcome.StalePage.Status == HttpStatusCode.Redirect && (outcome.StalePage.Location ?? string.Empty).Contains("/account/signin", StringComparison.Ordinal));
                because.ItsTrue($"the session that removed it carries on ({outcome.Survivor.Status})", outcome.Survivor.Status == HttpStatusCode.OK);
                because.ItsTrue($"signing out clears the cookie and names the signed-out page ({outcome.SignedOut.Status})", outcome.SignedOut.Status == HttpStatusCode.OK && outcome.SignedOut.ClearsSession && outcome.SignedOut.As<SignedOutResponse>().NextUrl == "/account/signedout");
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void SignOutWhenTheSessionsOwnPasskeyIsRemoved()
    {
        When.A<AccountHost>("removes the session's own passkey",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    string session = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                    byte[] challenge = Base64UrlEncoder.Default.Decode(begun.As<CreationOptionsResponse>().Options.Challenge);
                    host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = begun.As<CreationOptionsResponse>().CeremonyId, Credential = second.Register(challenge) }, session);
                    AccountReply removed = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, session);
                    AccountReply after = host.Get("/account/passkeys", session);
                    return new OwnRemovalOutcome(removed, after);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<OwnRemovalOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the removal succeeds and reports the session ended ({outcome.Removed.Status}: {outcome.Removed.Body})", outcome.Removed.Status == HttpStatusCode.OK && outcome.Removed.As<SignedOutResponse>().SignedOut);
                because.ItsTrue("the reply clears the cookie and names the signed-out page", outcome.Removed.ClearsSession && outcome.Removed.As<SignedOutResponse>().NextUrl == "/account/signedout");
                because.ItsTrue($"the old cookie no longer opens the account ({outcome.After.Status})", outcome.After.Status == HttpStatusCode.Unauthorized);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void SendANewAccountWhereItWasGoing()
    {
        When.A<AccountHost>("signs up with local, foreign, protocol-relative, backslash and no return URLs, and with a step that names a page",
            () => new AccountHost(bind: registry => registry.AddPostSignUpStep(new WelcomeStep("erin"))), (host) =>
        {
            try
            {
                AccountReply local = host.SignUp("alice", "Alice", new SyntheticAuthenticator(), returnUrl: "/chat?room=1");
                AccountReply foreign = host.SignUp("bob", "Bob", new SyntheticAuthenticator(), returnUrl: "https://evil.example/");
                AccountReply relative = host.SignUp("carol", "Carol", new SyntheticAuthenticator(), returnUrl: "//evil.example/");
                AccountReply none = host.SignUp("dave", "Dave", new SyntheticAuthenticator());
                AccountReply stepFirst = host.SignUp("erin", "Erin", new SyntheticAuthenticator(), returnUrl: "/chat");
                AccountReply backslash = host.SignUp("frank", "Frank", new SyntheticAuthenticator(), returnUrl: "/\\evil.example/");
                return new ReturnOutcome(local, foreign, relative, none) { StepFirst = stepFirst, Backslash = backslash };
            }
            finally
            {
                host.Dispose();
            }
        })
        .TheTest
        .ShouldPass<ReturnOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a local return URL is where the new account goes ({outcome.Local.Status} {outcome.Local.Body})",
                outcome.Local.Status == HttpStatusCode.OK && outcome.Local.As<SignedInResponse>().NextUrl == "/chat?room=1");
            because.ItsTrue("one on another site falls back to the host's default", outcome.Foreign.As<SignedInResponse>().NextUrl == "/account");
            because.ItsTrue("so does a protocol-relative one", outcome.Relative.As<SignedInResponse>().NextUrl == "/account");
            because.ItsTrue("and none keeps the default", outcome.None.As<SignedInResponse>().NextUrl == "/account");
            because.ItsTrue($"a backslash form falls back too ({outcome.Backslash!.Body})", outcome.Backslash.As<SignedInResponse>().NextUrl == "/account");
            because.ItsTrue($"a post-sign-up step's page comes before the return URL ({outcome.StepFirst!.Body})", outcome.StepFirst.As<SignedInResponse>().NextUrl == "/welcome");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record ReturnOutcome(AccountReply Local, AccountReply Foreign, AccountReply Relative, AccountReply None)
    {
        public AccountReply? StepFirst { get; init; }
        public AccountReply? Backslash { get; init; }
    }

    // Names a page for one handle only, so the other sign-ups show the return URL's place in the order.
    private sealed class WelcomeStep : IPostSignUpStep
    {
        private readonly string _handle;

        public WelcomeStep(string handle)
        {
            _handle = handle;
        }

        public PostSignUpOutcome Run(SignedUpPerson person)
        {
            return new PostSignUpOutcome { NextUrl = person.PersonHandle == _handle ? "/welcome" : null };
        }
    }

    [UnitTest]
    public void ApplyTheSignUpPolicyAndRateLimits()
    {
        When.A<AccountHost>("is invite-only, with a low request limit",
            () => new AccountHost(site =>
            {
                site.SignUp.OpenSignUp = false;
                site.SignUp.InviteCodes.Add("welcome-2026");
                site.RateLimits.PermitLimit = 4;
            }),
            (host) =>
            {
                try
                {
                    AccountReply noInvite = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = "alice", DisplayName = "Alice" });
                    AccountReply wrongInvite = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = "alice", DisplayName = "Alice", InviteCode = "guess" });
                    AccountReply invited = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = "alice", DisplayName = "Alice", InviteCode = "welcome-2026" });
                    AccountReply reserved = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = "passkey-x", DisplayName = "Alice", InviteCode = "welcome-2026" });
                    AccountReply limited = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = "alice", DisplayName = "Alice", InviteCode = "welcome-2026" });
                    return new PolicyOutcome(noInvite, wrongInvite, invited, reserved, limited, noInvite.Body.Contains("welcome-2026", StringComparison.Ordinal) || wrongInvite.Body.Contains("welcome-2026", StringComparison.Ordinal));
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<PolicyOutcome>((because, outcome) =>
            {
                because.ItsTrue($"sign-up without an invite is refused ({outcome.NoInvite.Status} {outcome.NoInvite.ErrorCode})", outcome.NoInvite.Status == HttpStatusCode.Forbidden && outcome.NoInvite.ErrorCode == AccountErrorCodes.InviteRequired);
                because.ItsTrue($"and with a wrong one ({outcome.WrongInvite.Status} {outcome.WrongInvite.ErrorCode})", outcome.WrongInvite.Status == HttpStatusCode.Forbidden && outcome.WrongInvite.ErrorCode == AccountErrorCodes.InviteRequired);
                because.ItsTrue("no refusal echoes an invite code", !outcome.LeaksInvite);
                because.ItsTrue($"the right invite gets creation options ({outcome.Invited.Status})", outcome.Invited.Status == HttpStatusCode.OK && outcome.Invited.As<CreationOptionsResponse>().Options.Challenge.Length > 0);
                because.ItsTrue($"a handle in the ceremony's reserved namespace is refused ({outcome.Reserved.Status} {outcome.Reserved.ErrorCode})", outcome.Reserved.Status == HttpStatusCode.BadRequest && outcome.Reserved.ErrorCode == AccountErrorCodes.InvalidHandle);
                because.ItsTrue($"the request past the limit is 429 ({outcome.Limited.Status})", outcome.Limited.Status == HttpStatusCode.TooManyRequests);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void CountIpv6ClientsByTheirSlash64()
    {
        When.A<AccountRateLimitOptions>("partitions requests from IPv6 addresses in one /64 and another, IPv4 and IPv4-mapped IPv6, and with limits off (bam.useraccounts#149)", () => new AccountRateLimitOptions(), (limits) =>
        {
            AccountRateLimitOptions off = new AccountRateLimitOptions { Enabled = false };
            return new Dictionary<string, string>(StringComparer.Ordinal)
            {
                ["a"] = Key("2001:db8:1:2::1", limits),
                ["b"] = Key("2001:db8:1:2:ffff:abcd:1234:5678", limits),
                ["other"] = Key("2001:db8:1:3::1", limits),
                ["v4"] = Key("203.0.113.7", limits),
                ["mapped"] = Key("::ffff:203.0.113.7", limits),
                ["none"] = Key(null, limits),
                ["off"] = Key("2001:db8:1:2::1", off),
            };
        })
        .TheTest
        .ShouldPass<Dictionary<string, string>>((because, keys) =>
        {
            because.ItsTrue($"two addresses in one /64 share a partition ({keys["a"]}, {keys["b"]})", keys["a"] == keys["b"] && keys["a"] == "2001:db8:1:2::/64");
            because.ItsTrue($"another /64 gets its own ({keys["other"]})", keys["other"] != keys["a"]);
            because.ItsTrue($"IPv4 is itself and IPv4-mapped IPv6 joins it ({keys["v4"]}, {keys["mapped"]})", keys["v4"] == "203.0.113.7" && keys["mapped"] == keys["v4"]);
            because.ItsTrue($"no address is one shared partition ({keys["none"]})", keys["none"] == "unknown");
            because.ItsTrue($"with limits off nothing is partitioned by address ({keys["off"]})", keys["off"] == "unlimited");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Key(string? address, AccountRateLimitOptions limits)
    {
        Microsoft.AspNetCore.Http.DefaultHttpContext context = new Microsoft.AspNetCore.Http.DefaultHttpContext();
        context.Connection.RemoteIpAddress = address is null ? null : IPAddress.Parse(address);
        return AccountWebRegistration.Partition(context, limits, limits.PermitLimit).PartitionKey;
    }

    [UnitTest]
    public void AnswerHandleAvailabilityOnlyWhenTheHostAllowsIt()
    {
        When.A<AccountHost>("is asked whether handles are available",
            () => new AccountHost(),
            (host) =>
            {
                AccountHost closed = new AccountHost(site => site.SignUp.AllowHandleAvailabilityCheck = false);
                try
                {
                    host.SignUp("alice", "Alice Example", new SyntheticAuthenticator());
                    AccountReply taken = host.Get("/account/handle/alice/availability");
                    AccountReply free = host.Get("/account/handle/carol/availability");
                    AccountReply invalid = host.Get("/account/handle/No%20Spaces/availability");
                    closed.SignUp("alice", "Alice Example", new SyntheticAuthenticator());
                    AccountReply disabled = closed.Get("/account/handle/alice/availability");
                    AccountReply takenWhenDisabled = closed.SignUp("alice", "Alice Again", new SyntheticAuthenticator());
                    return new AvailabilityOutcome(taken.As<AvailabilityResponse>(), free.As<AvailabilityResponse>(), invalid.As<AvailabilityResponse>(), disabled, takenWhenDisabled);
                }
                finally
                {
                    closed.Dispose();
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<AvailabilityOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a handle with an account is taken ({outcome.Taken.Reason})", !outcome.Taken.Available && outcome.Taken.Reason == "Taken");
                because.ItsTrue($"an unused handle is available ({outcome.Free.Reason})", outcome.Free.Available && outcome.Free.Reason == "Available");
                because.ItsTrue($"a handle that breaks the rules is invalid ({outcome.Invalid.Reason})", !outcome.Invalid.Available && outcome.Invalid.Reason == "Invalid");
                because.ItsTrue($"with the check turned off the endpoint does not exist ({outcome.Disabled.Status})", outcome.Disabled.Status == HttpStatusCode.NotFound);
                because.ItsTrue($"and sign-up for a taken handle fails without saying why ({outcome.TakenWhenDisabled.Status} {outcome.TakenWhenDisabled.ErrorCode})",
                    outcome.TakenWhenDisabled.Status == HttpStatusCode.BadRequest && outcome.TakenWhenDisabled.ErrorCode == AccountErrorCodes.SignUpFailed);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static SignedInResponse? Parsed(AccountReply reply)
    {
        return reply.Status == HttpStatusCode.OK ? reply.As<SignedInResponse>() : null;
    }

    private static void Refused(Because because, string what, AccountReply reply, string genericMessage)
    {
        because.ItsTrue($"{what} is refused ({reply.Status} {reply.ErrorCode})", reply.Status == HttpStatusCode.BadRequest && reply.ErrorCode == AccountErrorCodes.SignInFailed);
        because.ItsTrue($"{what} gets the one generic message and no cookie", reply.SessionCookie is null && reply.As<AccountError>().Message == genericMessage);
    }

    [UnitTest]
    public void TakeTheCeremonyIdFromTheBodyOrTheCredential()
    {
        When.A<AccountHost>("completes sign-ups with the id only on the credential, with a wrong body id over a right credential id and the reverse, and adds a passkey without and then with its id (bam.useraccounts#23)",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    AccountReply onCredential = CompleteSignUp(host, "dave", (begun, credential) => new RegistrationCompleteRequest
                        { Handle = "dave", DisplayName = "Dave", Credential = credential with { CeremonyId = begun.CeremonyId } });
                    AccountReply bodyWinsRight = CompleteSignUp(host, "erin", (begun, credential) => new RegistrationCompleteRequest
                        { CeremonyId = begun.CeremonyId, Handle = "erin", DisplayName = "Erin", Credential = credential with { CeremonyId = OtherId(begun.CeremonyId) } });
                    AccountReply bodyWinsWrong = CompleteSignUp(host, "frank", (begun, credential) => new RegistrationCompleteRequest
                        { CeremonyId = OtherId(begun.CeremonyId), Handle = "frank", DisplayName = "Frank", Credential = credential with { CeremonyId = begun.CeremonyId } });

                    string alice = host.SignUp("alice", "Alice Example", new SyntheticAuthenticator()).SessionCookie!;
                    SyntheticAuthenticator phone = new SyntheticAuthenticator();
                    CreationOptionsResponse adding = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), alice).As<CreationOptionsResponse>();
                    byte[] challenge = Base64UrlEncoder.Default.Decode(adding.Options.Challenge);
                    AccountReply addedWithout = host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { Credential = phone.Register(challenge) }, alice);
                    AccountReply addedWith = host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest { CeremonyId = adding.CeremonyId, Credential = phone.Register(challenge) }, alice);
                    return new WireOutcome(onCredential.Status, bodyWinsRight.Status, bodyWinsWrong.Status, addedWithout.Status, addedWith.Status);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<WireOutcome>((because, outcome) =>
            {
                because.ItsTrue($"an id only on the credential completes ({outcome.OnCredential})", outcome.OnCredential == HttpStatusCode.OK);
                because.ItsTrue($"the body's id wins over the credential's: right body, wrong credential completes ({outcome.BodyWinsRight})", outcome.BodyWinsRight == HttpStatusCode.OK);
                because.ItsTrue($"and wrong body, right credential is refused ({outcome.BodyWinsWrong})", outcome.BodyWinsWrong != HttpStatusCode.OK);
                because.ItsTrue($"adding a passkey without the id is refused ({outcome.AddedWithout})", outcome.AddedWithout != HttpStatusCode.OK);
                because.ItsTrue($"and doesn't use the ceremony up: the same ceremony with its id then completes ({outcome.AddedWith})", outcome.AddedWith == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static AccountReply CompleteSignUp(AccountHost host, string handle, Func<CreationOptionsResponse, PasskeyRegistrationResponse, RegistrationCompleteRequest> complete)
    {
        CreationOptionsResponse begun = host.Post("/account/passkey/registration/begin", new PasskeySignUpRequest { Handle = handle, DisplayName = handle }).As<CreationOptionsResponse>();
        PasskeyRegistrationResponse credential = new SyntheticAuthenticator().Register(Base64UrlEncoder.Default.Decode(begun.Options.Challenge));
        return host.Post("/account/passkey/registration/complete", complete(begun, credential));
    }

    // A well-formed ceremony id that no begin issued.
    private static string OtherId(string ceremonyId)
    {
        return (ceremonyId[0] == 'A' ? "B" : "A") + ceremonyId.Substring(1);
    }

    [UnitTest]
    public void KeepASignUpInFlightWhateverElseIsPosted()
    {
        When.A<AccountHost>("begins a sign-up, then sees a second begin and a completion with no ceremony id for the same handle before the visitor completes (bam.useraccounts#23)",
            () => new AccountHost(),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator visitor = new SyntheticAuthenticator();
                    SyntheticAuthenticator attacker = new SyntheticAuthenticator();
                    PasskeySignUpRequest carol = new PasskeySignUpRequest { Handle = "carol", DisplayName = "Carol Example" };
                    CreationOptionsResponse visitors = host.Post("/account/passkey/registration/begin", carol).As<CreationOptionsResponse>();
                    byte[] challenge = Base64UrlEncoder.Default.Decode(visitors.Options.Challenge);
                    AccountReply secondBegin = host.Post("/account/passkey/registration/begin", carol);
                    AccountReply noCeremony = host.Post("/account/passkey/registration/complete",
                        new RegistrationCompleteRequest { Handle = "carol", DisplayName = "Carol Example", Credential = attacker.Register(challenge) });
                    string secondId = secondBegin.Status == HttpStatusCode.OK ? secondBegin.As<CreationOptionsResponse>().CeremonyId : string.Empty;
                    AccountReply otherCeremony = host.Post("/account/passkey/registration/complete",
                        new RegistrationCompleteRequest { CeremonyId = secondId, Handle = "carol", DisplayName = "Carol Example", Credential = attacker.Register(new byte[32]) });
                    AccountReply completed = host.Post("/account/passkey/registration/complete",
                        new RegistrationCompleteRequest { CeremonyId = visitors.CeremonyId, Handle = "carol", DisplayName = "Carol Example", Credential = visitor.Register(challenge) });
                    return new InFlightOutcome(visitors.CeremonyId, visitors.Options.CeremonyId, secondBegin.Status == HttpStatusCode.OK ? secondBegin.As<CreationOptionsResponse>().CeremonyId : null,
                        noCeremony.Status, otherCeremony.Status, completed.Status, completed.SessionCookie);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<InFlightOutcome>((because, outcome) =>
            {
                because.ItsTrue("begin returns a ceremony id, the same one its options carry", !string.IsNullOrEmpty(outcome.CeremonyId) && outcome.CeremonyId == outcome.OptionsCeremonyId);
                because.ItsTrue("a second begin for the handle gets a different ceremony", !string.IsNullOrEmpty(outcome.SecondCeremonyId) && outcome.SecondCeremonyId != outcome.CeremonyId);
                because.ItsTrue($"a completion with no ceremony id is refused ({outcome.NoCeremony})", outcome.NoCeremony != HttpStatusCode.OK);
                because.ItsTrue($"so is a junk completion naming the second begin's ceremony ({outcome.OtherCeremony})", outcome.OtherCeremony != HttpStatusCode.OK);
                because.ItsTrue($"and the visitor's sign-up still completes and signs them in ({outcome.Completed})", outcome.Completed == HttpStatusCode.OK && !string.IsNullOrEmpty(outcome.Cookie));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private sealed record InFlightOutcome(string CeremonyId, string? OptionsCeremonyId, string? SecondCeremonyId, HttpStatusCode NoCeremony, HttpStatusCode OtherCeremony, HttpStatusCode Completed, string? Cookie);

    private sealed record WireOutcome(HttpStatusCode OnCredential, HttpStatusCode BodyWinsRight, HttpStatusCode BodyWinsWrong, HttpStatusCode AddedWithout, HttpStatusCode AddedWith);

    private sealed record SignUpOutcome(AccountReply Completed, SignedInResponse? SignedIn, AccountReply Listed, PasskeyListResponse? Passkeys, AccountReply Anonymous, AccountReply Again, int RegisteredPersons, string CredentialId);

    private sealed record SignInOutcome(AccountReply Scoped, SignedInResponse? ScopedBody, AccountReply Discoverable, SignedInResponse? DiscoverableBody, SignedInResponse? SchemeRelativeBody,
        AccountReply WrongOrigin, AccountReply Stranger, AccountReply UnknownHandle, AccountReply Malformed, string GenericMessage);

    private sealed record GuardOutcome(AccountReply NoHeader, AccountReply Foreign, AccountReply Own, AccountReply RelyingParty, AccountReply SignOutNoHeader, AccountReply AddForeign, AccountReply StillSignedIn);

    private sealed record ManageOutcome(AccountReply AnonymousBegin, AccountReply AnonymousRemove, AccountReply RemoveOnly, AccountReply Added, AccountReply Renamed, AccountReply BobRenames, AccountReply BobRemoves,
        PasskeyListResponse Listed, PasskeyListResponse BobsList, AccountReply RemoveOther, AccountReply AfterOther, AccountReply SecondSignsIn, string FirstId, string SecondId);

    private sealed record RevocationOutcome(AccountReply RemovedElsewhere, AccountReply StaleSession, AccountReply StalePage, AccountReply Survivor, AccountReply SignedOut);

    private sealed record OwnRemovalOutcome(AccountReply Removed, AccountReply After);

    private sealed record PolicyOutcome(AccountReply NoInvite, AccountReply WrongInvite, AccountReply Invited, AccountReply Reserved, AccountReply Limited, bool LeaksInvite);

    private sealed record AvailabilityOutcome(AvailabilityResponse Taken, AvailabilityResponse Free, AvailabilityResponse Invalid, AccountReply Disabled, AccountReply TakenWhenDisabled);

    private sealed record PinOutcome(AccountReply Own, AccountReply Second, AccountReply Bobs, AccountReply Unknown, AccountReply Anonymous, AccountReply Page,
        string FirstId, string SecondId, string FirstPem, long FirstAlgorithm, string? PinInvalid, bool PinnedSignedIn, string? PinnedAs);

    private static bool SamePublicKey(string left, string right)
    {
        using ECDsa a = ECDsa.Create();
        using ECDsa b = ECDsa.Create();
        a.ImportFromPem(left);
        b.ImportFromPem(right);
        return a.ExportSubjectPublicKeyInfo().AsSpan().SequenceEqual(b.ExportSubjectPublicKeyInfo());
    }

    private sealed record RelatedGuardOutcome(AccountReply Related, AccountReply Own, AccountReply RelatedHost, AccountReply OtherPort, AccountReply OtherHost);
}
