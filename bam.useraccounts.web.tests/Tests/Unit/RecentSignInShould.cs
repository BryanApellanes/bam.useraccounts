using System.Globalization;
using System.Net;
using System.Security.Claims;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>Adding or removing a passkey needs a recent passkey sign-in (bam.useraccounts#192).</summary>
[UnitTestMenu("RecentSignIn Should", Selector = "rsin")]
public class RecentSignInShould : UnitTestMenuContainer
{
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(5);
    private static readonly TimeSpan Second = TimeSpan.FromSeconds(1);

    public RecentSignInShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LetAPasskeyBeAddedWithinTheLimitAndAskForOneAfterIt()
    {
        When.A<ManualClock>("signs up, begins adding a passkey just inside the limit, then just past it, then after asking for a passkey again", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator first = new SyntheticAuthenticator();
                string session = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                AccountReply atSignUp = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                clock.Advance(Limit - Second);
                AccountReply inside = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                clock.Advance(Second + Second);
                AccountReply past = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                AccountReply confirmed = Reauthenticate(host, first, session);
                string renewed = confirmed.SessionCookie ?? session;
                SyntheticAuthenticator second = new SyntheticAuthenticator();
                AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), renewed);
                AccountReply added = Complete(host, begun, second, renewed);
                return new AddOutcome(atSignUp, inside, past, confirmed, begun, added, host.Site.Strings.RecentSignInRequiredMessage, second.CredentialIdBase64Url);
            })
            .TheTest
            .ShouldPass<AddOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a person's sign-up counts as a recent sign-in ({outcome.AtSignUp.Status})", outcome.AtSignUp.Status == HttpStatusCode.OK);
                because.ItsTrue($"one second inside the limit, adding begins ({outcome.Inside.Status})", outcome.Inside.Status == HttpStatusCode.OK);
                because.ItsTrue($"one second past it, adding is refused with RecentSignInRequired ({outcome.Past.Status} {outcome.Past.ErrorCode})",
                    outcome.Past.Status == HttpStatusCode.Forbidden && outcome.Past.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue("with the host's wording", outcome.Past.ErrorCode is not null && outcome.Past.As<AccountError>().Message == outcome.Message);
                because.ItsTrue("and the session is kept", !outcome.Past.ClearsSession);
                because.ItsTrue($"asking for the person's passkey re-issues the session ({outcome.Confirmed.Status})", outcome.Confirmed.Status == HttpStatusCode.OK && outcome.Confirmed.SessionCookie is not null);
                because.ItsTrue($"after which adding begins ({outcome.Begun.Status})", outcome.Begun.Status == HttpStatusCode.OK);
                because.ItsTrue($"and completes ({outcome.Added.Status}: {outcome.Added.Body})", outcome.Added.Status == HttpStatusCode.OK && outcome.Added.As<PasskeyAddedResponse>().CredentialId == outcome.SecondId);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void LetAPasskeyBeRemovedWithinTheLimitAndAskForOneAfterIt()
    {
        When.A<ManualClock>("adds two passkeys, removes one just inside the limit, then tries another just past it, then again after asking for a passkey", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator first = new SyntheticAuthenticator();
                SyntheticAuthenticator second = new SyntheticAuthenticator();
                SyntheticAuthenticator third = new SyntheticAuthenticator();
                string session = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session), second, session);
                Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session), third, session);
                clock.Advance(Limit - Second);
                AccountReply inside = host.Delete("/account/passkeys/" + second.CredentialIdBase64Url, session);
                clock.Advance(Second + Second);
                AccountReply past = host.Delete("/account/passkeys/" + third.CredentialIdBase64Url, session);
                int heldAfterRefusal = host.Get("/account/passkeys", session).As<PasskeyListResponse>().Passkeys.Count;
                AccountReply confirmed = Reauthenticate(host, first, session);
                string renewed = confirmed.SessionCookie ?? session;
                AccountReply removed = host.Delete("/account/passkeys/" + third.CredentialIdBase64Url, renewed);
                int heldAtEnd = host.Get("/account/passkeys", renewed).As<PasskeyListResponse>().Passkeys.Count;
                return new RemoveOutcome(inside, past, heldAfterRefusal, confirmed, removed, heldAtEnd);
            })
            .TheTest
            .ShouldPass<RemoveOutcome>((because, outcome) =>
            {
                because.ItsTrue($"one second inside the limit, a passkey is removed ({outcome.Inside.Status}: {outcome.Inside.Body})", outcome.Inside.Status == HttpStatusCode.OK);
                because.ItsTrue($"one second past it, removing is refused with RecentSignInRequired ({outcome.Past.Status} {outcome.Past.ErrorCode})",
                    outcome.Past.Status == HttpStatusCode.Forbidden && outcome.Past.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"and the passkey is still there ({outcome.HeldAfterRefusal})", outcome.HeldAfterRefusal == 2);
                because.ItsTrue($"asking for the person's passkey re-issues the session ({outcome.Confirmed.Status})", outcome.Confirmed.Status == HttpStatusCode.OK && outcome.Confirmed.SessionCookie is not null);
                because.ItsTrue($"after which the removal goes through ({outcome.Removed.Status}: {outcome.Removed.Body})", outcome.Removed.Status == HttpStatusCode.OK && !outcome.Removed.As<SignedOutResponse>().SignedOut);
                because.ItsTrue($"leaving one passkey ({outcome.HeldAtEnd})", outcome.HeldAtEnd == 1);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void NotCountRoutineRevalidationAsASignIn()
    {
        When.A<ManualClock>("revalidates a session every minute while its sign-in ages past the limit, then adds and removes", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock, site => site.Cookie.RevalidateEvery = TimeSpan.FromMinutes(1));
                SyntheticAuthenticator first = new SyntheticAuthenticator();
                SyntheticAuthenticator second = new SyntheticAuthenticator();
                string session = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session), second, session);
                int renewals = 0;
                for (int minute = 0; minute < 6; minute++)
                {
                    clock.Advance(TimeSpan.FromMinutes(1) + Second);
                    AccountReply listed = host.Get("/account/passkeys", session);
                    if (listed.Status == HttpStatusCode.OK && listed.SessionCookie is not null)
                    {
                        renewals++;
                        session = listed.SessionCookie;
                    }
                }
                AccountReply add = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                AccountReply remove = host.Delete("/account/passkeys/" + second.CredentialIdBase64Url, session);
                AccountReply stillSignedIn = host.Get("/account/passkeys", session);
                return new RevalidationOutcome(renewals, add, remove, stillSignedIn);
            })
            .TheTest
            .ShouldPass<RevalidationOutcome>((because, outcome) =>
            {
                because.ItsTrue($"the session was revalidated and renewed along the way ({outcome.Renewals})", outcome.Renewals >= 5);
                because.ItsTrue($"adding is still refused ({outcome.Add.Status} {outcome.Add.ErrorCode})", outcome.Add.Status == HttpStatusCode.Forbidden && outcome.Add.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"so is removing ({outcome.Remove.Status} {outcome.Remove.ErrorCode})", outcome.Remove.Status == HttpStatusCode.Forbidden && outcome.Remove.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"and the person is still signed in ({outcome.StillSignedIn.Status})", outcome.StillSignedIn.Status == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void LeaveAFirstPasskeyAtSignUpAlone()
    {
        When.A<ManualClock>("lets another person's session go stale, then signs a new person up", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                host.SignUp("alice", "Alice Example", new SyntheticAuthenticator());
                clock.Advance(Limit + Limit);
                AccountReply signedUp = host.SignUp("bob", "Bob Example", new SyntheticAuthenticator());
                AccountReply add = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), signedUp.SessionCookie);
                return new SignUpOutcome(signedUp, add);
            })
            .TheTest
            .ShouldPass<SignUpOutcome>((because, outcome) =>
            {
                because.ItsTrue($"sign-up registers the first passkey with no sign-in before it ({outcome.SignedUp.Status}: {outcome.SignedUp.Body})", outcome.SignedUp.Status == HttpStatusCode.OK && outcome.SignedUp.SessionCookie is not null);
                because.ItsTrue($"and its session may add another right away ({outcome.Add.Status})", outcome.Add.Status == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void AskOnlyForTheSessionsOwnPasskey()
    {
        When.A<ManualClock>("lets a session go stale, then asks for a passkey with no session, with another person's passkey and with the person's own", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator alices = new SyntheticAuthenticator();
                SyntheticAuthenticator bobs = new SyntheticAuthenticator();
                string alice = host.SignUp("alice", "Alice Example", alices).SessionCookie!;
                host.SignUp("bob", "Bob Example", bobs);
                clock.Advance(Limit + Second);
                AccountReply anonymous = host.Post("/account/passkey/reauthentication/begin", new AssertionBeginRequest());
                AccountReply begun = host.Post("/account/passkey/reauthentication/begin", new AssertionBeginRequest(), alice);
                RequestOptionsResponse options = begun.As<RequestOptionsResponse>();
                bobs.SignCount++;
                AccountReply withBobs = host.Post("/account/passkey/assertion/complete", new AssertionCompleteRequest
                {
                    CeremonyId = options.CeremonyId,
                    Credential = bobs.Assert(Base64UrlEncoder.Default.Decode(options.Options.Challenge))
                }, alice);
                AccountReply stillStale = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), alice);
                AccountReply own = Reauthenticate(host, alices, alice);
                AccountReply add = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), own.SessionCookie ?? alice);
                return new OwnPasskeyOutcome(anonymous, begun, options.Options.AllowCredentials.Select(credential => credential.Id).ToList(), alices.CredentialIdBase64Url, withBobs, stillStale, own, add);
            })
            .TheTest
            .ShouldPass<OwnPasskeyOutcome>((because, outcome) =>
            {
                because.ItsTrue($"asking needs a session ({outcome.Anonymous.Status})", outcome.Anonymous.Status == HttpStatusCode.Unauthorized);
                because.ItsTrue($"a stale session may ask ({outcome.Begun.Status})", outcome.Begun.Status == HttpStatusCode.OK);
                because.ItsTrue("and the options list only the person's own passkey", outcome.Allowed.Count == 1 && outcome.Allowed[0] == outcome.AlicesId);
                because.ItsTrue($"another person's passkey can't answer ({outcome.WithBobs.Status} {outcome.WithBobs.ErrorCode})", outcome.WithBobs.Status == HttpStatusCode.BadRequest && outcome.WithBobs.ErrorCode == AccountErrorCodes.SignInFailed && outcome.WithBobs.SessionCookie is null);
                because.ItsTrue($"so the session stays stale ({outcome.StillStale.Status})", outcome.StillStale.Status == HttpStatusCode.Forbidden && outcome.StillStale.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"the person's own passkey answers ({outcome.Own.Status})", outcome.Own.Status == HttpStatusCode.OK && outcome.Own.As<SignedInResponse>().Handle == "alice");
                because.ItsTrue($"and adding begins ({outcome.Add.Status})", outcome.Add.Status == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void KeepTheDisplayNameWhenTheSamePersonConfirms()
    {
        When.A<ManualClock>("signs up as Alice Example, passes the limit, confirms with a passkey, then signs in as Bob from Alice's session", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator alices = new SyntheticAuthenticator();
                SyntheticAuthenticator bobs = new SyntheticAuthenticator();
                string alice = host.SignUp("alice", "Alice Example", alices).SessionCookie!;
                host.SignUp("bob", "Bob Example", bobs);
                clock.Advance(Limit + Second);
                AccountReply confirmed = Reauthenticate(host, alices, alice);
                string renewed = confirmed.SessionCookie ?? alice;
                AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), renewed);
                AccountReply page = host.Get("/account", renewed);

                // Bob signs in on a browser still holding Alice's session.
                AccountReply bobBegun = host.Post("/account/passkey/assertion/begin", new AssertionBeginRequest { Handle = "bob" });
                RequestOptionsResponse bobOptions = bobBegun.As<RequestOptionsResponse>();
                bobs.SignCount++;
                AccountReply bobSignedIn = host.Post("/account/passkey/assertion/complete", new AssertionCompleteRequest
                {
                    CeremonyId = bobOptions.CeremonyId,
                    Credential = bobs.Assert(Base64UrlEncoder.Default.Decode(bobOptions.Options.Challenge))
                }, renewed);
                AccountReply bobBegins = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), bobSignedIn.SessionCookie);
                return new DisplayNameOutcome(confirmed, begun, page, bobSignedIn, bobBegins);
            })
            .TheTest
            .ShouldPass<DisplayNameOutcome>((because, outcome) =>
            {
                because.ItsTrue($"confirming re-issues the session ({outcome.Confirmed.Status})", outcome.Confirmed.Status == HttpStatusCode.OK && outcome.Confirmed.SessionCookie is not null);
                because.ItsTrue($"under the name the person chose ({outcome.Confirmed.Body})", outcome.Confirmed.As<SignedInResponse>().DisplayName == "Alice Example");
                because.ItsTrue($"the new passkey's options carry it too ({outcome.Begun.Status})", outcome.Begun.Status == HttpStatusCode.OK && outcome.Begun.As<CreationOptionsResponse>().Options.User.DisplayName == "Alice Example");
                because.ItsTrue($"and the account page shows it ({outcome.Page.Status})", outcome.Page.Status == HttpStatusCode.OK && outcome.Page.Body.Contains("Alice Example", StringComparison.Ordinal));
                because.ItsTrue($"another person signing in from that browser doesn't inherit it ({outcome.BobSignedIn.Status}: {outcome.BobSignedIn.Body})",
                    outcome.BobSignedIn.Status == HttpStatusCode.OK && outcome.BobSignedIn.As<SignedInResponse>().Handle == "bob" && outcome.BobSignedIn.As<SignedInResponse>().DisplayName == "bob");
                because.ItsTrue($"nor do Bob's new passkey's options ({outcome.BobBegins.Status})", outcome.BobBegins.Status == HttpStatusCode.OK && outcome.BobBegins.As<CreationOptionsResponse>().Options.User.DisplayName == "bob");
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void FollowTheHostsLimit()
    {
        When.A<ManualClock>("on a host with a one-hour limit, adds after thirty minutes and after sixty-one", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock, site => site.RecentSignInLimit = TimeSpan.FromHours(1));
                string session = host.SignUp("alice", "Alice Example", new SyntheticAuthenticator()).SessionCookie!;
                clock.Advance(TimeSpan.FromMinutes(30));
                AccountReply halfway = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                clock.Advance(TimeSpan.FromMinutes(31));
                AccountReply past = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session);
                bool zeroRefused = Refuses(TimeSpan.Zero);
                bool negativeRefused = Refuses(TimeSpan.FromMinutes(-1));
                bool subSecondRefused = Refuses(TimeSpan.FromMilliseconds(500));
                bool oneSecondRefused = Refuses(TimeSpan.FromSeconds(1));
                return new LimitOutcome(halfway, past, zeroRefused, negativeRefused, subSecondRefused, oneSecondRefused, new AccountSiteOptions().RecentSignInLimit);
            })
            .TheTest
            .ShouldPass<LimitOutcome>((because, outcome) =>
            {
                because.ItsTrue("the limit defaults to five minutes", outcome.Default == TimeSpan.FromMinutes(5));
                because.ItsTrue($"thirty minutes in, adding begins ({outcome.Halfway.Status})", outcome.Halfway.Status == HttpStatusCode.OK);
                because.ItsTrue($"past the hour, it's refused ({outcome.Past.Status} {outcome.Past.ErrorCode})", outcome.Past.Status == HttpStatusCode.Forbidden && outcome.Past.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue("a zero limit is refused at startup", outcome.ZeroRefused);
                because.ItsTrue("so is a negative one", outcome.NegativeRefused);
                because.ItsTrue("and one under a second, the precision auth_time is stamped with", outcome.SubSecondRefused);
                because.ItsFalse("one second is accepted", outcome.OneSecondRefused);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ReadOnlyAnAccountSessionsSignInTime()
    {
        When.A<ManualClock>("checks principals with and without a sign-in time, at the edge of the limit and from the future", () => new ManualClock(), (clock) =>
            {
                RecentSignIn recent = new RecentSignIn(new AccountSiteOptions { ProductName = "Lumberjack" }, clock);
                DateTimeOffset now = clock.GetUtcNow();
                return new PrincipalOutcome(
                    recent.IsRecent(Principal(now, AccountCookieOptions.Scheme)),
                    recent.IsRecent(Principal(now - Limit, AccountCookieOptions.Scheme)),
                    recent.IsRecent(Principal(now - Limit - Second, AccountCookieOptions.Scheme)),
                    recent.IsRecent(Principal(now + TimeSpan.FromMinutes(1), AccountCookieOptions.Scheme)),
                    recent.IsRecent(Principal((string?)null, AccountCookieOptions.Scheme)),
                    recent.IsRecent(Principal(now, "Other")),
                    recent.IsRecent(null),
                    AccountPrincipal.AuthenticationTime(Principal("253402300800", AccountCookieOptions.Scheme)),
                    AccountPrincipal.AuthenticationTime(Principal("999999999999", AccountCookieOptions.Scheme)),
                    AccountPrincipal.AuthenticationTime(Principal("253402300799", AccountCookieOptions.Scheme)));
            })
            .TheTest
            .ShouldPass<PrincipalOutcome>((because, outcome) =>
            {
                because.ItsTrue("a sign-in just now is recent", outcome.Now);
                because.ItsTrue("one exactly at the limit is recent", outcome.AtLimit);
                because.ItsFalse("one a second past it isn't", outcome.PastLimit);
                because.ItsFalse("one stamped in the future isn't", outcome.Future);
                because.ItsFalse("a session with no sign-in time isn't", outcome.NoTime);
                because.ItsFalse("another scheme's identity isn't", outcome.OtherScheme);
                because.ItsFalse("no principal isn't", outcome.Nobody);
                because.ItsTrue("an auth_time past the last representable second reads as none, not an exception", outcome.PastMax is null && outcome.TwelveNines is null);
                because.ItsTrue("the last representable second still reads", outcome.AtMax == DateTimeOffset.MaxValue.AddTicks(-(DateTimeOffset.MaxValue.Ticks % TimeSpan.TicksPerSecond)));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static AccountHost Host(ManualClock clock, Action<AccountSiteOptions>? configure = null)
    {
        // Ahead of real time, so the test client never treats an issued cookie as expired.
        return new AccountHost(configure, bind: registry => registry.For<TimeProvider>().UseSingleton(clock));
    }

    // Asks the session's person for their passkey again: reauthentication/begin, then assertion/complete.
    private static AccountReply Reauthenticate(AccountHost host, SyntheticAuthenticator authenticator, string session)
    {
        AccountReply begun = host.Post("/account/passkey/reauthentication/begin", new AssertionBeginRequest(), session);
        if (begun.Status != HttpStatusCode.OK)
        {
            return begun;
        }
        RequestOptionsResponse options = begun.As<RequestOptionsResponse>();
        authenticator.SignCount++;
        return host.Post("/account/passkey/assertion/complete", new AssertionCompleteRequest
        {
            CeremonyId = options.CeremonyId,
            Credential = authenticator.Assert(Base64UrlEncoder.Default.Decode(options.Options.Challenge))
        }, session);
    }

    private static AccountReply Complete(AccountHost host, AccountReply begun, SyntheticAuthenticator authenticator, string session)
    {
        if (begun.Status != HttpStatusCode.OK)
        {
            return begun;
        }
        CreationOptionsResponse options = begun.As<CreationOptionsResponse>();
        return host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest
        {
            CeremonyId = options.CeremonyId,
            Credential = authenticator.Register(Base64UrlEncoder.Default.Decode(options.Options.Challenge))
        }, session);
    }

    private static bool Refuses(TimeSpan limit)
    {
        AccountSiteOptions site = new AccountSiteOptions { ProductName = "Lumberjack", RecentSignInLimit = limit };
        try
        {
            site.Validate();
            return false;
        }
        catch (InvalidOperationException e)
        {
            return e.Message.Contains(nameof(AccountSiteOptions.RecentSignInLimit), StringComparison.Ordinal);
        }
    }

    private static ClaimsPrincipal Principal(DateTimeOffset? signedInAt, string scheme)
    {
        return Principal(signedInAt?.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), scheme);
    }

    private static ClaimsPrincipal Principal(string? authTime, string scheme)
    {
        List<Claim> claims = new List<Claim>
        {
            new Claim(AccountClaims.Handle, "alice"),
            new Claim(AccountClaims.CredentialId, "cred-1")
        };
        if (authTime is not null)
        {
            claims.Add(new Claim(AccountClaims.AuthenticationTime, authTime));
        }
        return new ClaimsPrincipal(new ClaimsIdentity(claims, scheme, AccountClaims.Handle, ClaimTypes.Role));
    }

    private sealed record AddOutcome(AccountReply AtSignUp, AccountReply Inside, AccountReply Past, AccountReply Confirmed, AccountReply Begun, AccountReply Added, string Message, string SecondId);

    private sealed record RemoveOutcome(AccountReply Inside, AccountReply Past, int HeldAfterRefusal, AccountReply Confirmed, AccountReply Removed, int HeldAtEnd);

    private sealed record RevalidationOutcome(int Renewals, AccountReply Add, AccountReply Remove, AccountReply StillSignedIn);

    private sealed record SignUpOutcome(AccountReply SignedUp, AccountReply Add);

    private sealed record OwnPasskeyOutcome(AccountReply Anonymous, AccountReply Begun, List<string> Allowed, string AlicesId, AccountReply WithBobs, AccountReply StillStale, AccountReply Own, AccountReply Add);

    private sealed record DisplayNameOutcome(AccountReply Confirmed, AccountReply Begun, AccountReply Page, AccountReply BobSignedIn, AccountReply BobBegins);

    private sealed record LimitOutcome(AccountReply Halfway, AccountReply Past, bool ZeroRefused, bool NegativeRefused, bool SubSecondRefused, bool OneSecondRefused, TimeSpan Default);

    private sealed record PrincipalOutcome(bool Now, bool AtLimit, bool PastLimit, bool Future, bool NoTime, bool OtherScheme, bool Nobody, DateTimeOffset? PastMax, DateTimeOffset? TwelveNines, DateTimeOffset? AtMax);
}
