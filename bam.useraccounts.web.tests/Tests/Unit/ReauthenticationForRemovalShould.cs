using System.Net;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>A confirmation for removing a passkey leaves that passkey out (bam.useraccounts#203).</summary>
[UnitTestMenu("ReauthenticationForRemoval Should", Selector = "rrem")]
public class ReauthenticationForRemovalShould : UnitTestMenuContainer
{
    private static readonly TimeSpan PastLimit = TimeSpan.FromMinutes(5) + TimeSpan.FromSeconds(1);
    private const string Begin = "/account/passkey/reauthentication/begin";

    public ReauthenticationForRemovalShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LeaveThePasskeyBeingRemovedOutAndRefuseIt()
    {
        When.A<ManualClock>("signs up, adds a second passkey, lets the sign-in go stale, then confirms the removal of the session's own passkey with it and with the other", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator first = new SyntheticAuthenticator();
                SyntheticAuthenticator second = new SyntheticAuthenticator();
                string session = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), session), second, session);
                clock.Advance(PastLimit);
                AccountReply stale = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, session);
                ReauthenticationBeginRequest removingFirst = new ReauthenticationBeginRequest { RemovingCredentialId = first.CredentialIdBase64Url };
                AccountReply begun = host.Post(Begin, removingFirst, session);
                AccountReply withRemoved = Answer(host, begun, first, session);
                AccountReply stillStale = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, session);
                AccountReply withOther = Answer(host, host.Post(Begin, removingFirst, session), second, session);
                string renewed = withOther.SessionCookie ?? session;
                AccountReply removed = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, renewed);
                AccountReply list = host.Get("/account/passkeys", renewed);
                return new ExclusionOutcome(stale, begun, Allowed(begun), first.CredentialIdBase64Url, second.CredentialIdBase64Url, withRemoved, stillStale, withOther, removed, list);
            })
            .TheTest
            .ShouldPass<ExclusionOutcome>((because, outcome) =>
            {
                because.ItsTrue($"removing past the limit asks for a passkey first ({outcome.Stale.Status} {outcome.Stale.ErrorCode})",
                    outcome.Stale.Status == HttpStatusCode.Forbidden && outcome.Stale.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"the confirmation begins ({outcome.Begun.Status})", outcome.Begun.Status == HttpStatusCode.OK);
                because.ItsTrue($"without the passkey being removed in its allowed credentials ({string.Join(", ", outcome.Allowed)})",
                    outcome.Allowed.Count == 1 && outcome.Allowed[0] == outcome.SecondId && !outcome.Allowed.Contains(outcome.FirstId));
                because.ItsTrue($"completing it with the passkey being removed is refused ({outcome.WithRemoved.Status} {outcome.WithRemoved.ErrorCode})",
                    outcome.WithRemoved.Status == HttpStatusCode.BadRequest && outcome.WithRemoved.ErrorCode == AccountErrorCodes.SignInFailed && outcome.WithRemoved.SessionCookie is null);
                because.ItsTrue($"so the session's sign-in stays stale ({outcome.StillStale.Status} {outcome.StillStale.ErrorCode})",
                    outcome.StillStale.Status == HttpStatusCode.Forbidden && outcome.StillStale.ErrorCode == AccountErrorCodes.RecentSignInRequired);
                because.ItsTrue($"the person's other passkey completes it ({outcome.WithOther.Status})", outcome.WithOther.Status == HttpStatusCode.OK && outcome.WithOther.SessionCookie is not null);
                because.ItsTrue($"then the removal goes through and the session is kept ({outcome.Removed.Status}: {outcome.Removed.Body})",
                    outcome.Removed.Status == HttpStatusCode.OK && !outcome.Removed.As<SignedOutResponse>().SignedOut);
                because.ItsTrue($"leaving the other passkey, now the session's own ({outcome.List.Status})", outcome.List.Status == HttpStatusCode.OK
                    && outcome.List.As<PasskeyListResponse>().Passkeys.Count == 1 && outcome.List.As<PasskeyListResponse>().Passkeys[0].Id == outcome.SecondId
                    && outcome.List.As<PasskeyListResponse>().Passkeys[0].Current);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAPasskeyThatIsNotTheSessions()
    {
        When.A<ManualClock>("begins confirmations naming another person's passkey, an unknown id, no id, and no body", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator first = new SyntheticAuthenticator();
                SyntheticAuthenticator second = new SyntheticAuthenticator();
                SyntheticAuthenticator bobs = new SyntheticAuthenticator();
                string alice = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), alice), second, alice);
                host.SignUp("bob", "Bob Example", bobs);
                clock.Advance(PastLimit);
                AccountReply asBefore = host.Post(Begin, new AssertionBeginRequest(), alice);
                AccountReply withoutId = host.Post(Begin, new ReauthenticationBeginRequest(), alice);
                AccountReply withoutBody = BeginWithoutBody(host, alice);
                AccountReply bobsId = host.Post(Begin, new ReauthenticationBeginRequest { RemovingCredentialId = bobs.CredentialIdBase64Url }, alice);
                AccountReply unknownId = host.Post(Begin, new ReauthenticationBeginRequest { RemovingCredentialId = "no-such-passkey" }, alice);
                AccountReply answeredWithSecond = Answer(host, bobsId, second, alice);
                AccountReply answeredWithFirst = Answer(host, withoutBody, first, alice);
                return new IgnoredOutcome(asBefore, Allowed(asBefore), Allowed(withoutId), withoutBody, Allowed(withoutBody), bobsId, Allowed(bobsId), unknownId, Allowed(unknownId),
                    answeredWithSecond, answeredWithFirst, new List<string> { first.CredentialIdBase64Url, second.CredentialIdBase64Url });
            })
            .TheTest
            .ShouldPass<IgnoredOutcome>((because, outcome) =>
            {
                because.ItsTrue($"#193's request lists both of the person's passkeys ({string.Join(", ", outcome.AsBefore)})",
                    outcome.AsBeforeReply.Status == HttpStatusCode.OK && outcome.AsBefore.OrderBy(id => id, StringComparer.Ordinal).SequenceEqual(outcome.Expected.OrderBy(id => id, StringComparer.Ordinal)));
                because.ItsTrue("a body without the id lists the same", outcome.WithoutId.SequenceEqual(outcome.AsBefore));
                because.ItsTrue($"and so does a request with no body ({outcome.WithoutBodyReply.Status})", outcome.WithoutBodyReply.Status == HttpStatusCode.OK && outcome.WithoutBody.SequenceEqual(outcome.AsBefore));
                because.ItsTrue($"another person's passkey id is ignored, not reported: the options are the same as without it ({outcome.BobsIdReply.Status})",
                    outcome.BobsIdReply.Status == HttpStatusCode.OK && outcome.BobsId.SequenceEqual(outcome.AsBefore));
                because.ItsTrue($"an unknown id is ignored the same way ({outcome.UnknownIdReply.Status})", outcome.UnknownIdReply.Status == HttpStatusCode.OK && outcome.UnknownId.SequenceEqual(outcome.AsBefore));
                because.ItsTrue($"with another person's id, either of the person's passkeys still completes it ({outcome.AnsweredWithSecond.Status})", outcome.AnsweredWithSecond.Status == HttpStatusCode.OK);
                because.ItsTrue($"and without a body as well ({outcome.AnsweredWithFirst.Status})", outcome.AnsweredWithFirst.Status == HttpStatusCode.OK);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAConfirmationToRemoveTheOnlyPasskeyAsRemovalDoes()
    {
        When.A<ManualClock>("signs up with one passkey, tries to remove it while recent, then begins a confirmation to remove it", () => new ManualClock(), (clock) =>
            {
                using AccountHost host = Host(clock);
                SyntheticAuthenticator only = new SyntheticAuthenticator();
                string session = host.SignUp("alice", "Alice Example", only).SessionCookie!;
                AccountReply removal = host.Delete("/account/passkeys/" + only.CredentialIdBase64Url, session);
                clock.Advance(PastLimit);
                AccountReply refused = host.Post(Begin, new ReauthenticationBeginRequest { RemovingCredentialId = only.CredentialIdBase64Url }, session);
                AccountReply plain = host.Post(Begin, new ReauthenticationBeginRequest(), session);
                int held = host.Get("/account/passkeys", session).As<PasskeyListResponse>().Passkeys.Count;
                return new OnlyPasskeyOutcome(removal, refused, plain, held, host.Site.Strings.LastPasskeyMessage);
            })
            .TheTest
            .ShouldPass<OnlyPasskeyOutcome>((because, outcome) =>
            {
                because.ItsTrue($"removing the only passkey is refused with LastPasskey ({outcome.Removal.Status} {outcome.Removal.ErrorCode})",
                    outcome.Removal.Status == HttpStatusCode.Conflict && outcome.Removal.ErrorCode == AccountErrorCodes.LastPasskey);
                because.ItsTrue($"a confirmation to remove it is refused with the same status and code ({outcome.Refused.Status} {outcome.Refused.ErrorCode})",
                    outcome.Refused.Status == outcome.Removal.Status && outcome.Refused.ErrorCode == outcome.Removal.ErrorCode);
                because.ItsTrue("and the same message", outcome.Refused.ErrorCode is not null && outcome.Refused.As<AccountError>().Message == outcome.Removal.As<AccountError>().Message
                    && outcome.Refused.As<AccountError>().Message == outcome.Message);
                because.ItsTrue("the session is kept", !outcome.Refused.ClearsSession);
                because.ItsTrue($"without the id the confirmation still begins ({outcome.Plain.Status})", outcome.Plain.Status == HttpStatusCode.OK && Allowed(outcome.Plain).Count == 1);
                because.ItsTrue($"and the passkey is still there ({outcome.Held})", outcome.Held == 1);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static AccountHost Host(ManualClock clock)
    {
        return new AccountHost(null, bind: registry => registry.For<TimeProvider>().UseSingleton(clock));
    }

    private static List<string> Allowed(AccountReply begun)
    {
        if (begun.Status != HttpStatusCode.OK)
        {
            return new List<string>();
        }
        return begun.As<RequestOptionsResponse>().Options.AllowCredentials.Select(credential => credential.Id).ToList();
    }

    // A client that sends nothing at all, as #193 allowed.
    private static AccountReply BeginWithoutBody(AccountHost host, string session)
    {
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, Begin);
        request.Headers.Add(AccountRoutes.RequestHeader, "1");
        request.Headers.Add("Cookie", session);
        return host.Send(request);
    }

    // Completes a begun confirmation with the authenticator's passkey.
    private static AccountReply Answer(AccountHost host, AccountReply begun, SyntheticAuthenticator authenticator, string session)
    {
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
        CreationOptionsResponse options = begun.As<CreationOptionsResponse>();
        return host.Post("/account/passkey/additional/complete", new AdditionalCompleteRequest
        {
            CeremonyId = options.CeremonyId,
            Credential = authenticator.Register(Base64UrlEncoder.Default.Decode(options.Options.Challenge))
        }, session);
    }

    private sealed record ExclusionOutcome(AccountReply Stale, AccountReply Begun, List<string> Allowed, string FirstId, string SecondId, AccountReply WithRemoved,
        AccountReply StillStale, AccountReply WithOther, AccountReply Removed, AccountReply List);

    private sealed record IgnoredOutcome(AccountReply AsBeforeReply, List<string> AsBefore, List<string> WithoutId, AccountReply WithoutBodyReply, List<string> WithoutBody,
        AccountReply BobsIdReply, List<string> BobsId, AccountReply UnknownIdReply, List<string> UnknownId, AccountReply AnsweredWithSecond, AccountReply AnsweredWithFirst, List<string> Expected);

    private sealed record OnlyPasskeyOutcome(AccountReply Removal, AccountReply Refused, AccountReply Plain, int Held, string Message);
}
