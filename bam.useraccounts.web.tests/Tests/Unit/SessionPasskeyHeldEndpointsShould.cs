using System.Net;
using System.Net.Http.Headers;
using System.Text;
using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// Pins bam.useraccounts#201 at the endpoints: a session whose own passkey was removed can't begin or complete adding a
/// passkey, even before the cookie's next revalidation, and is answered as a session that has ended.
/// </summary>
[UnitTestMenu("SessionPasskeyHeldEndpoints Should", Selector = "sphe")]
public class SessionPasskeyHeldEndpointsShould : UnitTestMenuContainer
{
    public SessionPasskeyHeldEndpointsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void RefuseToAddAPasskeyForASessionWhosePasskeyIsGone()
    {
        When.A<AccountHost>("removes a session's passkey from another session, between begin and complete and before begin, then adds from the other session",
            // An hour between revalidations, so it's the endpoints' own check that answers, not the cookie's.
            () => new AccountHost(site => site.Cookie.RevalidateEvery = TimeSpan.FromHours(1)),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    string firstSession = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession), second, firstSession);
                    string secondSession = host.SignIn(second, "alice").SessionCookie!;

                    // Begun while the first passkey is held; it's removed before the completion.
                    AccountReply begun = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession);
                    AccountReply removed = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, secondSession);
                    SyntheticAuthenticator late = new SyntheticAuthenticator();
                    AccountReply completedAfterRemoval = Complete(host, begun, late, firstSession);
                    AccountReply beganAfterRemoval = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession);
                    PasskeyListResponse listed = host.Get("/account/passkeys", secondSession).As<PasskeyListResponse>();

                    SyntheticAuthenticator third = new SyntheticAuthenticator();
                    AccountReply heldAdds = Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), secondSession), third, secondSession);
                    return new HeldEndpointsOutcome(begun, removed, completedAfterRemoval, beganAfterRemoval, listed.Passkeys.Select(passkey => passkey.Id).ToList(),
                        late.CredentialIdBase64Url, heldAdds, third.CredentialIdBase64Url);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<HeldEndpointsOutcome>((because, outcome) =>
            {
                because.ItsTrue($"adding begins while the session's passkey is held ({outcome.Begun.Status})", outcome.Begun.Status == HttpStatusCode.OK);
                because.ItsTrue($"the passkey is then removed from another session ({outcome.Removed.Status})", outcome.Removed.Status == HttpStatusCode.OK);
                because.ItsTrue($"completing is refused as a session that has ended ({outcome.CompletedAfterRemoval.Status} {outcome.CompletedAfterRemoval.ErrorCode})",
                    outcome.CompletedAfterRemoval.Status == HttpStatusCode.Unauthorized && outcome.CompletedAfterRemoval.ErrorCode == AccountErrorCodes.NotSignedIn);
                because.ItsTrue($"so is beginning again ({outcome.BeganAfterRemoval.Status} {outcome.BeganAfterRemoval.ErrorCode})",
                    outcome.BeganAfterRemoval.Status == HttpStatusCode.Unauthorized && outcome.BeganAfterRemoval.ErrorCode == AccountErrorCodes.NotSignedIn);
                because.ItsFalse("and nothing was saved", outcome.Listed.Contains(outcome.LateId));
                because.ItsTrue($"a session whose passkey is held still adds one ({outcome.HeldAdds.Status}: {outcome.HeldAdds.Body})",
                    outcome.HeldAdds.Status == HttpStatusCode.OK && outcome.HeldAdds.As<PasskeyAddedResponse>().CredentialId == outcome.ThirdId);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseAPasskeyWhoseSessionsPasskeyGoesWhileTheRequestArrives()
    {
        When.A<AccountHost>("sends a completion's first byte, waits until the route has read it, removes the session's passkey from another session, then sends the rest",
            () => new AccountHost(site => site.Cookie.RevalidateEvery = TimeSpan.FromHours(1)),
            (host) =>
            {
                try
                {
                    SyntheticAuthenticator first = new SyntheticAuthenticator();
                    SyntheticAuthenticator second = new SyntheticAuthenticator();
                    string firstSession = host.SignUp("alice", "Alice Example", first).SessionCookie!;
                    Complete(host, host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession), second, firstSession);
                    string secondSession = host.SignIn(second, "alice").SessionCookie!;

                    CreationOptionsResponse options = host.Post("/account/passkey/additional/begin", new AssertionBeginRequest(), firstSession).As<CreationOptionsResponse>();
                    SyntheticAuthenticator slow = new SyntheticAuthenticator();
                    string json = PasskeyJson.Serialize(new AdditionalCompleteRequest
                    {
                        CeremonyId = options.CeremonyId,
                        Credential = slow.Register(Base64UrlEncoder.Default.Decode(options.Options.Challenge))
                    });
                    HeldBackContent content = new HeldBackContent(json, 1);
                    using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, "/account/passkey/additional/complete") { Content = content };
                    request.Headers.Add(AccountRoutes.RequestHeader, "1");
                    request.Headers.Add("Cookie", firstSession);
                    Task<AccountReply> sending = Task.Run(() => host.Send(request));
                    // The route reads the body only after its first check, so a byte read means that check has passed.
                    bool pastFirstCheck = SpinWait.SpinUntil(() => host.LastBodyBytesRead > 0, TimeSpan.FromSeconds(30));
                    AccountReply removed = host.Delete("/account/passkeys/" + first.CredentialIdBase64Url, secondSession);
                    content.Release();
                    AccountReply completed = sending.GetAwaiter().GetResult();
                    PasskeyListResponse listed = host.Get("/account/passkeys", secondSession).As<PasskeyListResponse>();
                    return new SlowOutcome(pastFirstCheck, removed, completed, listed.Passkeys.Select(passkey => passkey.Id).ToList(), slow.CredentialIdBase64Url);
                }
                finally
                {
                    host.Dispose();
                }
            })
            .TheTest
            .ShouldPass<SlowOutcome>((because, outcome) =>
            {
                because.ItsTrue("the route read the first byte, so its first check had passed", outcome.PastFirstCheck);
                because.ItsTrue($"the session's passkey is then removed from another session ({outcome.Removed.Status})", outcome.Removed.Status == HttpStatusCode.OK);
                because.ItsTrue($"the completion is refused as a session that has ended ({outcome.Completed.Status} {outcome.Completed.ErrorCode})",
                    outcome.Completed.Status == HttpStatusCode.Unauthorized && outcome.Completed.ErrorCode == AccountErrorCodes.NotSignedIn);
                because.ItsFalse("and nothing was saved", outcome.Listed.Contains(outcome.SlowId));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    // A JSON body sent in two parts: the first bytes at once, the rest when released.
    private sealed class HeldBackContent : HttpContent
    {
        private readonly byte[] _body;
        private readonly int _first;
        private readonly SemaphoreSlim _gate = new SemaphoreSlim(0);

        public HeldBackContent(string json, int first)
        {
            _body = Encoding.UTF8.GetBytes(json);
            _first = first;
            Headers.ContentType = new MediaTypeHeaderValue("application/json") { CharSet = "utf-8" };
        }

        public void Release()
        {
            _gate.Release();
        }

        protected override async Task SerializeToStreamAsync(Stream stream, TransportContext? context)
        {
            await stream.WriteAsync(_body.AsMemory(0, _first));
            await stream.FlushAsync();
            await _gate.WaitAsync(TimeSpan.FromSeconds(30));
            await stream.WriteAsync(_body.AsMemory(_first));
        }

        protected override bool TryComputeLength(out long length)
        {
            length = _body.Length;
            return true;
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _gate.Dispose();
            }
            base.Dispose(disposing);
        }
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

    private sealed record SlowOutcome(bool PastFirstCheck, AccountReply Removed, AccountReply Completed, List<string> Listed, string SlowId);

    private sealed record HeldEndpointsOutcome(AccountReply Begun, AccountReply Removed, AccountReply CompletedAfterRemoval, AccountReply BeganAfterRemoval, List<string> Listed,
        string LateId, AccountReply HeldAdds, string ThirdId);
}
