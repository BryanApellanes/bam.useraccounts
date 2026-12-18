using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Covers related origins (bam.useraccounts#42, WebAuthn Related Origin Requests): a ceremony for RP id
/// <c>whoiam.is</c> run at <c>https://test.airroamer.co</c> verifies only when that origin is listed, exactly, in
/// <see cref="PasskeyOptions.RelatedOrigins"/>.
/// </summary>
[UnitTestMenu("Passkey related origins Should", Selector = "pkro")]
public class PasskeyRelatedOriginsShould : UnitTestMenuContainer
{
    private const string RpId = "whoiam.is";
    private const string Related = "https://test.airroamer.co";
    private const string UserHandle = "dXNlci1oYW5kbGU";

    public PasskeyRelatedOriginsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void VerifyAnAssertionFromAListedRelatedOrigin()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Related, rpId: RpId)))
        .When<SyntheticAuthenticator>("verifies a whoiam.is assertion made at test.airroamer.co, with and without the origin listed", (authenticator, reg) =>
        {
            PasskeyCredentialData stored = Stored(authenticator);
            PasskeyAssertionVerifier configured = new PasskeyAssertionVerifier(RelatedOptions(), new DetachedSignatureVerifier());
            PasskeyAssertionVerifier unconfigured = new PasskeyAssertionVerifier(WhoiamOptions(), new DetachedSignatureVerifier());
            byte[] challenge = SyntheticAuthenticator.RandomBytes(32);

            authenticator.SignCount = 1;
            PasskeyVerification listed = configured.Verify(authenticator.Assert(challenge, userHandle: UserHandle), challenge, stored);
            authenticator.SignCount = 2;
            PasskeyVerification notListed = unconfigured.Verify(authenticator.Assert(challenge, userHandle: UserHandle), challenge, stored);
            authenticator.SignCount = 3;
            PasskeyVerification unrelated = configured.Verify(authenticator.Assert(challenge, userHandle: UserHandle, origin: "https://evil.example"), challenge, stored);
            authenticator.SignCount = 4;
            PasskeyVerification sibling = configured.Verify(authenticator.Assert(challenge, userHandle: UserHandle, origin: "https://www.airroamer.co"), challenge, stored);
            authenticator.SignCount = 5;
            PasskeyVerification wrongRpId = configured.Verify(authenticator.Assert(challenge, userHandle: UserHandle, rpId: "airroamer.co"), challenge, stored);
            authenticator.SignCount = 6;
            PasskeyVerification home = configured.Verify(authenticator.Assert(challenge, userHandle: UserHandle, origin: "https://whoiam.is"), challenge, stored);
            return new AssertionOutcome(listed.Success, listed.Detail, notListed.Failure, unrelated.Failure, sibling.Failure, wrongRpId.Failure, home.Success);
        })
        .TheTest
        .ShouldPass<AssertionOutcome>((because, outcome) =>
        {
            because.ItsTrue("an assertion from the listed related origin verifies", outcome.Listed, outcome.ListedDetail);
            because.ItsTrue("the same assertion is refused on origin when the related origin isn't configured", outcome.NotListed == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("an unrelated origin is still refused", outcome.Unrelated == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("another host on the related domain is refused: the match is exact", outcome.Sibling == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("an assertion scoped to the related site's own RP id is refused: the RP id stays whoiam.is", outcome.WrongRpId == PasskeyVerificationFailure.RpIdMismatch);
            because.ItsTrue("the RP id's own origin still verifies", outcome.Home);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseARegistrationAtARelatedOrigin()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Related, rpId: RpId)))
        .When<SyntheticAuthenticator>("registers a whoiam.is passkey at test.airroamer.co, which is listed as a related origin (bam.useraccounts#50 review)", (authenticator, reg) =>
        {
            PasskeyRegistrationVerifier verifier = new PasskeyRegistrationVerifier(RelatedOptions());
            byte[] challenge = SyntheticAuthenticator.RandomBytes(32);
            PasskeyVerification related = verifier.Verify(authenticator.Register(challenge), challenge);
            PasskeyVerification home = verifier.Verify(authenticator.Register(challenge, origin: "https://whoiam.is"), challenge);
            return new RegistrationOutcome(related.Failure, home.Success, home.Detail);
        })
        .TheTest
        .ShouldPass<RegistrationOutcome>((because, outcome) =>
        {
            because.ItsTrue("a registration at a related origin is refused on origin: related origins sign in, never register", outcome.Related == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("a registration at the RP id's own origin still verifies", outcome.Home, outcome.HomeDetail);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MatchRelatedOriginsExactly()
    {
        After.Setup(reg => reg.Set(RelatedOptions()))
        .When<PasskeyOptions>("checks listed, near-miss and unvalidated related origins", (options, reg) =>
        {
            options.Validate();
            PasskeyOptions unvalidated = WhoiamOptions();
            unvalidated.RelatedOrigins = new List<string> { "http://plain.airroamer.co" };
            return new MatchOutcome(
                options.IsAssertionOriginAllowed(Related),
                options.IsAssertionOriginAllowed("https://TEST.airroamer.co"),
                options.IsAssertionOriginAllowed("http://test.airroamer.co"),
                options.IsAssertionOriginAllowed("https://test.airroamer.co:8443"),
                options.IsAssertionOriginAllowed("https://test.airroamer.co/signin"),
                options.IsAssertionOriginAllowed("https://test.airroamer.co.evil.example"),
                options.IsAssertionOriginAllowed("https://airroamer.co"),
                unvalidated.IsAssertionOriginAllowed("http://plain.airroamer.co"),
                WhoiamOptions().RelatedOrigins.Count,
                options.IsOriginAllowed(Related),
                options.IsAssertionOriginAllowed("https://whoiam.is"));
        })
        .TheTest
        .ShouldPass<MatchOutcome>((because, outcome) =>
        {
            because.ItsTrue("the listed related origin is allowed", outcome.Listed);
            because.ItsTrue("the host is compared case-insensitively", outcome.UpperHost);
            because.ItsTrue("http is refused", !outcome.Http);
            because.ItsTrue("another port is refused", !outcome.OtherPort);
            because.ItsTrue("an origin with a path is refused", !outcome.WithPath);
            because.ItsTrue("a host that only starts with the listed one is refused", !outcome.Suffixed);
            because.ItsTrue("the parent domain is refused", !outcome.Parent);
            because.ItsTrue("an http related origin is refused even when the options were never validated", !outcome.UnvalidatedHttp);
            because.ItsTrue("no related origin is listed by default", outcome.DefaultCount == 0);
            because.ItsTrue("the registration and request-guard check doesn't admit a related origin", !outcome.RegistrationCheck);
            because.ItsTrue("the sign-in check still admits the RP id's own origin", outcome.OwnOriginSignIn);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ValidateRelatedOrigins()
    {
        After.Setup(reg => reg.Set(RelatedOptions()))
        .When<PasskeyOptions>("validates well-formed and malformed related-origin lists", (unused, reg) =>
        {
            return new ValidationOutcome(
                !Throws(o => { }),
                !Throws(o => o.AllowedOrigins = new List<string>()),
                Throws(o => { o.AllowedOrigins = new List<string>(); o.RelatedOrigins = new List<string>(); }),
                Throws(o => o.RelatedOrigins = null!),
                Throws(o => o.RelatedOrigins = new List<string> { null! }),
                Throws(o => o.RelatedOrigins = new List<string> { "http://test.airroamer.co" }),
                Throws(o => o.RelatedOrigins = new List<string> { "https://test.airroamer.co/signin" }),
                Throws(o => o.RelatedOrigins = new List<string> { "https://user@test.airroamer.co" }),
                Throws(o => o.RelatedOrigins = new List<string> { " https://test.airroamer.co" }),
                Throws(o => o.RelatedOrigins = new List<string> { "https://whoiam.is" }),
                Throws(o => o.RelatedOrigins = new List<string> { "https://app.whoiam.is" }),
                Throws(o => o.RelatedOrigins = new List<string> { "android:apk-key-hash:-sYXRdwJA3hvue3mKpYrOZ9zSPC7b4mbgzJmdZEDO5w" }),
                Throws(o => o.AllowedOrigins = new List<string> { Related }));
        })
        .TheTest
        .ShouldPass<ValidationOutcome>((because, outcome) =>
        {
            because.ItsTrue("a related origin alongside the RP id's own origin is valid", outcome.Accepted);
            because.ItsTrue("related origins alone are valid, for a site that only verifies another domain's passkeys", outcome.RelatedOnly);
            because.ItsTrue("with neither list, an origin is still required", outcome.NoOrigins);
            because.ItsTrue("a null related list is refused", outcome.NullList);
            because.ItsTrue("a null entry is refused", outcome.NullEntry);
            because.ItsTrue("an http related origin is refused", outcome.Http);
            because.ItsTrue("a related origin with a path is refused", outcome.WithPath);
            because.ItsTrue("a related origin with user info is refused", outcome.WithUserInfo);
            because.ItsTrue("whitespace is refused", outcome.WithWhitespace);
            because.ItsTrue("the RP id's own origin belongs in AllowedOrigins", outcome.RpIdItself);
            because.ItsTrue("so does a subdomain of it", outcome.RpIdSubdomain);
            because.ItsTrue("an app origin is refused", outcome.AppOrigin);
            because.ItsTrue("a related origin in AllowedOrigins is still refused", outcome.RelatedInAllowed);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static PasskeyOptions WhoiamOptions()
    {
        PasskeyOptions options = PasskeyFixture.DefaultOptions();
        options.RpId = RpId;
        options.RpName = "whoiam";
        options.AllowedOrigins = new List<string> { "https://whoiam.is" };
        return options;
    }

    private static PasskeyOptions RelatedOptions()
    {
        PasskeyOptions options = WhoiamOptions();
        options.RelatedOrigins = new List<string> { Related };
        return options;
    }

    private static bool Throws(Action<PasskeyOptions> mutate)
    {
        PasskeyOptions options = RelatedOptions();
        mutate(options);
        try
        {
            options.Validate();
            return false;
        }
        catch (ArgumentException)
        {
            return true;
        }
    }

    private static PasskeyCredentialData Stored(SyntheticAuthenticator authenticator)
    {
        return new PasskeyCredentialData
        {
            PersonHandle = PasskeyFixture.Handle,
            CredentialId = authenticator.CredentialIdBase64Url,
            UserHandle = UserHandle,
            PublicKeyPem = authenticator.PublicKeyPem,
            Algorithm = (long)authenticator.Algorithm,
            SignCount = 0,
            CreatedUtc = DateTime.UtcNow
        };
    }

    private sealed record AssertionOutcome(bool Listed, string? ListedDetail, PasskeyVerificationFailure NotListed, PasskeyVerificationFailure Unrelated, PasskeyVerificationFailure Sibling, PasskeyVerificationFailure WrongRpId, bool Home);

    private sealed record RegistrationOutcome(PasskeyVerificationFailure Related, bool Home, string? HomeDetail);

    private sealed record MatchOutcome(bool Listed, bool UpperHost, bool Http, bool OtherPort, bool WithPath, bool Suffixed, bool Parent, bool UnvalidatedHttp, int DefaultCount, bool RegistrationCheck, bool OwnOriginSignIn);

    private sealed record ValidationOutcome(bool Accepted, bool RelatedOnly, bool NoOrigins, bool NullList, bool NullEntry, bool Http, bool WithPath, bool WithUserInfo, bool WithWhitespace, bool RpIdItself, bool RpIdSubdomain, bool AppOrigin, bool RelatedInAllowed);
}
