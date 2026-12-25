using System.Security.Cryptography;
using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Oidc;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC end session Should", Selector = "oidcl")]
public class OidcEndSessionShould : UnitTestMenuContainer
{
    private const string SignedOut = "/account/signedout";

    public OidcEndSessionShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void AcceptAnIdTokenHintItIssuedAndSendThePersonBack()
    {
        When.A<string>("checks a logout with the sample's own ID token, its registered redirect and state (bam.useraccounts#161)", () => "sample", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string idToken = kit.RedeemOffline(key).IdToken!;
            EndSessionRequestValidator validator = Validator(kit);
            EndSessionCheck back = Check(validator, ("id_token_hint", idToken), ("post_logout_redirect_uri", OidcTokenKit.SignedOutRedirect), ("state", "s 1"));
            // A client ends sign-ins whose ID tokens expired long ago.
            string expired = Hint(kit, "sample", OidcTokenKit.Handle, OidcTokenKit.Now.AddDays(-30));
            EndSessionCheck old = Check(validator, ("id_token_hint", expired), ("client_id", "sample"));
            EndSessionCheck plain = Check(validator);
            EndSessionCheck byId = Check(validator, ("client_id", "sample"), ("post_logout_redirect_uri", OidcTokenKit.SignedOutRedirect));
            EndSessionCheck stateAlone = Check(validator, ("id_token_hint", idToken), ("state", "s-1"));
            return new AcceptedOutcome(back, old, plain, byId, stateAlone);
        })
        .TheTest
        .ShouldPass<AcceptedOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the sample's own hint is valid ({outcome.Back.Kind} {outcome.Back.ErrorDescription})",
                outcome.Back.Kind == EndSessionCheckKind.Valid && outcome.Back.HasHint && outcome.Back.HintSubject == OidcTokenKit.Handle && outcome.Back.Client?.ClientId == "sample");
            because.ItsTrue($"and goes back to the registered redirect with state ({outcome.Back.NextUrl(SignedOut)})", outcome.Back.NextUrl(SignedOut) == OidcTokenKit.SignedOutRedirect + "?state=s%201");
            because.ItsTrue("and ends alice's sign-in, nobody else's", outcome.Back.EndsSignInOf(OidcTokenKit.Handle) && !outcome.Back.EndsSignInOf("bob"));
            because.ItsTrue($"an expired hint still counts ({outcome.Old.Kind} {outcome.Old.ErrorDescription})", outcome.Old.Kind == EndSessionCheckKind.Valid && outcome.Old.HasHint);
            because.ItsTrue("no parameters is valid, proves nothing, and ends on the signed-out page",
                outcome.Plain.Kind == EndSessionCheckKind.Valid && !outcome.Plain.HasHint && outcome.Plain.Client is null && outcome.Plain.NextUrl(SignedOut) == SignedOut);
            because.ItsTrue("client_id alone may name the redirect, but proves nothing",
                outcome.ById.Kind == EndSessionCheckKind.Valid && !outcome.ById.HasHint && outcome.ById.NextUrl(SignedOut) == OidcTokenKit.SignedOutRedirect && !outcome.ById.EndsSignInOf(OidcTokenKit.Handle));
            because.ItsTrue("state without a redirect goes nowhere", outcome.StateAlone.State is null && outcome.StateAlone.NextUrl(SignedOut) == SignedOut);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseHintsRedirectsAndClientsItCannotTrust()
    {
        When.A<string>("checks logout requests that must be refused (bam.useraccounts#161)", () => "refusals", (_) =>
        {
            OidcTokenKit kit = new OidcTokenKit();
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            TokenSet tokens = kit.RedeemOffline(key);
            EndSessionRequestValidator validator = Validator(kit);
            string idToken = tokens.IdToken!;
            Dictionary<string, EndSessionCheck> refused = new Dictionary<string, EndSessionCheck>(StringComparer.Ordinal)
            {
                ["an access token as the hint"] = Check(validator, ("id_token_hint", tokens.AccessToken)),
                ["a tampered hint"] = Check(validator, ("id_token_hint", idToken[..^4] + (idToken.EndsWith("AAAA", StringComparison.Ordinal) ? "BBBB" : "AAAA"))),
                ["a hint that isn't a token"] = Check(validator, ("id_token_hint", "not-a-token")),
                ["another issuer's hint"] = Check(validator, ("id_token_hint", Hint(kit, "sample", OidcTokenKit.Handle, OidcTokenKit.Now, issuer: "https://elsewhere.example"))),
                ["a hint without sub"] = Check(validator, ("id_token_hint", Hint(kit, "sample", null, OidcTokenKit.Now))),
                ["a hint for an unknown client"] = Check(validator, ("id_token_hint", Hint(kit, "nobody", OidcTokenKit.Handle, OidcTokenKit.Now))),
                ["a hint for a blocked client"] = Check(validator, ("id_token_hint", Hint(kit, "blocked", OidcTokenKit.Handle, OidcTokenKit.Now))),
                ["client_id that isn't the hint's"] = Check(validator, ("id_token_hint", idToken), ("client_id", "other")),
                ["an unknown client_id"] = Check(validator, ("client_id", "nobody")),
                ["a redirect without a client"] = Check(validator, ("post_logout_redirect_uri", OidcTokenKit.SignedOutRedirect)),
                ["an unregistered redirect"] = Check(validator, ("id_token_hint", idToken), ("post_logout_redirect_uri", "https://evil.example/")),
                ["the sign-in redirect, not a post-logout one"] = Check(validator, ("id_token_hint", idToken), ("post_logout_redirect_uri", OidcAuthorizationShould.Redirect)),
                ["another client's redirect"] = Check(validator, ("client_id", "other"), ("post_logout_redirect_uri", OidcTokenKit.SignedOutRedirect)),
                ["a redirect that only starts the same"] = Check(validator, ("client_id", "sample"), ("post_logout_redirect_uri", OidcTokenKit.SignedOutRedirect + "/more")),
                ["a repeated hint"] = Check(validator, new Dictionary<string, IReadOnlyList<string>> { ["id_token_hint"] = new[] { idToken, idToken } }),
                ["an overlong hint"] = Check(validator, ("id_token_hint", new string('a', EndSessionRequestValidator.MaxHintLength + 1))),
                ["an overlong state"] = Check(validator, ("state", new string('s', EndSessionRequestValidator.MaxParameterLength + 1))),
            };
            return new RefusedOutcome(refused);
        })
        .TheTest
        .ShouldPass<RefusedOutcome>((because, outcome) =>
        {
            List<string> accepted = outcome.Checks.Where(pair => pair.Value.Kind != EndSessionCheckKind.Invalid).Select(pair => pair.Key).ToList();
            because.ItsTrue($"each is refused (accepted: {string.Join(", ", accepted)})", accepted.Count == 0);
            because.ItsTrue("each refusal says why, and none carries a redirect",
                outcome.Checks.Values.All(check => check.Error == AuthorizationErrors.InvalidRequest && !string.IsNullOrEmpty(check.ErrorDescription) && check.RedirectUri is null));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static EndSessionRequestValidator Validator(OidcTokenKit kit) => new EndSessionRequestValidator(kit.ClientStore, kit.Keys, kit.Options);

    private static EndSessionCheck Check(EndSessionRequestValidator validator, params (string Name, string Value)[] parameters)
    {
        Dictionary<string, IReadOnlyList<string>> values = new Dictionary<string, IReadOnlyList<string>>(StringComparer.Ordinal);
        foreach ((string name, string value) in parameters)
        {
            values[name] = new[] { value };
        }
        return Check(validator, values);
    }

    private static EndSessionCheck Check(EndSessionRequestValidator validator, Dictionary<string, IReadOnlyList<string>> values) => validator.ValidateAsync(values).GetAwaiter().GetResult();

    // An ID token signed with the kit's issuer key, expiring an hour after issuedAt.
    private static string Hint(OidcTokenKit kit, string audience, string? subject, DateTimeOffset issuedAt, string issuer = OidcTokenKit.Issuer)
    {
        Dictionary<string, object> claims = new Dictionary<string, object>(StringComparer.Ordinal)
        {
            ["iss"] = issuer,
            ["aud"] = audience,
            ["iat"] = issuedAt.ToUnixTimeSeconds(),
            ["exp"] = issuedAt.AddHours(1).ToUnixTimeSeconds(),
        };
        if (subject is not null)
        {
            claims["sub"] = subject;
        }
        return kit.Keys.Sign(OidcTokenIssuer.IdTokenType, claims);
    }

    private sealed record AcceptedOutcome(EndSessionCheck Back, EndSessionCheck Old, EndSessionCheck Plain, EndSessionCheck ById, EndSessionCheck StateAlone);

    private sealed record RefusedOutcome(Dictionary<string, EndSessionCheck> Checks);
}
