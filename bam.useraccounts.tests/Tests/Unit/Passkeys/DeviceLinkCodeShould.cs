using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>Pins device-link codes (bam.useraccounts#70): Crockford base32, read the way people type them, stored as hashes.</summary>
[UnitTestMenu("DeviceLinkCode Should", Selector = "dlcd")]
public class DeviceLinkCodeShould : UnitTestMenuContainer
{
    public DeviceLinkCodeShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void UseCodesYouCanReadAloud()
    {
        When.A<DeviceLinkCode>("makes codes and reads typed ones", new DeviceLinkCode(), (codes) =>
        {
            List<string> made = Enumerable.Range(0, 200).Select(_ => codes.NewCode()).ToList();
            return new CodeOutcome(
                made.All(code => code.Length == 8 && code.All(c => DeviceLinkCode.Alphabet.Contains(c))),
                made.Distinct().Count() > 190,
                DeviceLinkCode.Alphabet.Length == 32 && !DeviceLinkCode.Alphabet.Any(c => "ILOU".Contains(c)),
                DeviceLinkCode.Display("ABCD2345"),
                DeviceLinkCode.Normalize(" abcd-2345 "),
                DeviceLinkCode.Normalize("o1il-ABCD"),
                new List<string?> { DeviceLinkCode.Normalize("ABCD-234U"), DeviceLinkCode.Normalize("ABCD-234"), DeviceLinkCode.Normalize("ABCD-23456"), DeviceLinkCode.Normalize(null), DeviceLinkCode.Normalize("ABCD!2345") },
                codes.NewSecret());
        })
        .TheTest
        .ShouldPass<CodeOutcome>((because, outcome) =>
        {
            because.ItsTrue("every code is 8 characters of the alphabet", outcome.AllInAlphabet);
            because.ItsTrue("codes are random", outcome.Varied);
            because.ItsTrue("the alphabet is Crockford's: 32 characters, no I, L, O or U", outcome.Crockford);
            because.ItsTrue("a code shows as XXXX-XXXX", outcome.Shown == "ABCD-2345");
            because.ItsTrue("case, spaces and dashes are ignored", outcome.Typed == "ABCD2345");
            because.ItsTrue("O reads as 0, and I and L as 1", outcome.LookAlikes == "0111ABCD");
            because.ItsTrue("anything that can't be a code is refused", outcome.Refused.All(code => code is null));
            because.ItsTrue("a secret is 32 bytes, base64url", Bam.Base64UrlEncoder.Default.Decode(outcome.Secret).Length == 32);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void MatchHashesOnlyOnTheSameValue()
    {
        When.A<string>("hashes a code and compares", "ABCD2345", (code) =>
        {
            string hash = DeviceLinkCode.Hash(code);
            return new HashOutcome(hash, DeviceLinkCode.Matches(hash, code), DeviceLinkCode.Matches(hash, "ABCD2346"), DeviceLinkCode.Matches(hash, null),
                DeviceLinkCode.Matches(null, code), DeviceLinkCode.Matches(hash, code.ToLowerInvariant()));
        })
        .TheTest
        .ShouldPass<HashOutcome>((because, outcome) =>
        {
            because.ItsTrue("the hash is SHA-256 hex, not the code", outcome.Hash.Length == 64 && outcome.Hash != "ABCD2345");
            because.ItsTrue("the same value matches", outcome.Same);
            because.ItsFalse("another value doesn't", outcome.Other);
            because.ItsFalse("nothing matches a missing value or hash", outcome.NullValue || outcome.NullHash);
            because.ItsFalse("matching is exact: normalize first", outcome.Lowercase);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record CodeOutcome(bool AllInAlphabet, bool Varied, bool Crockford, string Shown, string? Typed, string? LookAlikes, List<string?> Refused, string Secret);

    private sealed record HashOutcome(string Hash, bool Same, bool Other, bool NullValue, bool NullHash, bool Lowercase);
}
