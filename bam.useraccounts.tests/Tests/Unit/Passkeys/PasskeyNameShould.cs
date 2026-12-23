using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Passkeys;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

[UnitTestMenu("PasskeyName Should", Selector = "pkname")]
public class PasskeyNameShould : UnitTestMenuContainer
{
    public PasskeyNameShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void KeepOnlyWhatTheOwnerCanRead()
    {
        When.A<string>("cleans names with hidden characters", () => "iPhone", name =>
        {
            return new CleanOutcome(
                PasskeyName.Clean(name + "\u202Eenohp", 64),
                PasskeyName.Clean("Work\u200D\u200B laptop\u2066", 64),
                PasskeyName.Clean("tab\there\r\nnew\u0007line\u0000", 64),
                PasskeyName.Clean("  spaced \u00A0  out  ", 64),
                PasskeyName.Clean("lone\uD800surrogate\uDC00", 64),
                PasskeyName.Clean("Pixel 😀 phone", 64),
                PasskeyName.Clean("abc😀", 4),
                PasskeyName.Clean("abcd efgh", 5),
                PasskeyName.Clean("\u202E\u200B\u0007", 64),
                PasskeyName.Clean(null, 64));
        })
        .TheTest
        .ShouldPass<CleanOutcome>((because, outcome) =>
        {
            because.ItsTrue($"a right-to-left override is dropped ({outcome.Bidi})", outcome.Bidi == "iPhoneenohp");
            because.ItsTrue($"zero-width and isolate characters are dropped ({outcome.ZeroWidth})", outcome.ZeroWidth == "Work laptop");
            because.ItsTrue($"control characters go without a trace and whitespace becomes one space ({outcome.Controls})", outcome.Controls == "tab here newline");
            because.ItsTrue($"runs of whitespace collapse and ends are trimmed ({outcome.Spaced})", outcome.Spaced == "spaced out");
            because.ItsTrue($"unpaired surrogates are dropped ({outcome.Lone})", outcome.Lone == "lonesurrogate");
            because.ItsTrue("an emoji is kept whole", outcome.Emoji == "Pixel 😀 phone");
            because.ItsTrue($"the limit never splits a character ({outcome.CutPair?.Length})", outcome.CutPair == "abc");
            because.ItsTrue($"nor ends on a space ({outcome.CutSpace})", outcome.CutSpace == "abcd");
            because.ItsTrue("nothing printable leaves no name", outcome.Hidden is null && outcome.Missing is null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private sealed record CleanOutcome(string? Bidi, string? ZeroWidth, string? Controls, string? Spaced, string? Lone, string? Emoji, string? CutPair, string? CutSpace, string? Hidden, string? Missing);
}
