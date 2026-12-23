using System.Buffers;
using System.Globalization;
using System.Text;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Cleans a name shown to an account's owner: a passkey's name, a linking device's name or platform (bam.useraccounts#77).
/// <para>
/// The owner tells their devices apart by these names, so control characters, format characters (bidi overrides such as
/// U+202E, zero-width joiners and non-joiners) and unpaired surrogates are dropped, runs of whitespace become one space,
/// and the name is cut to the limit without splitting a code point.  Dropping format characters changes some honest
/// names (an emoji sequence joined by U+200D comes apart).  Characters that draw nothing but aren't format characters,
/// such as U+3164, are kept.
/// </para>
/// </summary>
public static class PasskeyName
{
    /// <summary>Cleans <paramref name="text"/> for showing to the owner.</summary>
    /// <param name="text">The name as given.</param>
    /// <param name="max">The most UTF-16 code units to keep; at least 2, so any character fits.</param>
    /// <returns>The cleaned name, or null when nothing is left.</returns>
    public static string? Clean(string? text, int max)
    {
        ArgumentOutOfRangeException.ThrowIfLessThan(max, 2);
        if (string.IsNullOrWhiteSpace(text))
        {
            return null;
        }
        StringBuilder kept = new StringBuilder();
        bool space = false;
        int index = 0;
        while (index < text.Length)
        {
            // An unpaired surrogate decodes as invalid: dropped, as it can't be shown.
            OperationStatus status = Rune.DecodeFromUtf16(text.AsSpan(index), out Rune rune, out int used);
            index += used;
            if (status != OperationStatus.Done)
            {
                continue;
            }
            if (Rune.IsWhiteSpace(rune))
            {
                space = kept.Length > 0;
                continue;
            }
            UnicodeCategory category = Rune.GetUnicodeCategory(rune);
            if (category == UnicodeCategory.Control || category == UnicodeCategory.Format)
            {
                continue;
            }
            int needed = rune.Utf16SequenceLength + (space ? 1 : 0);
            if (kept.Length + needed > max)
            {
                break;
            }
            if (space)
            {
                kept.Append(' ');
                space = false;
            }
            kept.Append(rune.ToString());
        }
        return kept.Length == 0 ? null : kept.ToString();
    }
}
