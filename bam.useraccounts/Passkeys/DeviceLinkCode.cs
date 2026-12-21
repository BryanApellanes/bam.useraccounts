using System.Security.Cryptography;
using System.Text;
using Bam.Encryption;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Makes and reads device-link codes and secrets (threeheadz-tracker#77).  A code is 8 Crockford
/// base32 characters (40 bits), shown as <c>XXXX-XXXX</c>: no I, L, O or U, so nothing looks like
/// anything else and it reads aloud cleanly.  Reading a code ignores case and dashes and takes
/// <c>O</c> as <c>0</c> and <c>I</c>/<c>L</c> as <c>1</c>, as Crockford's decoding does.  Codes and
/// secrets are stored only as SHA-256 hashes and compared in constant time.
/// </summary>
public sealed class DeviceLinkCode
{
    /// <summary>The 32 characters a code is made of.</summary>
    public const string Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

    /// <summary>Characters in a code, without its dash.</summary>
    public const int Length = 8;

    /// <summary>Bytes in a link secret.</summary>
    public const int SecretBytes = 32;

    /// <summary>A new code, as stored and compared: 8 characters, no dash.</summary>
    public string NewCode()
    {
        char[] code = new char[Length];
        for (int i = 0; i < Length; i++)
        {
            code[i] = Alphabet[RandomNumberGenerator.GetInt32(Alphabet.Length)];
        }
        return new string(code);
    }

    /// <summary>A new link secret: 32 random bytes, base64url.</summary>
    public string NewSecret()
    {
        return Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(SecretBytes));
    }

    /// <summary>The code as people see it: <c>XXXX-XXXX</c>.</summary>
    /// <param name="code">A code from <see cref="NewCode"/>.</param>
    public static string Display(string code)
    {
        ArgumentNullException.ThrowIfNull(code);
        return code.Length == Length ? code[..4] + "-" + code[4..] : code;
    }

    /// <summary>
    /// The code someone typed, as stored, or null when it can't be one: case, spaces and dashes are
    /// ignored, <c>O</c> reads as <c>0</c> and <c>I</c> or <c>L</c> as <c>1</c>.
    /// </summary>
    /// <param name="text">What was typed.</param>
    public static string? Normalize(string? text)
    {
        if (string.IsNullOrWhiteSpace(text) || text.Length > 32)
        {
            return null;
        }
        StringBuilder code = new StringBuilder(Length);
        foreach (char typed in text)
        {
            if (typed == '-' || char.IsWhiteSpace(typed))
            {
                continue;
            }
            char upper = char.ToUpperInvariant(typed);
            char read = upper switch
            {
                'O' => '0',
                'I' => '1',
                'L' => '1',
                _ => upper
            };
            if (Alphabet.IndexOf(read) < 0)
            {
                return null;
            }
            code.Append(read);
        }
        return code.Length == Length ? code.ToString() : null;
    }

    /// <summary>The SHA-256 of a code or secret, hex; what is stored in place of the value.</summary>
    /// <param name="value">A normalized code or a secret.</param>
    public static string Hash(string value)
    {
        ArgumentNullException.ThrowIfNull(value);
        return Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(value)));
    }

    /// <summary>Whether <paramref name="value"/> hashes to <paramref name="hash"/>, compared in constant time.</summary>
    /// <param name="hash">A stored hash.</param>
    /// <param name="value">The presented code or secret.</param>
    public static bool Matches(string? hash, string? value)
    {
        if (string.IsNullOrEmpty(hash) || string.IsNullOrEmpty(value))
        {
            return false;
        }
        byte[] expected = Encoding.ASCII.GetBytes(hash);
        byte[] presented = Encoding.ASCII.GetBytes(Hash(value));
        return CryptographicOperations.FixedTimeEquals(expected, presented);
    }
}
