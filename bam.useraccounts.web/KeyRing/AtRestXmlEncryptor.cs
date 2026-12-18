using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;

namespace Bam.UserAccounts.Web;

/// <summary>Seals each new key-ring secret with <see cref="AccountKeyRingSeal"/> before it is written (bam.useraccounts#47).</summary>
public sealed class AtRestXmlEncryptor : IXmlEncryptor
{
    /// <summary>The element a sealed secret is written as.</summary>
    public const string ElementName = "sealedSecret";

    private readonly AccountKeyRingSeal _seal;

    /// <summary>Creates the encryptor.</summary>
    /// <param name="seal">The host's seal.</param>
    public AtRestXmlEncryptor(AccountKeyRingSeal seal)
    {
        ArgumentNullException.ThrowIfNull(seal);
        _seal = seal;
    }

    /// <inheritdoc />
    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        ArgumentNullException.ThrowIfNull(plaintextElement);
        byte[] plaintext = Encoding.UTF8.GetBytes(plaintextElement.ToString(SaveOptions.DisableFormatting));
        byte[] sealedValue;
        try
        {
            sealedValue = _seal.Seal(plaintext);
        }
        finally
        {
            System.Security.Cryptography.CryptographicOperations.ZeroMemory(plaintext);
        }
        XElement element = new XElement(ElementName, new XAttribute("version", "1"), Convert.ToBase64String(sealedValue));
        return new EncryptedXmlInfo(element, typeof(AtRestXmlDecryptor));
    }
}
