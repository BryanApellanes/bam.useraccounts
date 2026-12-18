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

    /// <summary>
    /// Creates the encryptor.  Internal: <c>AddAccountKeyRing</c> makes the one instance data protection uses, so holding the
    /// public <see cref="AccountKeyRingSeal"/> singleton isn't enough to seal a master key of one's choosing (bam.useraccounts#52).
    /// </summary>
    /// <param name="seal">The host's seal.</param>
    internal AtRestXmlEncryptor(AccountKeyRingSeal seal)
    {
        ArgumentNullException.ThrowIfNull(seal);
        _seal = seal;
    }

    /// <inheritdoc />
    /// <exception cref="ArgumentException"><paramref name="plaintextElement"/> isn't a master key (bam.useraccounts#52).</exception>
    public EncryptedXmlInfo Encrypt(XElement plaintextElement)
    {
        ArgumentNullException.ThrowIfNull(plaintextElement);
        if (!KeyRingXml.IsMasterKey(plaintextElement))
        {
            throw new ArgumentException("The account key ring seals only data-protection master keys.", nameof(plaintextElement));
        }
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
