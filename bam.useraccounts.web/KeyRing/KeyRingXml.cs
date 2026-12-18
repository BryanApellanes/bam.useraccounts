using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;

namespace Bam.UserAccounts.Web;

/// <summary>What the account key ring's XML looks like to data protection, and how an unsealed key is resealed (bam.useraccounts#47).</summary>
public static class KeyRingXml
{
    /// <summary>Data protection's XML namespace.</summary>
    public static readonly XNamespace Namespace = "http://schemas.asp.net/2015/03/dataProtection";

    /// <summary>The element data protection wraps an encrypted secret in.</summary>
    public static readonly XName EncryptedSecret = Namespace + "encryptedSecret";

    /// <summary>The attribute data protection marks a secret to encrypt with.</summary>
    public static readonly XName RequiresEncryption = Namespace + "requiresEncryption";

    /// <summary>Whether <paramref name="element"/> is a key (not a revocation or anything else).</summary>
    /// <param name="element">A ring element.</param>
    /// <returns>True for a <c>key</c> element.</returns>
    public static bool IsKey(XElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        return element.Name.LocalName == "key";
    }

    /// <summary>Whether every secret in <paramref name="key"/> is sealed by this host, and nothing is left in the clear.</summary>
    /// <param name="key">A key element.</param>
    /// <returns>True when the key holds a sealed secret and no secret marked for encryption.</returns>
    public static bool IsSealed(XElement key)
    {
        ArgumentNullException.ThrowIfNull(key);
        List<XElement> secrets = key.Descendants(EncryptedSecret).ToList();
        bool allOurs = secrets.Count > 0 && secrets.All(secret =>
            secret.Elements(AtRestXmlEncryptor.ElementName).Count() == 1 &&
            string.Equals((string?)secret.Attribute("decryptorType"), DecryptorType, StringComparison.Ordinal));
        return allOurs && !RequiresSealing(key);
    }

    /// <summary>Whether <paramref name="key"/> still holds a secret in the clear.</summary>
    /// <param name="key">A key element.</param>
    /// <returns>True when an element is marked for encryption.</returns>
    public static bool RequiresSealing(XElement key)
    {
        ArgumentNullException.ThrowIfNull(key);
        return key.Descendants().Any(element => (bool?)element.Attribute(RequiresEncryption) == true);
    }

    /// <summary>Replaces each secret in the clear with its sealed form, as data protection does for a new key.</summary>
    /// <param name="key">An unsealed key element; changed in place.</param>
    /// <param name="encryptor">The host's encryptor.</param>
    public static void Seal(XElement key, IXmlEncryptor encryptor)
    {
        ArgumentNullException.ThrowIfNull(key);
        ArgumentNullException.ThrowIfNull(encryptor);
        foreach (XElement secret in key.Descendants().Where(element => (bool?)element.Attribute(RequiresEncryption) == true).ToList())
        {
            EncryptedXmlInfo info = encryptor.Encrypt(new XElement(secret));
            secret.ReplaceWith(new XElement(EncryptedSecret, new XAttribute("decryptorType", info.DecryptorType.AssemblyQualifiedName!), info.EncryptedElement));
        }
    }

    /// <summary>The decryptor type name data protection writes for a sealed secret.</summary>
    public static string DecryptorType { get; } = typeof(AtRestXmlDecryptor).AssemblyQualifiedName!;
}
