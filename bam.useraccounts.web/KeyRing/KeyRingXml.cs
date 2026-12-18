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

    /// <summary>
    /// Whether <paramref name="element"/> is a data-protection master key: <c>masterKey</c> with no namespace, the only secret
    /// this host seals or reseals.  The one definition the encryptor, decryptor, reseal and start-up checks share
    /// (bam.useraccounts#52); <see cref="IsSealed"/>'s deny check keeps the broader local-name match on purpose.
    /// </summary>
    /// <param name="element">A secret's XML.</param>
    /// <returns>True for a no-namespace <c>masterKey</c>.</returns>
    internal static bool IsMasterKey(XElement element)
    {
        ArgumentNullException.ThrowIfNull(element);
        return element.Name == XName.Get("masterKey");
    }

    /// <summary>The deserializer data protection names on every key this host writes.</summary>
    public const string DeserializerTypeName = "Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer";

    private const string DeserializerAssemblyName = "Microsoft.AspNetCore.DataProtection";

    private static readonly HashSet<string> KeyChildren = new HashSet<string>(StringComparer.Ordinal) { "creationDate", "activationDate", "expirationDate", "descriptor" };

    private static readonly HashSet<string> DescriptorChildren = new HashSet<string>(StringComparer.Ordinal) { "encryption", "validation" };

    /// <summary>
    /// Whether <paramref name="key"/> has exactly the shape this host writes (bam.useraccounts#49): the dates, one descriptor
    /// naming data protection's own deserializer, whose one child holds the algorithms and exactly one secret sealed by this
    /// host, and nothing else.  No secret may sit in the clear or outside the descriptor, so the secret data protection reads
    /// is the sealed one.  Type names are compared without version, culture or public key, so an upgrade still reads them.
    /// </summary>
    /// <param name="key">A key element.</param>
    /// <returns>True only for a key this host would have written.</returns>
    public static bool IsSealed(XElement key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!IsKey(key) || key.Elements().Any(child => child.Name.Namespace != XNamespace.None || !KeyChildren.Contains(child.Name.LocalName)))
        {
            return false;
        }
        List<XElement> outer = key.Elements("descriptor").ToList();
        if (outer.Count != 1 || !SameType((string?)outer[0].Attribute("deserializerType"), DeserializerTypeName, DeserializerAssemblyName))
        {
            return false;
        }
        List<XElement> inner = outer[0].Elements().ToList();
        if (inner.Count != 1 || inner[0].Name != "descriptor")
        {
            return false;
        }
        List<XElement> secrets = inner[0].Elements(EncryptedSecret).ToList();
        bool onlyAlgorithmsBeside = inner[0].Elements().All(child => child.Name == EncryptedSecret || (child.Name.Namespace == XNamespace.None && DescriptorChildren.Contains(child.Name.LocalName)));
        if (secrets.Count != 1 || !onlyAlgorithmsBeside || key.Descendants(EncryptedSecret).Count() != 1)
        {
            return false;
        }
        XElement secret = secrets[0];
        bool ours = SameType((string?)secret.Attribute("decryptorType"), typeof(AtRestXmlDecryptor).FullName!, typeof(AtRestXmlDecryptor).Assembly.GetName().Name!)
            && secret.Elements().Count() == 1 && secret.Elements(AtRestXmlEncryptor.ElementName).Count() == 1;
        bool nothingInTheClear = !key.Descendants().Any(element => element.Name.LocalName == "masterKey" || element.Attribute(RequiresEncryption) is not null);
        return ours && nothingInTheClear;
    }

    /// <summary>
    /// Whether <paramref name="key"/> is an ordinary key data protection wrote with no encryptor (as lumberjack.live#138 does):
    /// the dates, one descriptor naming data protection's deserializer, and its master key marked for encryption, with no
    /// encrypted secret anywhere.  Only such a key may be resealed.
    /// </summary>
    /// <param name="key">A key element.</param>
    /// <returns>True for a plain unsealed key.</returns>
    public static bool IsPlainUnsealed(XElement key)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (!IsKey(key) || key.Elements().Any(child => child.Name.Namespace != XNamespace.None || !KeyChildren.Contains(child.Name.LocalName)))
        {
            return false;
        }
        List<XElement> outer = key.Elements("descriptor").ToList();
        if (outer.Count != 1 || !SameType((string?)outer[0].Attribute("deserializerType"), DeserializerTypeName, DeserializerAssemblyName))
        {
            return false;
        }
        List<XElement> inner = outer[0].Elements().ToList();
        if (inner.Count != 1 || inner[0].Name != "descriptor" || key.Descendants(EncryptedSecret).Any())
        {
            return false;
        }
        List<XElement> marked = key.Descendants().Where(element => (bool?)element.Attribute(RequiresEncryption) == true).ToList();
        return marked.Count == 1 && marked[0].Parent == inner[0] && IsMasterKey(marked[0]);
    }

    /// <summary>Whether an assembly-qualified type name names <paramref name="typeName"/> in <paramref name="assemblyName"/>, whatever its version.</summary>
    /// <param name="qualified">The name as written.</param>
    /// <param name="typeName">The full type name.</param>
    /// <param name="assemblyName">The assembly's simple name.</param>
    /// <returns>True on a match.</returns>
    public static bool SameType(string? qualified, string typeName, string assemblyName)
    {
        if (string.IsNullOrWhiteSpace(qualified))
        {
            return false;
        }
        int comma = qualified.IndexOf(',');
        if (comma < 0 || !string.Equals(qualified[..comma].Trim(), typeName, StringComparison.Ordinal))
        {
            return false;
        }
        try
        {
            return string.Equals(new System.Reflection.AssemblyName(qualified[(comma + 1)..].Trim()).Name, assemblyName, StringComparison.Ordinal);
        }
        catch (Exception e) when (e is ArgumentException || e is FileLoadException)
        {
            return false;
        }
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

}
