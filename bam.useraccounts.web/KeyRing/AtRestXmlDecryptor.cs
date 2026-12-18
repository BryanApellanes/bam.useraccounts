using System.Security.Cryptography;
using System.Text;
using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.XmlEncryption;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web;

/// <summary>Opens a key-ring secret <see cref="AtRestXmlEncryptor"/> sealed (bam.useraccounts#47).  Data protection makes it through its activator.</summary>
public sealed class AtRestXmlDecryptor : IXmlDecryptor
{
    private readonly AccountKeyRingSeal _seal;

    /// <summary>Creates the decryptor from the host's services.</summary>
    /// <param name="services">The host's services, which hold the <see cref="AccountKeyRingSeal"/>.</param>
    public AtRestXmlDecryptor(IServiceProvider services)
    {
        ArgumentNullException.ThrowIfNull(services);
        _seal = services.GetRequiredService<AccountKeyRingSeal>();
    }

    /// <inheritdoc />
    public XElement Decrypt(XElement encryptedElement)
    {
        ArgumentNullException.ThrowIfNull(encryptedElement);
        if (encryptedElement.Name != AtRestXmlEncryptor.ElementName || (string?)encryptedElement.Attribute("version") != "1")
        {
            throw new CryptographicException("The account key ring holds a secret this host doesn't know how to open.");
        }
        byte[] sealedValue;
        try
        {
            sealedValue = Convert.FromBase64String(encryptedElement.Value);
        }
        catch (FormatException e)
        {
            throw new CryptographicException("A sealed key in the account key ring is malformed.", e);
        }
        byte[] plaintext = _seal.Open(sealedValue);
        try
        {
            return XElement.Parse(Encoding.UTF8.GetString(plaintext));
        }
        finally
        {
            CryptographicOperations.ZeroMemory(plaintext);
        }
    }
}
