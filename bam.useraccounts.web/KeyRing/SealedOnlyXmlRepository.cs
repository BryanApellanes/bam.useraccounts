using System.Xml.Linq;
using Microsoft.AspNetCore.DataProtection.Repositories;

namespace Bam.UserAccounts.Web;

/// <summary>
/// Reads the account key ring through <paramref name="inner"/> but never hands data protection a key whose secret isn't
/// sealed (bam.useraccounts#47).  A key dropped onto the volume in the clear is ignored, at start-up and on every reload,
/// so writing to the ring's directory can't downgrade it.  Revocations and other elements pass unchanged.
/// </summary>
public sealed class SealedOnlyXmlRepository : IXmlRepository
{
    private readonly IXmlRepository _inner;

    /// <summary>Wraps <paramref name="inner"/>.</summary>
    /// <param name="inner">The repository the ring is stored in.</param>
    public SealedOnlyXmlRepository(IXmlRepository inner)
    {
        ArgumentNullException.ThrowIfNull(inner);
        _inner = inner;
    }

    /// <inheritdoc />
    public IReadOnlyCollection<XElement> GetAllElements()
    {
        List<XElement> elements = new List<XElement>();
        foreach (XElement element in _inner.GetAllElements())
        {
            if (!KeyRingXml.IsKey(element) || KeyRingXml.IsSealed(element))
            {
                elements.Add(element);
            }
        }
        return elements;
    }

    /// <inheritdoc />
    public void StoreElement(XElement element, string friendlyName)
    {
        _inner.StoreElement(element, friendlyName);
    }
}
