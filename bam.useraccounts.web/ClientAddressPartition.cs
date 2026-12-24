using System.Net;
using System.Net.Sockets;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The rate-limit partition for a client address (bam.useraccounts#148 review): an IPv4 address as
/// itself, an IPv4-mapped IPv6 address as the IPv4 address it carries, and any other IPv6 address
/// by its /64 prefix.  An ordinary host or VPS is routed a whole /64, so keying by the full /128
/// would let one client rotate through effectively unlimited partitions.
/// </summary>
public static class ClientAddressPartition
{
    /// <summary>The partition key for an address.</summary>
    /// <param name="address">The connection's remote address, or null when unknown.</param>
    /// <returns>The key; <c>unknown</c> when there is no address.</returns>
    public static string For(IPAddress? address)
    {
        if (address is null)
        {
            return "unknown";
        }

        if (address.IsIPv4MappedToIPv6)
        {
            address = address.MapToIPv4();
        }

        if (address.AddressFamily != AddressFamily.InterNetworkV6)
        {
            return address.ToString();
        }

        byte[] bytes = address.GetAddressBytes();
        Array.Clear(bytes, 8, 8);
        return new IPAddress(bytes).ToString() + "/64";
    }
}
