using Bam.Logging;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Common;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Data.Server;
using Bam.UserAccounts.Passkeys;
using Bam.Encryption.WebAuthn;

namespace Bam.UserAccounts;

/// <summary>
/// The default <see cref="IRegistrationNotifier"/>: writes one log line per sign-up, device and confirmation,
/// naming the product and the person's handle only, never an email or key material.
/// </summary>
public sealed class RegistrationLog : IRegistrationNotifier
{
    private readonly string _product;

    /// <summary>Creates a log that names <paramref name="product"/> in each line.</summary>
    /// <param name="product">The product or site the accounts belong to, such as <c>whoiam.is</c>.</param>
    public RegistrationLog(string product)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(product);
        _product = product.Trim();
    }

    /// <inheritdoc />
    public void OnPersonRegistered(IProfile profile, AccountData account)
    {
        Log.Info("{0} account registered: {1}", _product, HandleOf(profile));
    }

    /// <inheritdoc />
    public void OnDeviceRegistered(IProfile profile, DeviceData device)
    {
        Log.Info("{0} device registered for {1}", _product, HandleOf(profile));
    }

    /// <inheritdoc />
    public void OnAccountConfirmed(IProfile profile)
    {
        Log.Info("{0} account confirmed: {1}", _product, HandleOf(profile));
    }

    private static string HandleOf(IProfile profile)
    {
        return profile.PersonHandle is { Length: > 0 } handle ? WebAuthnText.Printable(handle) : "(unknown)";
    }
}
