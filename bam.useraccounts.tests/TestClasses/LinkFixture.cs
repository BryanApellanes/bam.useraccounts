using Bam.Encryption;
using Bam.UserAccounts.Passkeys;
using NSubstitute;

namespace Bam.UserAccounts.Tests.TestClasses;

/// <summary>
/// Device linking (threeheadz-tracker#77) over a real passkey ceremony, in-memory link custody and a
/// manual clock.  The ceremony does not itself require user verification, so a test can show that
/// <see cref="DeviceLinking"/> refuses an approval without it.
/// </summary>
public sealed class LinkFixture
{
    public const string Handle = PasskeyFixture.Handle;
    public const string Other = "someone-else";
    public const string Session = "person-abc|session-1";

    public LinkFixture()
    {
        Passkeys = new PasskeyFixture(PasskeyFixture.DefaultOptions(requireUserVerification: false));
        Clock = new ManualClock();
        Links = new InMemoryDeviceLinkRepository();
        Inventory = Substitute.For<IPasskeyInventory>();
        Inventory.Rename(Arg.Any<string>(), Arg.Any<string>(), Arg.Any<string?>()).Returns(true);
        // The person's passkeys as the real inventory lists them: approval checks the approving passkey is still one of them.
        Inventory.List(Arg.Any<string>()).Returns(call => Passkeys.Credentials.FindByHandle(call.Arg<string>()).Where(credential => !credential.Pending).ToList());
        Notice = new RecordingNotice();
        Options = new DeviceLinkOptions { Enabled = true };
        Linking = new DeviceLinking(Links, Passkeys.Ceremony, Inventory, Notice, new DeviceLinkCode(), Options, Clock);
        Approver = new SyntheticAuthenticator();
        Passkeys.Register(Approver);
    }

    public PasskeyFixture Passkeys { get; }
    public ManualClock Clock { get; }
    public InMemoryDeviceLinkRepository Links { get; }
    public IPasskeyInventory Inventory { get; }
    public RecordingNotice Notice { get; }
    public DeviceLinkOptions Options { get; }
    public DeviceLinking Linking { get; }

    /// <summary>The signed-in person's passkey.</summary>
    public SyntheticAuthenticator Approver { get; }

    /// <summary>
    /// Begins and completes an approval of the code by <paramref name="handle"/>, signing with <paramref name="authenticator"/>.
    /// The assertion carries no ceremony id, as the platform's assertion JSON doesn't (bam.useraccounts#185).
    /// </summary>
    public DeviceLinkDecision Approve(string code, SyntheticAuthenticator authenticator, string handle = Handle, string session = Session, bool pairing = false)
    {
        DeviceLinkApprovalStart start = Linking.BeginApproval(handle, code, session, pairing);
        if (!start.Success)
        {
            return new DeviceLinkDecision { Refusal = start.Refusal };
        }
        byte[] challenge = Base64UrlEncoder.Default.Decode(start.Options!.Challenge);
        return Linking.CompleteApproval(handle, start.LinkId, Next(authenticator).Assert(challenge), pairing);
    }

    /// <summary>Claims and finishes the link with a new authenticator.</summary>
    public DeviceLinkFinished Finish(DeviceLinkOpened opened, SyntheticAuthenticator device, string? secret = null)
    {
        DeviceLinkClaim claim = Linking.Claim(opened.LinkId, secret ?? opened.LinkSecret);
        if (!claim.Success)
        {
            return new DeviceLinkFinished { Refusal = claim.Refusal };
        }
        byte[] challenge = Base64UrlEncoder.Default.Decode(claim.Options!.Challenge);
        return Linking.Finish(opened.LinkId, secret ?? opened.LinkSecret, device.Register(challenge), "Phone");
    }

    /// <summary>Advances the authenticator's sign counter, as a real one does for every assertion.</summary>
    public static SyntheticAuthenticator Next(SyntheticAuthenticator authenticator)
    {
        authenticator.SignCount++;
        return authenticator;
    }

    public DeviceLinkState StateOf(DeviceLinkOpened opened)
    {
        return Links.Find(opened.LinkId!)!.CurrentState();
    }

    public sealed class RecordingNotice : IDeviceLinkNotice
    {
        public List<string> Linked { get; } = new List<string>();

        void IDeviceLinkNotice.Linked(string personHandle, string deviceName, string credentialId)
        {
            Linked.Add(personHandle + "|" + deviceName + "|" + credentialId);
        }
    }
}
