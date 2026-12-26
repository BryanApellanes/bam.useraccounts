using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Microsoft.Extensions.Configuration;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Pins the owner-only admin sign-in moved from airroamer (Server1#226/#325, bam.useraccounts#86): the pinned
/// passkey signs in at a related origin and another is refused; challenges are capped so a flood can't push out the
/// owner's ceremony; blank credential keys mean passkey sign-in is off; a pin that isn't valid refuses to start; and
/// the pin binds from configuration keys.  Behaviour is unchanged from airroamer's copy.
/// </summary>
[UnitTestMenu("Admin passkey sign-in Should", Selector = "aps")]
public class AdminPasskeySignInShould : UnitTestMenuContainer
{
    private const string RpId = "test.whoiam.is";
    private const string Origin = "https://test.airroamer.co";
    private const string OwnOrigin = "https://test.whoiam.is";
    private static readonly string OwnerHandle = Base64UrlEncoder.Default.Encode(new byte[] { 8, 7, 6, 5, 4, 3, 2, 1 });

    public AdminPasskeySignInShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void SignInWithThePinnedPasskeyOnly()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("signs in with the pinned passkey, then with another", (owner, reg) =>
        {
            DirectoryInfo counters = Directory.CreateTempSubdirectory("admin-passkey-");
            try
            {
                AdminPasskeySignIn pinned = AdminPasskeySignIn.FromSettings(Settings(owner, counters), counters.FullName);
                PasskeySignInResult signed = SignIn(pinned, owner);
                PasskeySignInResult other = SignIn(pinned, new SyntheticAuthenticator(origin: Origin, rpId: RpId));
                return new SignInOutcome(pinned.IsConfigured, signed.Success, signed.Message, signed.PersonHandle, other.Failure, counters.GetFiles("*.counter").Length);
            }
            finally
            {
                counters.Delete(recursive: true);
            }
        })
        .TheTest
        .ShouldPass<SignInOutcome>((because, outcome) =>
        {
            because.ItsTrue("a pin is configured", outcome.Configured);
            because.ItsTrue("the owner's passkey signs in at the related origin", outcome.Signed, outcome.Message);
            because.ItsTrue($"as the pinned name ({outcome.Handle})", outcome.Handle == "owner");
            because.ItsTrue("another passkey is refused", outcome.Other == PasskeyVerificationFailure.UnknownCredential);
            because.ItsTrue("the counter is kept in the counter directory", outcome.CounterFiles == 1);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CapTheChallengesStartedSoAFloodCantPushOutTheOwnersCeremony()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("starts the owner's ceremony, then floods the cap, signs in, and waits a lifetime", (owner, reg) =>
        {
            DirectoryInfo counters = Directory.CreateTempSubdirectory("admin-passkey-");
            try
            {
                ManualClock clock = new ManualClock();
                AdminPasskeySignIn pinned = AdminPasskeySignIn.FromSettings(Settings(owner, counters), counters.FullName, clock);
                PasskeyRequestOptions owners = pinned.TryBegin(out _)!;
                for (int flood = 1; flood < AdminPasskeySignIn.MaxChallengesPerLifetime; flood++)
                {
                    pinned.TryBegin(out _);
                }
                PasskeyRequestOptions? refused = pinned.TryBegin(out TimeSpan retryAfter);
                PasskeySignInResult signed = pinned.Complete(owner.Assert(Decode(owners.Challenge), ceremonyId: owners.CeremonyId));
                clock.Advance(TimeSpan.FromMinutes(5));
                PasskeyRequestOptions? later = pinned.TryBegin(out TimeSpan laterWait);
                return new CapOutcome(refused is null, retryAfter, signed.Success, later is not null, laterWait);
            }
            finally
            {
                counters.Delete(recursive: true);
            }
        })
        .TheTest
        .ShouldPass<CapOutcome>((because, outcome) =>
        {
            because.ItsTrue("the challenge past the cap is refused", outcome.Refused);
            because.ItsTrue($"with a wait of the challenge lifetime ({outcome.RetryAfter})", outcome.RetryAfter == TimeSpan.FromMinutes(5));
            because.ItsTrue("the owner's ceremony, started first, still signs in", outcome.OwnerSigned);
            because.ItsTrue("a lifetime later challenges are issued again", outcome.LaterIssued && outcome.LaterWait == TimeSpan.Zero);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void StayOffWhenTheCredentialKeysAreBlank()
    {
        When.A<AdminPasskeySettings>("reads a section whose credential keys are all blank, Algorithm included", () =>
            AdminPasskeySettings.Read(Section(new Dictionary<string, string?>
            {
                ["AdminPasskey:RpId"] = RpId,
                ["AdminPasskey:RelatedOrigins:0"] = Origin,
                ["AdminPasskey:Credential:Name"] = "",
                ["AdminPasskey:Credential:CredentialId"] = "",
                ["AdminPasskey:Credential:UserHandle"] = "",
                ["AdminPasskey:Credential:PublicKeyPem"] = "",
                ["AdminPasskey:Credential:Algorithm"] = "",
                ["AdminPasskey:Credential:RpId"] = "",
            })),
            settings =>
            {
                AdminPasskeySignIn off = AdminPasskeySignIn.FromSettings(settings, Path.GetTempPath());
                return new OffOutcome(settings.Credential is null, settings.RpId, settings.RelatedOrigins.ToArray(), off.IsConfigured,
                    Throws(() => off.TryBegin(out _)), Throws(() => off.Complete(null)));
            })
        .TheTest
        .ShouldPass<OffOutcome>((because, outcome) =>
        {
            because.ItsTrue("no credential is read", outcome.NoCredential);
            because.ItsTrue($"the other keys are ({outcome.RpId}, {string.Join(",", outcome.Origins)})", outcome.RpId == RpId && outcome.Origins.SequenceEqual(new[] { Origin }));
            because.ItsTrue("passkey sign-in is off", !outcome.Configured);
            because.ItsTrue("and beginning or completing a ceremony throws", outcome.BeginThrows && outcome.CompleteThrows);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreABlankOptionalOriginAndRefuseAPinThatIsntValid()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("starts with a blank extra origin, then with each kind of broken pin", (owner, reg) =>
        {
            DirectoryInfo counters = Directory.CreateTempSubdirectory("admin-passkey-");
            try
            {
                AdminPasskeySettings blankExtra = Settings(owner, counters);
                blankExtra.RelatedOrigins.Add(string.Empty);
                bool blankSigns = SignIn(AdminPasskeySignIn.FromSettings(blankExtra, counters.FullName), owner).Success;

                AdminPasskeySettings onlyBlank = Settings(owner, counters);
                onlyBlank.RelatedOrigins = new List<string> { " " };
                AdminPasskeySettings badKey = Settings(owner, counters);
                badKey.Credential!.PublicKeyPem = "-----BEGIN PUBLIC KEY-----\nnot a key\n-----END PUBLIC KEY-----";
                AdminPasskeySettings wrongRp = Settings(owner, counters);
                wrongRp.Credential!.RpId = "whoiam.is";
                AdminPasskeySettings noOrigin = Settings(owner, counters);
                noOrigin.RelatedOrigins.Clear();

                return new PinOutcome(blankSigns, Refused(onlyBlank, counters), Refused(badKey, counters), Refused(wrongRp, counters), Refused(noOrigin, counters));
            }
            finally
            {
                counters.Delete(recursive: true);
            }
        })
        .TheTest
        .ShouldPass<PinOutcome>((because, outcome) =>
        {
            because.ItsTrue("a blank extra origin is no origin, and the owner still signs in", outcome.BlankExtraSigns);
            because.ItsTrue("only a blank origin refuses to start", outcome.OnlyBlank);
            because.ItsTrue("a public key that doesn't parse refuses to start", outcome.BadKey);
            because.ItsTrue("a pin for another RP id refuses to start", outcome.WrongRp);
            because.ItsTrue("no origin at all refuses to start", outcome.NoOrigin);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void BindThePinFromConfigurationKeys()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: Origin, rpId: RpId)))
        .When<SyntheticAuthenticator>("binds the pin from keys with the algorithm as -7, as ES256 and as nonsense", (owner, reg) =>
        {
            DirectoryInfo counters = Directory.CreateTempSubdirectory("admin-passkey-");
            try
            {
                List<bool> signed = new List<bool>();
                List<bool> verification = new List<bool>();
                foreach (string algorithm in new[] { "-7", "ES256" })
                {
                    AdminPasskeySettings settings = AdminPasskeySettings.Read(Section(Keys(owner, algorithm)));
                    verification.Add(settings.RequireUserVerification);
                    owner.SignCount += 1;
                    signed.Add(SignIn(AdminPasskeySignIn.FromSettings(settings, counters.FullName), owner).Success);
                }
                Dictionary<string, string?> withOptions = Keys(owner, "ES256");
                withOptions["AdminPasskey:RequireUserVerification"] = "false";
                withOptions["AdminPasskey:CounterDirectory"] = "elsewhere";
                withOptions["AdminPasskey:RpName"] = "owner's";
                AdminPasskeySettings optioned = AdminPasskeySettings.Read(Section(withOptions));
                Dictionary<string, string?> blanks = Keys(owner, "ES256");
                blanks["AdminPasskey:RequireUserVerification"] = "";
                blanks["AdminPasskey:CounterDirectory"] = " ";
                blanks["AdminPasskey:RpName"] = "";
                AdminPasskeySettings blank = AdminPasskeySettings.Read(Section(blanks));
                Dictionary<string, string?> yes = Keys(owner, "ES256");
                yes["AdminPasskey:RequireUserVerification"] = "yes";
                string? yesMessage = Message(() => AdminPasskeySettings.Read(Section(yes)));
                string? undefinedMessage = Message(() => AdminPasskeySettings.Read(Section(Keys(owner, "99"))));
                return new BindOutcome(signed.ToArray(), verification.ToArray(), Throws(() => AdminPasskeySettings.Read(Section(Keys(owner, "XYZ")))),
                    optioned.RequireUserVerification, optioned.CounterDirectory, optioned.RpName,
                    new BlankOutcome(blank.RequireUserVerification, blank.CounterDirectory, blank.RpName), yesMessage, undefinedMessage);
            }
            finally
            {
                counters.Delete(recursive: true);
            }
        })
        .TheTest
        .ShouldPass<BindOutcome>((because, outcome) =>
        {
            because.ItsTrue("the pin binds and signs in with the algorithm as a number or a name", outcome.Signed.All(signed => signed) && outcome.Signed.Length == 2);
            because.ItsTrue("user verification is required by default", outcome.Verification.All(required => required));
            because.ItsTrue("an algorithm that isn't one refuses to read", outcome.BadAlgorithmThrows);
            because.ItsTrue("the optional keys are read", !outcome.OptionedVerification && outcome.CounterDirectory == "elsewhere" && outcome.RpName == "owner's");
            because.ItsTrue($"blank optional keys keep their defaults ({outcome.Blank})", outcome.Blank.RequireUserVerification && outcome.Blank.CounterDirectory == "data/admin-passkey-counters" && outcome.Blank.RpName == "whoiam.is");
            because.ItsTrue($"a user-verification value that isn't true or false refuses, naming the key ({outcome.YesMessage})", outcome.YesMessage is not null && outcome.YesMessage.Contains("AdminPasskey:RequireUserVerification", StringComparison.Ordinal));
            because.ItsTrue($"a number that isn't a COSE algorithm refuses to read ({outcome.UndefinedMessage})", outcome.UndefinedMessage is not null && outcome.UndefinedMessage.Contains("AdminPasskey:Credential:Algorithm '99'", StringComparison.Ordinal));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void SignInAtTheRpIdsOwnHostFromAnAllowedOrigin()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator(origin: OwnOrigin, rpId: RpId)))
        .When<SyntheticAuthenticator>("pins the passkey on the RP id's own host through AllowedOrigins, then lists that origin as related, then allows another host (bam.useraccounts#183)", (owner, reg) =>
        {
            DirectoryInfo counters = Directory.CreateTempSubdirectory("admin-passkey-");
            try
            {
                Dictionary<string, string?> keys = Keys(owner, "ES256");
                keys.Remove("AdminPasskey:RelatedOrigins:0");
                keys["AdminPasskey:AllowedOrigins:0"] = OwnOrigin;
                keys["AdminPasskey:AllowedOrigins:1"] = "";
                AdminPasskeySettings own = AdminPasskeySettings.Read(Section(keys));
                bool ownSigns = SignIn(AdminPasskeySignIn.FromSettings(own, counters.FullName), owner).Success;

                AdminPasskeySettings both = Settings(owner, counters);
                both.AllowedOrigins.Add(OwnOrigin);
                owner.SignCount += 1;
                bool bothOwnSigns = SignIn(AdminPasskeySignIn.FromSettings(both, counters.FullName), owner).Success;
                owner.SignCount += 1;
                bool bothRelatedSigns = SignIn(AdminPasskeySignIn.FromSettings(both, counters.FullName), owner, Origin).Success;

                AdminPasskeySettings relatedOnly = Settings(owner, counters);
                owner.SignCount += 1;
                PasskeySignInResult ownFromRelatedOnly = SignIn(AdminPasskeySignIn.FromSettings(relatedOnly, counters.FullName), owner);

                AdminPasskeySettings ownAsRelated = Settings(owner, counters);
                ownAsRelated.RelatedOrigins = new List<string> { OwnOrigin };
                AdminPasskeySettings otherHostAllowed = Settings(owner, counters);
                otherHostAllowed.AllowedOrigins.Add(Origin);

                return new OwnHostOutcome(own.AllowedOrigins.ToArray(), own.RelatedOrigins.Count, ownSigns, bothOwnSigns, bothRelatedSigns,
                    ownFromRelatedOnly.Success, ownFromRelatedOnly.Failure, Refused(ownAsRelated, counters), Refused(otherHostAllowed, counters));
            }
            finally
            {
                counters.Delete(recursive: true);
            }
        })
        .TheTest
        .ShouldPass<OwnHostOutcome>((because, outcome) =>
        {
            because.ItsTrue($"AllowedOrigins keys are read in order, blanks kept for the sign-in to drop ({string.Join(",", outcome.Allowed)})", outcome.Allowed.SequenceEqual(new[] { OwnOrigin, "" }) && outcome.RelatedCount == 0);
            because.ItsTrue("the owner signs in on the RP id's own host with no related origin", outcome.OwnSigns);
            because.ItsTrue("with both lists, the owner signs in on the RP id's host", outcome.BothOwnSigns);
            because.ItsTrue("and at the related origin", outcome.BothRelatedSigns);
            because.ItsTrue($"with only related origins, the RP id's own host is refused for its origin, as before ({outcome.OwnFromRelatedOnlyFailure})", !outcome.OwnFromRelatedOnly && outcome.OwnFromRelatedOnlyFailure == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("the RP id's own origin listed as related still refuses to start", outcome.OwnAsRelatedRefused);
            because.ItsTrue("an allowed origin off the RP id's host refuses to start", outcome.OtherHostAllowedRefused);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static AdminPasskeySettings Settings(SyntheticAuthenticator owner, DirectoryInfo counters) => new AdminPasskeySettings
    {
        RpId = RpId,
        RelatedOrigins = new List<string> { Origin },
        CounterDirectory = counters.FullName,
        Credential = new PinnedPasskeyCredential
        {
            Name = "owner",
            CredentialId = owner.CredentialIdBase64Url,
            UserHandle = OwnerHandle,
            PublicKeyPem = owner.PublicKeyPem,
            Algorithm = owner.Algorithm,
            RpId = RpId,
        },
    };

    private static Dictionary<string, string?> Keys(SyntheticAuthenticator owner, string algorithm) => new Dictionary<string, string?>
    {
        ["AdminPasskey:RpId"] = RpId,
        ["AdminPasskey:RelatedOrigins:0"] = Origin,
        ["AdminPasskey:Credential:Name"] = "owner",
        ["AdminPasskey:Credential:CredentialId"] = owner.CredentialIdBase64Url,
        ["AdminPasskey:Credential:UserHandle"] = OwnerHandle,
        ["AdminPasskey:Credential:PublicKeyPem"] = owner.PublicKeyPem,
        ["AdminPasskey:Credential:Algorithm"] = algorithm,
        ["AdminPasskey:Credential:RpId"] = RpId,
    };

    private static IConfiguration Section(Dictionary<string, string?> keys) =>
        new ConfigurationBuilder().AddInMemoryCollection(keys).Build().GetSection(AdminPasskeySettings.SectionName);

    private static PasskeySignInResult SignIn(AdminPasskeySignIn pinned, SyntheticAuthenticator authenticator, string? origin = null)
    {
        PasskeyRequestOptions begun = pinned.TryBegin(out _)!;
        return pinned.Complete(authenticator.Assert(Decode(begun.Challenge), ceremonyId: begun.CeremonyId, origin: origin));
    }

    private static bool Refused(AdminPasskeySettings settings, DirectoryInfo counters) => Throws(() => AdminPasskeySignIn.FromSettings(settings, counters.FullName));

    private static bool Throws(Action action)
    {
        try
        {
            action();
            return false;
        }
        catch (InvalidOperationException)
        {
            return true;
        }
    }

    private static string? Message(Action action)
    {
        try
        {
            action();
            return null;
        }
        catch (InvalidOperationException ex)
        {
            return ex.Message;
        }
    }

    private static byte[] Decode(string base64Url) => Base64UrlEncoder.Default.Decode(base64Url);

    private sealed record SignInOutcome(bool Configured, bool Signed, string? Message, string? Handle, PasskeyVerificationFailure Other, int CounterFiles);

    private sealed record CapOutcome(bool Refused, TimeSpan RetryAfter, bool OwnerSigned, bool LaterIssued, TimeSpan LaterWait);

    private sealed record OffOutcome(bool NoCredential, string? RpId, string[] Origins, bool Configured, bool BeginThrows, bool CompleteThrows);

    private sealed record PinOutcome(bool BlankExtraSigns, bool OnlyBlank, bool BadKey, bool WrongRp, bool NoOrigin);

    private sealed record BindOutcome(bool[] Signed, bool[] Verification, bool BadAlgorithmThrows, bool OptionedVerification, string CounterDirectory, string RpName,
        BlankOutcome Blank, string? YesMessage, string? UndefinedMessage);

    private sealed record BlankOutcome(bool RequireUserVerification, string CounterDirectory, string RpName);

    private sealed record OwnHostOutcome(string[] Allowed, int RelatedCount, bool OwnSigns, bool BothOwnSigns, bool BothRelatedSigns, bool OwnFromRelatedOnly, PasskeyVerificationFailure OwnFromRelatedOnlyFailure, bool OwnAsRelatedRefused, bool OtherHostAllowedRefused);
}
