using System.Security.Cryptography;
using System.Xml.Linq;
using Bam.DependencyInjection;
using Bam.Test;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.Extensions.DependencyInjection;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// <see cref="AccountKeyRingRegistration.AddAccountKeyRing"/> (bam.useraccounts#47): the sign-in key ring persists on the
/// host's volume, sealed at rest, and fails closed.  Each "host" here is a fresh service provider over the same directories,
/// the way a redeployed container starts over the same volume; the account cookie is protected by this same provider.
/// </summary>
[UnitTestMenu("AccountKeyRing Should", Selector = "akr")]
public class AccountKeyRingShould : UnitTestMenuContainer
{
    private const string ApplicationName = "accounts-test";
    private const string Purpose = "account-cookie";
    private const string Payload = "alice signed in";

    public AccountKeyRingShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void KeepASealedRingReadableAcrossARestart()
    {
        When.A<string>("protects a value on one host, then unprotects it on a new host over the same directories",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string protectedValue = Protect(Sealed(root));
                    string afterRestart = Unprotect(Sealed(root), protectedValue);
                    string[] files = Directory.GetFiles(Ring(root), "*.xml");
                    string ring = string.Join("\n", files.Select(File.ReadAllText));
                    XDocument key = XDocument.Load(files[0]);
                    bool sealedSecret = key.Descendants(XName.Get("encryptedSecret", "http://schemas.asp.net/2015/03/dataProtection")).Elements(AtRestXmlEncryptor.ElementName).Any();
                    bool noPlainKey = !key.Descendants().Any(element => element.Name.LocalName == "masterKey") && !ring.Contains("<value>", StringComparison.Ordinal);
                    bool sealKeyApart = Directory.EnumerateFileSystemEntries(Seal(root), "*", SearchOption.AllDirectories).Any();
                    return new RestartOutcome(afterRestart, files.Length, sealedSecret, noPlainKey, sealKeyApart);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<RestartOutcome>((because, outcome) =>
            {
                because.ItsTrue($"a value protected before the restart unprotects after it ({outcome.AfterRestart})", outcome.AfterRestart == Payload);
                because.ItsTrue($"the ring holds one key file ({outcome.KeyFiles})", outcome.KeyFiles == 1);
                because.ItsTrue("the key's secret is written sealed", outcome.SecretSealed);
                because.ItsTrue("and no plaintext master key is on disk", outcome.NoPlainKey);
                because.ItsTrue("the sealing key lives in its own directory", outcome.SealKeyApart);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ReadAnUnsealedRingAndSealOnlyNewKeys()
    {
        When.A<string>("starts on a ring an earlier host wrote unsealed, as lumberjack.live#138 does",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    ServiceCollection unsealedHost = new ServiceCollection();
                    unsealedHost.AddDataProtection().SetApplicationName(ApplicationName).PersistKeysToFileSystem(new DirectoryInfo(Ring(root)));
                    string protectedValue = Protect(unsealedHost);
                    bool startedUnsealed = !AccountKeyRingRegistration.HoldsSealedKeys(Ring(root));
                    string afterSwitch = Unprotect(Sealed(root), protectedValue);
                    return new UnsealedOutcome(startedUnsealed, afterSwitch);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<UnsealedOutcome>((because, outcome) =>
            {
                because.ItsTrue("the earlier ring holds no sealed key", outcome.StartedUnsealed);
                because.ItsTrue($"and a value it protected still unprotects once the ring is sealed ({outcome.AfterSwitch})", outcome.AfterSwitch == Payload);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void FailClosed()
    {
        When.A<string>("starts with the sealing key gone, with a tampered key, and with bad options",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string tamperedRoot = Path.Combine(root, "tampered");
                    string protectedValue = Protect(Sealed(tamperedRoot));
                    string keyFile = Directory.GetFiles(Ring(tamperedRoot), "*.xml")[0];
                    XDocument key = XDocument.Load(keyFile);
                    XElement sealedSecret = key.Descendants(AtRestXmlEncryptor.ElementName).First();
                    byte[] bytes = Convert.FromBase64String(sealedSecret.Value);
                    bytes[bytes.Length - 1] ^= 0x01;
                    sealedSecret.Value = Convert.ToBase64String(bytes);
                    key.Save(keyFile);
                    bool tamperedRefused = Throws<CryptographicException>(() => Unprotect(Sealed(tamperedRoot), protectedValue));

                    string lostRoot = Path.Combine(root, "lost");
                    Protect(Sealed(lostRoot));
                    Directory.Delete(Seal(lostRoot), true);
                    bool lostKeyRefused = Throws<InvalidOperationException>(() => Sealed(lostRoot));
                    bool ringUntouched = Directory.GetFiles(Ring(lostRoot), "*.xml").Length == 1 && !Directory.Exists(Seal(lostRoot));

                    List<string> refused = new List<string>();
                    Refuses(refused, "a relative ring directory", new AccountKeyRingOptions { Directory = "keys", SealKeyDirectory = Seal(root), ApplicationName = ApplicationName });
                    Refuses(refused, "a relative sealing-key directory", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = "seal", ApplicationName = ApplicationName });
                    Refuses(refused, "no application name", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Seal(root), ApplicationName = " " });
                    Refuses(refused, "the sealing key in the ring's own directory", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Ring(root), ApplicationName = ApplicationName });
                    return new FailClosedOutcome(tamperedRefused, lostKeyRefused, ringUntouched, refused);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<FailClosedOutcome>((because, outcome) =>
            {
                because.ItsTrue("a key altered on disk doesn't open", outcome.TamperedRefused);
                because.ItsTrue("a sealed ring whose sealing key is gone refuses to start", outcome.LostKeyRefused);
                because.ItsTrue("and nothing new is written: no new key, no new sealing key", outcome.RingUntouched);
                foreach (string reason in new[] { "a relative ring directory", "a relative sealing-key directory", "no application name", "the sealing key in the ring's own directory" })
                {
                    because.ItsTrue($"it refuses {reason}", outcome.Refused.Contains(reason));
                }
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static ServiceCollection Sealed(string root)
    {
        ServiceCollection services = new ServiceCollection();
        services.AddAccountKeyRing(new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Seal(root), ApplicationName = ApplicationName });
        return services;
    }

    private static string Protect(ServiceCollection services)
    {
        using ServiceProvider provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose).Protect(Payload);
    }

    private static string Unprotect(ServiceCollection services, string value)
    {
        using ServiceProvider provider = services.BuildServiceProvider();
        return provider.GetRequiredService<IDataProtectionProvider>().CreateProtector(Purpose).Unprotect(value);
    }

    private static void Refuses(List<string> refused, string reason, AccountKeyRingOptions options)
    {
        if (Throws<ArgumentException>(() => new ServiceCollection().AddAccountKeyRing(options)))
        {
            refused.Add(reason);
        }
    }

    private static bool Throws<TException>(Action action) where TException : Exception
    {
        try
        {
            action();
            return false;
        }
        catch (TException)
        {
            return true;
        }
    }

    private static string NewRoot()
    {
        return Path.Combine(Path.GetTempPath(), "akr-" + Guid.NewGuid().ToString("N"));
    }

    private static string Ring(string root)
    {
        return Path.Combine(root, "dataprotection-keys");
    }

    private static string Seal(string root)
    {
        return Path.Combine(root, "seal");
    }

    private static void TryRemove(string root)
    {
        try
        {
            if (Directory.Exists(root))
            {
                Directory.Delete(root, true);
            }
        }
        catch (IOException)
        {
        }
        catch (UnauthorizedAccessException)
        {
        }
    }

    private sealed record RestartOutcome(string AfterRestart, int KeyFiles, bool SecretSealed, bool NoPlainKey, bool SealKeyApart);

    private sealed record UnsealedOutcome(bool StartedUnsealed, string AfterSwitch);

    private sealed record FailClosedOutcome(bool TamperedRefused, bool LostKeyRefused, bool RingUntouched, List<string> Refused);
}
