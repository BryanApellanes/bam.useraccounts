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
    public void MigrateAnUnsealedRingOnlyWhenAsked()
    {
        When.A<string>("starts on a ring an earlier host wrote unsealed, as lumberjack.live#138 does, without and then with MigrateUnsealedKeys",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string protectedValue = Protect(Unsealed(Ring(root)));
                    bool refusedWithoutFlag = Throws<InvalidOperationException>(() => Sealed(root));
                    string afterMigration = Unprotect(Sealed(root, migrate: true), protectedValue);
                    XDocument key = XDocument.Load(Directory.GetFiles(Ring(root), "*.xml")[0]);
                    bool resealedOnDisk = KeyRingXml.IsSealed(key.Root!) && !key.Descendants().Any(element => element.Name.LocalName == "masterKey");
                    string afterFlagRemoved = Unprotect(Sealed(root), protectedValue);
                    return new MigrationOutcome(refusedWithoutFlag, afterMigration, resealedOnDisk, afterFlagRemoved);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<MigrationOutcome>((because, outcome) =>
            {
                because.ItsTrue("without MigrateUnsealedKeys, a ring holding an unsealed key refuses to start", outcome.RefusedWithoutFlag);
                because.ItsTrue($"with it, a value the old ring protected still unprotects ({outcome.AfterMigration})", outcome.AfterMigration == Payload);
                because.ItsTrue("and the old key is resealed on disk, with no master key left in the clear", outcome.ResealedOnDisk);
                because.ItsTrue($"after the flag is removed again, the value still unprotects ({outcome.AfterFlagRemoved})", outcome.AfterFlagRemoved == Payload);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAKeyPlantedInTheClear()
    {
        When.A<string>("plants an unsealed key in a sealed ring and reads the ring the way data protection reloads it",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    Protect(Sealed(root));
                    string plantRoot = Path.Combine(root, "plant");
                    Protect(Unsealed(plantRoot));
                    string planted = Directory.GetFiles(plantRoot, "*.xml")[0];
                    File.Copy(planted, Path.Combine(Ring(root), Path.GetFileName(planted)));
                    File.WriteAllText(Path.Combine(Ring(root), "revocation-test.xml"),
                        "<revocation version=\"1\"><revocationDate>2026-12-17T00:00:00Z</revocationDate><key id=\"00000000-0000-0000-0000-000000000001\" /><reason>test</reason></revocation>");
                    SealedOnlyXmlRepository repository = new SealedOnlyXmlRepository(
                        new Microsoft.AspNetCore.DataProtection.Repositories.FileSystemXmlRepository(new DirectoryInfo(Ring(root)), Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance));
                    List<XElement> read = repository.GetAllElements().ToList();
                    int keys = read.Count(element => element.Name.LocalName == "key");
                    bool revocationKept = read.Any(element => element.Name.LocalName == "revocation");
                    bool startRefused = Throws<InvalidOperationException>(() => Sealed(root));
                    return new PlantOutcome(keys, revocationKept, startRefused);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<PlantOutcome>((because, outcome) =>
            {
                because.ItsTrue($"only the sealed key is read; the planted one is ignored ({outcome.KeysRead} key read)", outcome.KeysRead == 1);
                because.ItsTrue("a revocation still passes", outcome.RevocationKept);
                because.ItsTrue("and a restart without MigrateUnsealedKeys refuses the planted key", outcome.StartRefused);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAKeyCraftedAroundACopiedSecret()
    {
        When.A<string>("plants a key in the clear with a sealed secret copied from a real key beside it, and again with a made-up one",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    Dictionary<string, CraftOutcome> outcomes = new Dictionary<string, CraftOutcome>();
                    foreach (string variant in new[] { "copied", "garbage" })
                    {
                        string variantRoot = Path.Combine(root, variant);
                        Protect(Sealed(variantRoot));
                        XElement copied = XDocument.Load(Directory.GetFiles(Ring(variantRoot), "*.xml")[0]).Descendants(KeyRingXml.EncryptedSecret).First();
                        if (variant == "garbage")
                        {
                            copied.Element(AtRestXmlEncryptor.ElementName)!.Value = Convert.ToBase64String(new byte[64]);
                        }
                        string plantRoot = Path.Combine(variantRoot, "plant");
                        string attackerValue = Protect(Unsealed(plantRoot));
                        string plantFile = Directory.GetFiles(plantRoot, "*.xml")[0];
                        XDocument crafted = XDocument.Load(plantFile);
                        foreach (XElement marked in crafted.Descendants().Where(element => element.Attribute(KeyRingXml.RequiresEncryption) is not null).ToList())
                        {
                            marked.Attribute(KeyRingXml.RequiresEncryption)!.Remove();
                        }
                        crafted.Root!.Add(new XElement(copied));
                        crafted.Save(Path.Combine(Ring(variantRoot), Path.GetFileName(plantFile)));
                        int keysRead = Repository(variantRoot).GetAllElements().Count(element => element.Name.LocalName == "key");
                        bool startRefused = Throws<InvalidOperationException>(() => Sealed(variantRoot));
                        bool forged;
                        try
                        {
                            ServiceCollection victim = new ServiceCollection();
                            victim.AddDataProtection().SetApplicationName(ApplicationName);
                            victim.Configure<Microsoft.AspNetCore.DataProtection.KeyManagement.KeyManagementOptions>(management => management.XmlRepository = Repository(variantRoot));
                            forged = Unprotect(victim, attackerValue) == Payload;
                        }
                        catch (CryptographicException)
                        {
                            forged = false;
                        }
                        outcomes[variant] = new CraftOutcome(keysRead, startRefused, forged);
                    }
                    return outcomes;
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<Dictionary<string, CraftOutcome>>((because, outcomes) =>
            {
                foreach (KeyValuePair<string, CraftOutcome> outcome in outcomes)
                {
                    because.ItsTrue($"{outcome.Key} secret: only the real key is read ({outcome.Value.KeysRead})", outcome.Value.KeysRead == 1);
                    because.ItsTrue($"{outcome.Key} secret: a restart refuses to start beside the crafted key", outcome.Value.StartRefused);
                    because.ItsTrue($"{outcome.Key} secret: a ring read through the filter doesn't accept the attacker's value", !outcome.Value.Forged);
                }
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ReadItsOwnKeysAfterAnUpgrade()
    {
        When.A<string>("protects a value, rewrites the decryptor's assembly version in the sealed key to an older one, as a later build reads a ring an earlier build wrote, and restarts",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string protectedValue = Protect(Sealed(root));
                    string keyFile = Directory.GetFiles(Ring(root), "*.xml")[0];
                    XDocument key = XDocument.Load(keyFile);
                    XAttribute decryptor = key.Descendants(KeyRingXml.EncryptedSecret).First().Attribute("decryptorType")!;
                    decryptor.Value = System.Text.RegularExpressions.Regex.Replace(decryptor.Value, "Version=[0-9.]+", "Version=0.9.0.0");
                    key.Save(keyFile);
                    bool stillSealed = KeyRingXml.IsSealed(XDocument.Load(keyFile).Root!);
                    string afterUpgrade = Unprotect(Sealed(root), protectedValue);
                    return new UpgradeOutcome(decryptor.Value.Contains("Version=0.9.0.0", StringComparison.Ordinal), stillSealed, afterUpgrade, Directory.GetFiles(Ring(root), "*.xml").Length);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<UpgradeOutcome>((because, outcome) =>
            {
                because.ItsTrue("the key names an older version of the decryptor", outcome.Rewritten);
                because.ItsTrue("it still counts as this host's sealed key", outcome.StillSealed);
                because.ItsTrue($"the value still unprotects ({outcome.AfterUpgrade})", outcome.AfterUpgrade == Payload);
                because.ItsTrue($"and no new key is minted ({outcome.KeyFiles})", outcome.KeyFiles == 1);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void IgnoreAClearMasterKeyBesideACopiedSecretInsideTheDescriptor()
    {
        When.A<string>("plants a key whose inner descriptor holds a clear master key and, after it, a sealed secret copied from a real key",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    Protect(Sealed(root));
                    XElement copied = new XElement(XDocument.Load(Directory.GetFiles(Ring(root), "*.xml")[0]).Descendants(KeyRingXml.EncryptedSecret).First());
                    string plantRoot = Path.Combine(root, "plant");
                    string attackerValue = Protect(Unsealed(plantRoot));
                    string plantFile = Directory.GetFiles(plantRoot, "*.xml")[0];
                    XDocument planted = XDocument.Load(plantFile);
                    XElement masterKey = planted.Descendants().First(element => element.Name.LocalName == "masterKey");
                    masterKey.Attribute(KeyRingXml.RequiresEncryption)!.Remove();
                    masterKey.AddAfterSelf(copied);
                    planted.Save(Path.Combine(Ring(root), Path.GetFileName(plantFile)));
                    int keysRead = Repository(root).GetAllElements().Count(element => element.Name.LocalName == "key");
                    string result;
                    try
                    {
                        result = Unprotect(Sealed(root), attackerValue);
                    }
                    catch (Exception refused)
                    {
                        result = "refused: " + refused.GetType().Name;
                    }
                    return new InsidePlantOutcome(keysRead, result);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<InsidePlantOutcome>((because, outcome) =>
            {
                because.ItsTrue($"only the real key is read ({outcome.KeysRead})", outcome.KeysRead == 1);
                because.ItsTrue($"the attacker's value isn't accepted ({outcome.Result})", outcome.Result != Payload);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseEachShapeASealedKeyMustNotHave()
    {
        When.A<string>("takes a real sealed key and changes it one way at a time, each caught by one clause of IsSealed",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    Protect(Sealed(root));
                    XElement real = XDocument.Load(Directory.GetFiles(Ring(root), "*.xml")[0]).Root!;
                    Dictionary<string, bool> sealedAfter = new Dictionary<string, bool>();
                    sealedAfter["unchanged"] = KeyRingXml.IsSealed(new XElement(real));
                    // A master key nested where the algorithm allowlist doesn't look: only the masterKey clause sees it.
                    sealedAfter["master key inside an algorithm element"] = KeyRingXml.IsSealed(Changed(real, inner => inner.Element("encryption")!.Add(new XElement("masterKey", new XElement("value", "AAAA")))));
                    // An unknown element beside the algorithms and the secret: only onlyAlgorithmsBeside sees it.
                    sealedAfter["an unknown element beside the algorithms"] = KeyRingXml.IsSealed(Changed(real, inner => inner.Add(new XElement("note"))));
                    // A secret still marked for encryption under another name: only the requiresEncryption clause sees it.
                    sealedAfter["an element still marked for encryption"] = KeyRingXml.IsSealed(Changed(real, inner => inner.Element("validation")!.Add(new XAttribute(KeyRingXml.RequiresEncryption, "true"))));
                    return sealedAfter;
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<Dictionary<string, bool>>((because, sealedAfter) =>
            {
                because.ItsTrue("the key as written is sealed", sealedAfter["unchanged"]);
                foreach (KeyValuePair<string, bool> change in sealedAfter.Where(entry => entry.Key != "unchanged"))
                {
                    because.ItsTrue($"{change.Key}: not sealed", !change.Value);
                }
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void SealAndOpenOnlyMasterKeys()
    {
        When.A<string>("asks the encryptor to seal something other than a master key, and the decryptor to open one sealed directly",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    using ServiceProvider provider = Sealed(root).BuildServiceProvider();
                    AccountKeyRingSeal seal = provider.GetRequiredService<AccountKeyRingSeal>();
                    AtRestXmlEncryptor encryptor = new AtRestXmlEncryptor(seal);
                    AtRestXmlDecryptor decryptor = new AtRestXmlDecryptor(provider);
                    bool noPublicConstructor = typeof(AtRestXmlEncryptor).GetConstructors().Length == 0;
                    bool encryptRefused = Throws<ArgumentException>(() => encryptor.Encrypt(new XElement("chosenKey", new XElement("value", "AAAA"))));
                    bool namespacedRefused = Throws<ArgumentException>(() => encryptor.Encrypt(new XElement(KeyRingXml.Namespace + "masterKey", new XElement("value", "AAAA"))));
                    XElement masterKey = new XElement("masterKey", new XElement("value", "AAAA"));
                    bool roundTrips = XNode.DeepEquals(decryptor.Decrypt(encryptor.Encrypt(masterKey).EncryptedElement), masterKey);
                    byte[] chosen = System.Text.Encoding.UTF8.GetBytes("<chosenKey><value>AAAA</value></chosenKey>");
                    byte[] sealedValue = seal.Seal(chosen);
                    // The seal itself opens the value, so a refusal below can only come from the decryptor's master-key guard.
                    bool sealOpens = seal.Open(sealedValue).Length == chosen.Length;
                    XElement sealedChosen = new XElement(AtRestXmlEncryptor.ElementName, new XAttribute("version", "1"), Convert.ToBase64String(sealedValue));
                    string decryptRefusal = string.Empty;
                    try
                    {
                        decryptor.Decrypt(sealedChosen);
                    }
                    catch (CryptographicException refused)
                    {
                        decryptRefusal = refused.Message;
                    }
                    string unsealedRoot = Path.Combine(root, "unsealed");
                    Protect(Unsealed(unsealedRoot));
                    XElement unsealed = XDocument.Load(Directory.GetFiles(unsealedRoot, "*.xml")[0]).Root!;
                    bool plainBefore = KeyRingXml.IsPlainUnsealed(unsealed);
                    unsealed.Descendants().First(element => element.Name.LocalName == "masterKey").Name = KeyRingXml.Namespace + "masterKey";
                    bool namespacedNotPlain = !KeyRingXml.IsPlainUnsealed(unsealed);
                    return new MasterKeyOnlyOutcome(noPublicConstructor, encryptRefused, namespacedRefused, roundTrips, sealOpens, decryptRefusal, plainBefore && namespacedNotPlain);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<MasterKeyOnlyOutcome>((because, outcome) =>
            {
                because.ItsTrue("the encryptor has no public constructor, so holding the seal isn't enough to seal", outcome.NoPublicConstructor);
                because.ItsTrue("the encryptor refuses to seal anything but a master key", outcome.EncryptRefused);
                because.ItsTrue("including a masterKey in a namespace", outcome.NamespacedRefused);
                because.ItsTrue("a master key still seals and opens", outcome.MasterKeyRoundTrips);
                because.ItsTrue("the seal opens the directly sealed value", outcome.SealOpens);
                because.ItsTrue($"so the decryptor's refusal is its master-key guard ({outcome.DecryptRefusal})", outcome.DecryptRefusal.Contains("not a master key", StringComparison.Ordinal));
                because.ItsTrue("an unsealed key is plain only while its masterKey has no namespace", outcome.NamespacedMasterKeyNotPlain);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static XElement Changed(XElement key, Action<XElement> change)
    {
        XElement copy = new XElement(key);
        change(copy.Element("descriptor")!.Element("descriptor")!);
        return copy;
    }

    private static SealedOnlyXmlRepository Repository(string root)
    {
        return new SealedOnlyXmlRepository(new Microsoft.AspNetCore.DataProtection.Repositories.FileSystemXmlRepository(new DirectoryInfo(Ring(root)), Microsoft.Extensions.Logging.Abstractions.NullLoggerFactory.Instance));
    }

    [UnitTest]
    public void FailClosed()
    {
        When.A<string>("starts with the sealing key gone, emptied, swapped or a key altered, and with bad options",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string tamperedRoot = Path.Combine(root, "tampered");
                    Protect(Sealed(tamperedRoot));
                    string keyFile = Directory.GetFiles(Ring(tamperedRoot), "*.xml")[0];
                    XDocument key = XDocument.Load(keyFile);
                    XElement sealedSecret = key.Descendants(AtRestXmlEncryptor.ElementName).First();
                    byte[] bytes = Convert.FromBase64String(sealedSecret.Value);
                    bytes[bytes.Length - 1] ^= 0x01;
                    sealedSecret.Value = Convert.ToBase64String(bytes);
                    key.Save(keyFile);
                    bool tamperedRefused = RefusedWithoutWriting(tamperedRoot);

                    string lostRoot = Path.Combine(root, "lost");
                    Protect(Sealed(lostRoot));
                    Directory.Delete(Seal(lostRoot), true);
                    bool lostKeyRefused = Throws<InvalidOperationException>(() => Sealed(lostRoot));
                    bool ringUntouched = Directory.GetFiles(Ring(lostRoot), "*.xml").Length == 1 && !Directory.Exists(Seal(lostRoot));

                    string emptiedRoot = Path.Combine(root, "emptied");
                    Protect(Sealed(emptiedRoot));
                    foreach (string sealFile in SealKeyFiles(emptiedRoot))
                    {
                        File.Delete(sealFile);
                    }
                    bool emptiedRefused = RefusedWithoutWriting(emptiedRoot) && SealKeyFiles(emptiedRoot).Count == 0;

                    string swappedRoot = Path.Combine(root, "swapped");
                    Protect(Sealed(swappedRoot));
                    string otherRoot = Path.Combine(root, "other");
                    Protect(Sealed(otherRoot));
                    string swappedKey = SealKeyFiles(swappedRoot)[0];
                    File.Copy(Path.Combine(Seal(otherRoot), Path.GetFileName(swappedKey)), swappedKey, true);
                    bool swappedRefused = RefusedWithoutWriting(swappedRoot);

                    List<string> refused = new List<string>();
                    Refuses(refused, "a relative ring directory", new AccountKeyRingOptions { Directory = "keys", SealKeyDirectory = Seal(root), ApplicationName = ApplicationName });
                    Refuses(refused, "a relative sealing-key directory", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = "seal", ApplicationName = ApplicationName });
                    Refuses(refused, "no application name", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Seal(root), ApplicationName = " " });
                    Refuses(refused, "the sealing key in the ring's own directory", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Ring(root), ApplicationName = ApplicationName });
                    Refuses(refused, "the same directory with a trailing separator", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Ring(root) + Path.DirectorySeparatorChar, ApplicationName = ApplicationName });
                    Refuses(refused, "the sealing key inside the ring", new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Path.Combine(Ring(root), "seal"), ApplicationName = ApplicationName });
                    Refuses(refused, "the ring inside the sealing key's directory", new AccountKeyRingOptions { Directory = Path.Combine(Seal(root), "ring"), SealKeyDirectory = Seal(root), ApplicationName = ApplicationName });
                    return new FailClosedOutcome(tamperedRefused, lostKeyRefused, ringUntouched, emptiedRefused, swappedRefused, refused);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<FailClosedOutcome>((because, outcome) =>
            {
                because.ItsTrue("a key altered on disk stops the host at start, and no new key is minted", outcome.TamperedRefused);
                because.ItsTrue("a sealed ring whose sealing-key directory is gone refuses to start", outcome.LostKeyRefused);
                because.ItsTrue("and nothing new is written: no new key, no new sealing key", outcome.RingUntouched);
                because.ItsTrue("a sealing-key directory that's there but empty refuses to start, and makes no new sealing key", outcome.EmptiedRefused);
                because.ItsTrue("a different, valid sealing key refuses to start, and no new key is minted", outcome.SwappedRefused);
                foreach (string reason in new[] { "a relative ring directory", "a relative sealing-key directory", "no application name", "the sealing key in the ring's own directory",
                    "the same directory with a trailing separator", "the sealing key inside the ring", "the ring inside the sealing key's directory" })
                {
                    because.ItsTrue($"it refuses {reason}", outcome.Refused.Contains(reason));
                }
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void AgreeOnOneSealingKeyWhenHostsStartTogether()
    {
        When.A<string>("starts six hosts at once on a fresh volume, each protecting a value, then starts a seventh",
            () => NewRoot(),
            (root) =>
            {
                try
                {
                    string[] values = new string[6];
                    Parallel.For(0, values.Length, index => values[index] = Protect(Sealed(root)));
                    ServiceCollection later = Sealed(root);
                    int opened = values.Count(value => Unprotect(later, value) == Payload);
                    return new TogetherOutcome(SealKeyFiles(root).Count, opened, values.Length);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<TogetherOutcome>((because, outcome) =>
            {
                because.ItsTrue($"one sealing key is made ({outcome.SealKeys})", outcome.SealKeys == 1);
                because.ItsTrue($"and a later host opens every value they protected ({outcome.Opened} of {outcome.Started})", outcome.Opened == outcome.Started);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static bool RefusedWithoutWriting(string root)
    {
        int before = Directory.GetFiles(Ring(root), "*.xml").Length;
        return Throws<InvalidOperationException>(() => Sealed(root)) && Directory.GetFiles(Ring(root), "*.xml").Length == before;
    }

    private static List<string> SealKeyFiles(string root)
    {
        return Directory.GetFiles(Seal(root)).Where(file => !Path.GetFileName(file).StartsWith('.')).ToList();
    }

    private static ServiceCollection Sealed(string root, bool migrate = false)
    {
        ServiceCollection services = new ServiceCollection();
        services.AddAccountKeyRing(new AccountKeyRingOptions { Directory = Ring(root), SealKeyDirectory = Seal(root), ApplicationName = ApplicationName, MigrateUnsealedKeys = migrate });
        return services;
    }

    private static ServiceCollection Unsealed(string ringDirectory)
    {
        ServiceCollection services = new ServiceCollection();
        services.AddDataProtection().SetApplicationName(ApplicationName).PersistKeysToFileSystem(new DirectoryInfo(ringDirectory));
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

    private sealed record InsidePlantOutcome(int KeysRead, string Result);

    private sealed record MasterKeyOnlyOutcome(bool NoPublicConstructor, bool EncryptRefused, bool NamespacedRefused, bool MasterKeyRoundTrips, bool SealOpens, string DecryptRefusal, bool NamespacedMasterKeyNotPlain);

    private sealed record RestartOutcome(string AfterRestart, int KeyFiles, bool SecretSealed, bool NoPlainKey, bool SealKeyApart);

    private sealed record MigrationOutcome(bool RefusedWithoutFlag, string AfterMigration, bool ResealedOnDisk, string AfterFlagRemoved);

    private sealed record PlantOutcome(int KeysRead, bool RevocationKept, bool StartRefused);

    private sealed record FailClosedOutcome(bool TamperedRefused, bool LostKeyRefused, bool RingUntouched, bool EmptiedRefused, bool SwappedRefused, List<string> Refused);

    private sealed record TogetherOutcome(int SealKeys, int Opened, int Started);

    private sealed record CraftOutcome(int KeysRead, bool StartRefused, bool Forged);

    private sealed record UpgradeOutcome(bool Rewritten, bool StillSealed, string AfterUpgrade, int KeyFiles);
}
