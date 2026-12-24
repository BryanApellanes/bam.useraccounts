using System.Net;
using Bam.Data;
using Bam.Data.SQLite;
using Bam.DependencyInjection;
using Bam.Protocol;
using Bam.Protocol.AspNetCore;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.UserAccounts.Web.Tests.TestClasses;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>
/// <see cref="PasskeyAccountStore"/> (bam.useraccounts#44): the persistent accounts registry hosts pass to
/// <c>AddPasskeyAccounts</c>, run here over real actor stores and a SQLite account database.
/// </summary>
[UnitTestMenu("PasskeyAccountStore Should", Selector = "pkas")]
public class PasskeyAccountStoreShould : UnitTestMenuContainer
{
    private const string ServerName = "accounts-test";

    public PasskeyAccountStoreShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void KeepAnAccountAbleToSignInAcrossARestart()
    {
        When.A<string>("signs a person up on a host over the store, stops it, then signs in on a new host over the same root and database",
            () => Path.Combine(Path.GetTempPath(), "pkas-" + Guid.NewGuid().ToString("N")),
            (root) =>
            {
                try
                {
                    SyntheticAuthenticator authenticator = new SyntheticAuthenticator();
                    AccountReply signedUp;
                    using (AccountHost first = new AccountHost(store: Store(root)))
                    {
                        signedUp = first.SignUp("alice", "Alice Example", authenticator);
                    }

                    AccountReply signedIn;
                    AccountReply stranger;
                    bool resolvesLog;
                    ServiceRegistry restarted = Store(root);
                    resolvesLog = restarted.Get<IRegistrationNotifier>() is RegistrationLog;
                    using (AccountHost second = new AccountHost(store: restarted))
                    {
                        signedIn = second.SignIn(authenticator, "alice");
                        stranger = second.SignIn(new SyntheticAuthenticator(), "alice");
                    }
                    return new RestartOutcome(signedUp, signedIn, stranger, resolvesLog);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<RestartOutcome>((because, outcome) =>
            {
                because.ItsTrue($"sign-up over the store completes ({outcome.SignedUp.Status}: {outcome.SignedUp.Body})",
                    outcome.SignedUp.Status == HttpStatusCode.OK && outcome.SignedUp.SessionCookie is not null);
                because.ItsTrue($"after a restart on the same root and database, the same passkey signs in ({outcome.SignedIn.Status}: {outcome.SignedIn.Body})",
                    outcome.SignedIn.Status == HttpStatusCode.OK && outcome.SignedIn.SessionCookie is not null);
                because.ItsTrue($"a passkey that was never registered still can't ({outcome.Stranger.Status})", outcome.Stranger.Status != HttpStatusCode.OK && outcome.Stranger.SessionCookie is null);
                because.ItsTrue("with no notifier given, registrations go to the RegistrationLog", outcome.DefaultNotifierIsLog);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseOptionsThatWouldNotPersist()
    {
        When.A<string>("creates the store with each required option missing in turn",
            () => Path.Combine(Path.GetTempPath(), "pkas-" + Guid.NewGuid().ToString("N")),
            (root) =>
            {
                try
                {
                    IDatabase database = Database(root);
                    List<string> refused = new List<string>();
                    Refuses(refused, "no actor stores", new PasskeyAccountStoreOptions { AccountDatabase = database });
                    Refuses(refused, "no database", new PasskeyAccountStoreOptions { ActorStores = ActorStores(root) });
                    Refuses(refused, "in-memory actor stores", new PasskeyAccountStoreOptions
                    {
                        ActorStores = new ServiceRegistry().AddInMemoryActorStores(new ActorAuthenticationOptions { Enabled = false }),
                        AccountDatabase = database,
                    });
                    Refuses(refused, "actor stores that admit confirmed actors", new PasskeyAccountStoreOptions
                    {
                        ActorStores = ActorStores(Path.Combine(root, "admitting"), admitConfirmedActors: true),
                        AccountDatabase = database,
                    });
                    Refuses(refused, "a server name other than the stores' issuer", new PasskeyAccountStoreOptions { ActorStores = ActorStores(root), AccountDatabase = database, ServerName = "accounts-other" });
                    Refuses(refused, "a server name differing only by whitespace", new PasskeyAccountStoreOptions { ActorStores = ActorStores(root), AccountDatabase = database, ServerName = " " + ServerName });
                    ServiceRegistry used = PasskeyAccountStore.Create(new PasskeyAccountStoreOptions { ActorStores = ActorStores(root), AccountDatabase = database });
                    string issuerName = used.Get<IServerIdentity>().ServerName;
                    Refuses(refused, "a registry already used for accounts", new PasskeyAccountStoreOptions { ActorStores = used, AccountDatabase = database });
                    bool nullRefused;
                    try
                    {
                        PasskeyAccountStore.Create(null!);
                        nullRefused = false;
                    }
                    catch (ArgumentNullException)
                    {
                        nullRefused = true;
                    }
                    return new RefusalOutcome(refused, nullRefused, issuerName);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<RefusalOutcome>((because, outcome) =>
            {
                foreach (string reason in new[] { "no actor stores", "no database", "in-memory actor stores", "actor stores that admit confirmed actors",
                    "a server name other than the stores' issuer", "a server name differing only by whitespace", "a registry already used for accounts" })
                {
                    because.ItsTrue($"it refuses {reason}", outcome.Refused.Contains(reason));
                }
                because.ItsTrue("and null options", outcome.NullRefused);
                because.ItsTrue($"with no server name given, the server is named for the stores' issuer ({outcome.IssuerName})", outcome.IssuerName == ServerName);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void RefuseARegistryClaimedForActorAuthentication()
    {
        When.A<string>("creates the store over a registry the actor-authentication bridge has claimed, then bridges a store it created",
            () => Path.Combine(Path.GetTempPath(), "pkas-" + Guid.NewGuid().ToString("N")),
            (root) =>
            {
                try
                {
                    IDatabase database = Database(root);
                    ServiceRegistry bridged = ActorStores(Path.Combine(root, "bridged"));
                    ActorStoresClaim.Claim(bridged, ActorStoresUse.ActorAuthentication);
                    IAccountConfirmation before = bridged.Get<IAccountConfirmation>();
                    bool createRefused;
                    try
                    {
                        PasskeyAccountStore.Create(new PasskeyAccountStoreOptions { ActorStores = bridged, AccountDatabase = database });
                        createRefused = false;
                    }
                    catch (ArgumentException)
                    {
                        createRefused = true;
                    }
                    bool bridgedUntouched = !bridged.Contains<IUserAccountService>()
                        && bridged.Get<IAccountConfirmation>().GetType() == before.GetType()
                        && ActorStoresClaim.ClaimedUse(bridged) == ActorStoresUse.ActorAuthentication;

                    ServiceRegistry accounts = PasskeyAccountStore.Create(new PasskeyAccountStoreOptions { ActorStores = ActorStores(Path.Combine(root, "accounts")), AccountDatabase = database });
                    ActorStoresUse? accountsUse = ActorStoresClaim.ClaimedUse(accounts);
                    bool bridgeRefused;
                    try
                    {
                        ActorStoresClaim.Claim(accounts, ActorStoresUse.ActorAuthentication);
                        bridgeRefused = false;
                    }
                    catch (InvalidOperationException)
                    {
                        bridgeRefused = true;
                    }
                    bool reclaimAllowed;
                    try
                    {
                        ActorStoresClaim.Claim(bridged, ActorStoresUse.ActorAuthentication);
                        reclaimAllowed = true;
                    }
                    catch (InvalidOperationException)
                    {
                        reclaimAllowed = false;
                    }
                    return new ClaimOutcome(createRefused, bridgedUntouched, accountsUse, bridgeRefused, reclaimAllowed, ActorStoresClaim.ClaimedUse(ActorStores(Path.Combine(root, "fresh"))));
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<ClaimOutcome>((because, outcome) =>
            {
                because.ItsTrue("Create refuses a registry claimed for actor authentication, though its admission is off", outcome.CreateRefused);
                because.ItsTrue("and leaves that registry as it was", outcome.BridgedUntouched);
                because.ItsTrue($"Create claims the registry it returns for passkey accounts ({outcome.AccountsUse})", outcome.AccountsUse == ActorStoresUse.PasskeyAccounts);
                because.ItsTrue("so claiming it for actor authentication afterwards is refused", outcome.BridgeRefused);
                because.ItsTrue("claiming a registry again for the same use is allowed", outcome.ReclaimAllowed);
                because.ItsTrue($"a fresh registry is unclaimed ({outcome.FreshUse})", outcome.FreshUse is null);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    [UnitTest]
    public void ConfirmOnTheRegistrysClock()
    {
        When.A<string>("builds the store with a clock a day ahead bound in it, starts a host, and reads the challenge its account confirmation issues",
            () => Path.Combine(Path.GetTempPath(), "pkas-" + Guid.NewGuid().ToString("N")),
            (root) =>
            {
                try
                {
                    ManualClock clock = new ManualClock();
                    clock.Advance(TimeSpan.FromDays(1));
                    ServiceRegistry store = Store(root);
                    store.For<TimeProvider>().UseSingleton(clock);
                    using AccountHost host = new AccountHost(store: store);
                    IAccountConfirmation confirmation = host.Registry.Get<IAccountConfirmation>();
                    DateTime issuedAt = clock.GetUtcNow().UtcDateTime;
                    ConfirmationChallenge challenge = confirmation.CreateChallenge("dana");
                    TimeSpan lifetime = host.Registry.Get<PasskeyOptions>().ChallengeLifetime;
                    return new StoreClockOutcome(confirmation is PasskeyAccountConfirmation, challenge.ExpiresUtc == issuedAt.Add(lifetime), challenge.ExpiresUtc);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<StoreClockOutcome>((because, outcome) =>
            {
                because.ItsTrue("the store binds the passkey confirmation", outcome.IsPasskey);
                because.ItsTrue($"which stamps its challenge from the registry's clock, not the system's ({outcome.Expires:o})", outcome.StampedFromClock);
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private static ServiceRegistry Store(string root)
    {
        return PasskeyAccountStore.Create(new PasskeyAccountStoreOptions
        {
            ActorStores = ActorStores(root),
            AccountDatabase = Database(root),
            ServerName = ServerName,
            ProductName = "accounts test",
        });
    }

    private static ServiceRegistry ActorStores(string root, bool admitConfirmedActors = false)
    {
        return new ServiceRegistry().AddPersistentActorStores(
            new ActorStoreOptions { DataRoot = Path.Combine(root, "accounts"), ServerName = ServerName, AdmitConfirmedActors = admitConfirmedActors },
            new ActorAuthenticationOptions { Enabled = false });
    }

    private static IDatabase Database(string root)
    {
        string directory = Path.Combine(root, "db");
        Directory.CreateDirectory(directory);
        return new SQLiteDatabase(directory, "accounts");
    }

    private static void Refuses(List<string> refused, string reason, PasskeyAccountStoreOptions options)
    {
        try
        {
            PasskeyAccountStore.Create(options);
        }
        catch (ArgumentException)
        {
            refused.Add(reason);
        }
    }

    private static void TryRemove(string root)
    {
        try
        {
            System.Data.SQLite.SQLiteConnection.ClearAllPools();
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

    private sealed record StoreClockOutcome(bool IsPasskey, bool StampedFromClock, DateTime Expires);

    private sealed record RestartOutcome(AccountReply SignedUp, AccountReply SignedIn, AccountReply Stranger, bool DefaultNotifierIsLog);

    private sealed record ClaimOutcome(bool CreateRefused, bool BridgedUntouched, ActorStoresUse? AccountsUse, bool BridgeRefused, bool ReclaimAllowed, ActorStoresUse? FreshUse);

    private sealed record RefusalOutcome(List<string> Refused, bool NullRefused, string IssuerName);
}
