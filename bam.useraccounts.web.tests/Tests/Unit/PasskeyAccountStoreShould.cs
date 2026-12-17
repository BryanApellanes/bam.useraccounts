using System.Net;
using Bam.Data;
using Bam.Data.SQLite;
using Bam.DependencyInjection;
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
                    ServiceRegistry actorStores = ActorStores(root);
                    IDatabase database = Database(root);
                    List<string> refused = new List<string>();
                    Refuses(refused, "no actor stores", new PasskeyAccountStoreOptions { AccountDatabase = database, ServerName = ServerName });
                    Refuses(refused, "no database", new PasskeyAccountStoreOptions { ActorStores = actorStores, ServerName = ServerName });
                    Refuses(refused, "a blank server name", new PasskeyAccountStoreOptions { ActorStores = actorStores, AccountDatabase = database, ServerName = " " });
                    Refuses(refused, "in-memory actor stores", new PasskeyAccountStoreOptions { ActorStores = new ServiceRegistry(), AccountDatabase = database, ServerName = ServerName });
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
                    return new RefusalOutcome(refused, nullRefused);
                }
                finally
                {
                    TryRemove(root);
                }
            })
            .TheTest
            .ShouldPass<RefusalOutcome>((because, outcome) =>
            {
                foreach (string reason in new[] { "no actor stores", "no database", "a blank server name", "in-memory actor stores" })
                {
                    because.ItsTrue($"it refuses {reason}", outcome.Refused.Contains(reason));
                }
                because.ItsTrue("and null options", outcome.NullRefused);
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

    private static ServiceRegistry ActorStores(string root)
    {
        return new ServiceRegistry().AddPersistentActorStores(
            new ActorStoreOptions { DataRoot = Path.Combine(root, "accounts"), ServerName = ServerName, AdmitConfirmedActors = false },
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

    private sealed record RestartOutcome(AccountReply SignedUp, AccountReply SignedIn, AccountReply Stranger, bool DefaultNotifierIsLog);

    private sealed record RefusalOutcome(List<string> Refused, bool NullRefused);
}
