using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Web;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("PasskeySummary Should", Selector = "pksum")]
public class PasskeySummaryShould : UnitTestMenuContainer
{
    public PasskeySummaryShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void SendWhetherEachPasskeyIsBackedUp()
    {
        When.A<PasskeySummaryShould>("summarizes a synced passkey and a single-device one, and writes the synced one to the wire (bam.useraccounts#88)",
            () => this,
            _ =>
            {
                PasskeySummary synced = PasskeySummary.Of(new PasskeyCredentialData { PersonHandle = "alice", CredentialId = "c1", BackupEligible = true, BackedUp = true }, null);
                PasskeySummary single = PasskeySummary.Of(new PasskeyCredentialData { PersonHandle = "alice", CredentialId = "c2", BackupEligible = false, BackedUp = false }, null);
                return new BackedUpOutcome(synced.BackedUp, single.BackedUp, PasskeyJson.Serialize(synced), PasskeyJson.Serialize(single));
            })
            .TheTest
            .ShouldPass<BackedUpOutcome>((because, outcome) =>
            {
                because.ItsTrue("a passkey the authenticator flagged as backed up is summarized as backed up", outcome.Synced);
                because.ItsTrue("one it didn't is not", !outcome.Single);
                because.ItsTrue($"the wire names it backedUp ({outcome.Json})", outcome.Json.Contains("\"backedUp\":true"));
                because.ItsTrue($"and writes false too, so a client can tell it from absent ({outcome.SingleJson})", outcome.SingleJson.Contains("\"backedUp\":false"));
            })
            .SoBeHappy()
            .UnlessItFailed();
    }

    private sealed record BackedUpOutcome(bool Synced, bool Single, string Json, string SingleJson);
}
