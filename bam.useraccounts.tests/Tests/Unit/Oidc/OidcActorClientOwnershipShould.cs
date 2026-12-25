using Bam.Protocol.Data;
using Bam.Protocol.Data.Common;
using Bam.Protocol.Data.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC actor client ownership should")]
public class OidcActorClientOwnershipShould : UnitTestMenuContainer
{
    [UnitTest]
    public void RefuseAnActorClientWhoseIdAPersonHoldsOrCannotBeChecked()
    {
        When.A<OidcTokenKit>("authenticates the actor client with no person check, with one that finds a person, and with one that throws (bam.useraccounts#158)", () => new OidcTokenKit(), (kit) =>
        {
            ClientCheck notChecked = Authenticate(kit, null);
            ClientCheck free = Authenticate(kit, new FixedPeople(held: false));
            ClientCheck held = Authenticate(kit, new FixedPeople(held: true));
            ClientCheck failing = Authenticate(kit, new FixedPeople(held: false, throws: true));
            return new OwnershipOutcome(notChecked, free, held, failing);
        })
        .TheTest
        .ShouldPass<OwnershipOutcome>((because, outcome) =>
        {
            because.ItsTrue("with no person check the actor client authenticates", outcome.Unchecked.Client is not null);
            because.ItsTrue("and with one that finds nobody", outcome.Free.Client is not null);
            because.ItsTrue($"one that finds a person refuses it as invalid_client ({outcome.Held.Failure?.Error})", outcome.Held.Client is null && outcome.Held.Failure?.Error == TokenErrors.InvalidClient);
            because.ItsTrue($"and so does one that can't answer ({outcome.Failing.Failure?.Error})", outcome.Failing.Client is null && outcome.Failing.Failure?.Error == TokenErrors.InvalidClient);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CountAPasskeyOrAPersonProfileButNotAnAgentProfile()
    {
        When.A<string>("asks about handles held by a passkey only, a person profile only, an agent profile only, and nobody (bam.useraccounts#158)", () => "people", (_) =>
        {
            IPasskeyCredentialRepository credentials = Substitute.For<IPasskeyCredentialRepository>();
            credentials.FindByHandle(Arg.Any<string>()).Returns(new List<PasskeyCredentialData>());
            credentials.FindByHandle("passkey-only").Returns(new List<PasskeyCredentialData> { new PasskeyCredentialData() });
            IProfileRepository profiles = Substitute.For<IProfileRepository>();
            profiles.FindPersonByHandle("profile-only").Returns(new PersonData());
            profiles.FindAgentByHandle("agent-only").Returns(new AgentData());
            AccountPersonHandles people = new AccountPersonHandles(profiles, credentials);
            AccountPersonHandles none = new AccountPersonHandles(null, null);
            return new HandlesOutcome(people.HeldByAPerson("passkey-only"), people.HeldByAPerson("profile-only"), people.HeldByAPerson("agent-only"), people.HeldByAPerson("nobody"), none.HeldByAPerson("passkey-only"));
        })
        .TheTest
        .ShouldPass<HandlesOutcome>((because, outcome) =>
        {
            because.ItsTrue("a passkey means a person holds the handle", outcome.Passkey);
            because.ItsTrue("so does a person profile, which can outlive the last passkey", outcome.Profile);
            because.ItsTrue("an agent profile doesn't: an actor client may be an agent", !outcome.Agent);
            because.ItsTrue("nobody holds a free handle", !outcome.Nobody);
            because.ItsTrue("with neither store, nothing is held", !outcome.NoStores);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static ClientCheck Authenticate(OidcTokenKit kit, IPersonHandles? people)
    {
        ClientAuthentication authentication = new ClientAuthentication(kit.ClientStore, kit.KeySetResolver, new KitNonceStore(), kit.Options, kit.Clock, people);
        TokenRequest request = new TokenRequest
        {
            GrantType = "authorization_code",
            ClientId = OidcTokenKit.ActorHandle,
            ClientAssertionType = TokenRequest.JwtBearerAssertionType,
            ClientAssertion = kit.Assertion(kit.ActorKey),
        };
        return authentication.AuthenticateAsync(request).GetAwaiter().GetResult();
    }

    private sealed record OwnershipOutcome(ClientCheck Unchecked, ClientCheck Free, ClientCheck Held, ClientCheck Failing);

    private sealed record HandlesOutcome(bool Passkey, bool Profile, bool Agent, bool Nobody, bool NoStores);

    private sealed class FixedPeople : IPersonHandles
    {
        private readonly bool _held;
        private readonly bool _throws;

        public FixedPeople(bool held, bool throws = false)
        {
            _held = held;
            _throws = throws;
        }

        public bool HeldByAPerson(string handle) => _throws ? throw new InvalidOperationException("profiles unavailable") : _held;
    }
}
