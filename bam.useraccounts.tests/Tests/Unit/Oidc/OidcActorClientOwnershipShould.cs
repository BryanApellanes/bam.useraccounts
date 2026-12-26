using System.Security.Cryptography;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Common;
using Bam.Protocol.Data.Profile;
using Bam.Protocol.Profile;
using Bam.Test;
using Bam.UserAccounts.Oidc;
using Bam.UserAccounts.Passkeys;
using NSubstitute;

namespace Bam.UserAccounts.Tests.Unit.Oidc;

[UnitTestMenu("OIDC actor client ownership should")]
public class OidcActorClientOwnershipShould : UnitTestMenuContainer
{
    [UnitTest]
    public void RefuseAnActorClientWhoseKeyIsAPersonsOrCannotBeChecked()
    {
        When.A<OidcTokenKit>("authenticates the actor client with no person check, one that finds nobody, one that finds the person holds the key, and one that throws (bam.useraccounts#158)", () => new OidcTokenKit(), (kit) =>
        {
            ClientCheck notChecked = Authenticate(kit, null);
            ClientCheck free = Authenticate(kit, new FixedPeople(held: false));
            ClientCheck held = Authenticate(kit, new FixedPeople(held: true));
            ClientCheck failing = Authenticate(kit, new FixedPeople(held: false, throws: true));
            FixedPeople asked = new FixedPeople(held: false);
            Authenticate(kit, asked);
            return new OwnershipOutcome(notChecked, free, held, failing, asked.Fingerprints.ToList(), Fingerprint(kit.ActorKey.ExportSubjectPublicKeyInfoPem()));
        })
        .TheTest
        .ShouldPass<OwnershipOutcome>((because, outcome) =>
        {
            because.ItsTrue("with no person check the actor client authenticates", outcome.NotChecked.Client is not null);
            because.ItsTrue("and with one that finds nobody", outcome.Free.Client is not null);
            because.ItsTrue($"one that finds the key is a person's refuses it as invalid_client ({outcome.Held.Failure?.Error})", outcome.Held.Client is null && outcome.Held.Failure?.Error == TokenErrors.InvalidClient);
            because.ItsTrue($"and so does one that can't answer ({outcome.Failing.Failure?.Error})", outcome.Failing.Client is null && outcome.Failing.Failure?.Error == TokenErrors.InvalidClient);
            because.ItsTrue($"it's asked about the key the client's key set holds ({string.Join(",", outcome.AskedFingerprints)})", outcome.AskedFingerprints.Count > 0 && outcome.AskedFingerprints.All(each => each == outcome.ActorFingerprint));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void AskAboutAMixedCaseClientIdAsItIsAndAsSignUpWritesIt()
    {
        When.A<string>("authenticates actor client BamBot against a person check that only knows the exact id, then one that only knows the lowercased id (#181 round 2, nit 1)", () => "BamBot", (clientId) =>
        {
            using ECDsa key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            OidcTokenKit kit = new OidcTokenKit();
            OidcClientRecord client = new OidcClientRecord { ClientId = clientId, Name = clientId, RedirectUris = new[] { OidcAuthorizationShould.Redirect }, TokenEndpointAuthMethod = OidcClientRecord.ActorClient };
            ClientCheck exact = AuthenticateAs(kit, client, key, new HandlePeople(clientId));
            ClientCheck lowered = AuthenticateAs(kit, client, key, new HandlePeople(clientId.ToLowerInvariant()));
            ClientCheck nobody = AuthenticateAs(kit, client, key, new HandlePeople("someone-else"));
            return new CaseOutcome(exact, lowered, nobody);
        })
        .TheTest
        .ShouldPass<CaseOutcome>((because, outcome) =>
        {
            because.ItsTrue("a person holding the exact id is found", outcome.Exact.Client is null);
            because.ItsTrue("so is one holding the lowercased id", outcome.Lowered.Client is null);
            because.ItsTrue("and with nobody holding it, the client authenticates", outcome.Nobody.Client is not null);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void CountAPersonsKeyOnlyWhenTheAccountSideHoldsTheSameKey()
    {
        When.A<string>("asks about handles held by a passkey, a person profile, an agent profile and nobody, with the account side's key matching, different, missing, or not askable (#158, #181 round 2)", () => "people", (_) =>
        {
            using ECDsa actor = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            using ECDsa other = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            string actorPem = actor.ExportSubjectPublicKeyInfoPem();
            string kfp = Fingerprint(actorPem);
            IPasskeyCredentialRepository credentials = Substitute.For<IPasskeyCredentialRepository>();
            credentials.FindByHandle(Arg.Any<string>()).Returns(new List<PasskeyCredentialData>());
            credentials.FindByHandle("passkey-only").Returns(new List<PasskeyCredentialData> { new PasskeyCredentialData() });
            credentials.FindByHandle("other-key").Returns(new List<PasskeyCredentialData> { new PasskeyCredentialData() });
            credentials.FindByHandle("no-key-set").Returns(new List<PasskeyCredentialData> { new PasskeyCredentialData() });
            IProfileRepository profiles = Substitute.For<IProfileRepository>();
            profiles.FindPersonByHandle("profile-only").Returns(new PersonData());
            profiles.FindAgentByHandle("agent-only").Returns(new AgentData());
            IPublicKeySetResolver accountKeys = Substitute.For<IPublicKeySetResolver>();
            foreach (string handle in new[] { "passkey-only", "profile-only", "agent-only" })
            {
                accountKeys.ResolveByHandle(handle).Returns(new PublicKeySetData { KeySetHandle = handle, PublicEccKey = actorPem, PublicRsaKey = string.Empty });
            }
            accountKeys.ResolveByHandle("other-key").Returns(new PublicKeySetData { KeySetHandle = "other-key", PublicEccKey = other.ExportSubjectPublicKeyInfoPem(), PublicRsaKey = string.Empty });
            AccountPersonHandles people = new AccountPersonHandles(profiles, credentials, accountKeys);
            AccountPersonHandles unaskable = new AccountPersonHandles(profiles, credentials, null);
            AccountPersonHandles none = new AccountPersonHandles(null, null, accountKeys);
            return new HandlesOutcome(people.HoldsTheKey("passkey-only", kfp), people.HoldsTheKey("profile-only", kfp), people.HoldsTheKey("agent-only", kfp), people.HoldsTheKey("nobody", kfp),
                people.HoldsTheKey("other-key", kfp), people.HoldsTheKey("no-key-set", kfp), unaskable.HoldsTheKey("other-key", kfp), none.HoldsTheKey("passkey-only", kfp));
        })
        .TheTest
        .ShouldPass<HandlesOutcome>((because, outcome) =>
        {
            because.ItsTrue("a passkey holder with the same key holds it", outcome.Passkey);
            because.ItsTrue("so does a person profile with it, which can outlive the last passkey", outcome.Profile);
            because.ItsTrue("an agent profile doesn't: an actor client may be an agent", !outcome.Agent);
            because.ItsTrue("nobody holds a free handle", !outcome.Nobody);
            because.ItsTrue("a person whose key set has a different key doesn't hold the client's: a stranger can't lock it out", !outcome.OtherKey);
            because.ItsTrue("nor one with no key set on the account side", !outcome.NoKeySet);
            because.ItsTrue("an account side that can't be asked counts a held handle as holding the key", outcome.Unaskable);
            because.ItsTrue("with no people stores, nothing is held", !outcome.NoStores);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Fingerprint(string pem) => PublicKeyFingerprint.Of(pem) ?? throw new InvalidOperationException("The test key has no fingerprint.");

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

    private static ClientCheck AuthenticateAs(OidcTokenKit kit, OidcClientRecord client, ECDsa key, IPersonHandles people)
    {
        ClientAuthentication authentication = new ClientAuthentication(new ConfiguredOidcClients(new[] { client }), new OneKeySet(client.ClientId, key.ExportSubjectPublicKeyInfoPem()), new KitNonceStore(), kit.Options, kit.Clock, people);
        TokenRequest request = new TokenRequest
        {
            GrantType = "authorization_code",
            ClientId = client.ClientId,
            ClientAssertionType = TokenRequest.JwtBearerAssertionType,
            ClientAssertion = kit.Assertion(key, issuer: client.ClientId),
        };
        return authentication.AuthenticateAsync(request).GetAwaiter().GetResult();
    }

    private sealed record OwnershipOutcome(ClientCheck NotChecked, ClientCheck Free, ClientCheck Held, ClientCheck Failing, List<string> AskedFingerprints, string ActorFingerprint);

    private sealed record CaseOutcome(ClientCheck Exact, ClientCheck Lowered, ClientCheck Nobody);

    private sealed record HandlesOutcome(bool Passkey, bool Profile, bool Agent, bool Nobody, bool OtherKey, bool NoKeySet, bool Unaskable, bool NoStores);

    private sealed class FixedPeople : IPersonHandles
    {
        private readonly bool _held;
        private readonly bool _throws;

        public FixedPeople(bool held, bool throws = false)
        {
            _held = held;
            _throws = throws;
        }

        public List<string> Fingerprints { get; } = new List<string>();

        public bool HoldsTheKey(string handle, string actorKeyFingerprint)
        {
            Fingerprints.Add(actorKeyFingerprint);
            return _throws ? throw new InvalidOperationException("profiles unavailable") : _held;
        }
    }

    /// <summary>A person check that knows one exact handle, as a store that finds handles exactly does.</summary>
    private sealed class HandlePeople : IPersonHandles
    {
        private readonly string _handle;

        public HandlePeople(string handle)
        {
            _handle = handle;
        }

        public bool HoldsTheKey(string handle, string actorKeyFingerprint) => string.Equals(handle, _handle, StringComparison.Ordinal);
    }

    /// <summary>One handle's key set, found by exact handle.</summary>
    private sealed class OneKeySet : IPublicKeySetResolver
    {
        private readonly string _handle;
        private readonly string _pem;

        public OneKeySet(string handle, string pem)
        {
            _handle = handle;
            _pem = pem;
        }

        public PublicKeySetData? ResolveByHandle(string keySetHandle) => keySetHandle == _handle ? new PublicKeySetData { KeySetHandle = _handle, PublicEccKey = _pem, PublicRsaKey = string.Empty } : null;

        public PublicKeySetData? ResolveByKeyMaterial(string publicKeyPem) => null;

        public IEnumerable<PublicKeySetData> FindKeyMaterialClaims(PublicKeySetData candidate) => Array.Empty<PublicKeySetData>();
    }
}
