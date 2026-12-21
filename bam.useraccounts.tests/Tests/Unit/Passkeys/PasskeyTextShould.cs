using Bam.DependencyInjection;
using Bam.Encryption;
using Bam.Logging;
using Bam.Test;
using Bam.UserAccounts.Passkeys;
using Bam.UserAccounts.Tests.TestClasses;
using Bam.Encryption.WebAuthn;

namespace Bam.UserAccounts.Tests.Unit.Passkeys;

/// <summary>
/// Covers bam.useraccounts#17: text an anonymous caller chose (origin, client data type, handle,
/// credential id, parser messages about its bytes) reaches failure details and the log as one
/// bounded line with no control characters. The sanitizer itself (<c>WebAuthnText.Printable</c>) and its cases moved to
/// bam.encryption (<c>WebAuthnParsersShould.ReduceTextToOnePrintableLine</c>, bam.encryption#68).
/// </summary>
[UnitTestMenu("PasskeyText Should", Selector = "pktx")]
public class PasskeyTextShould : UnitTestMenuContainer
{
    private const string Forged = "FORGED-ENTRY";

    public PasskeyTextShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void KeepClientTextOutOfFailureDetails()
    {
        After.Setup(reg => reg.Set(new SyntheticAuthenticator()))
        .When<SyntheticAuthenticator>("verifies registrations whose origin and type carry line breaks and bulk", (authenticator, reg) =>
        {
            PasskeyRegistrationVerifier verifier = new PasskeyRegistrationVerifier(PasskeyFixture.DefaultOptions());
            byte[] challenge = SyntheticAuthenticator.RandomBytes(32);
            // Escaped in the JSON, so the parsed origin holds real CR and LF characters.
            string hostileOrigin = "https://evil.example\\r\\n" + Forged + "\\u2028" + new string('A', 20000);
            PasskeyVerification origin = verifier.Verify(authenticator.Register(challenge, origin: hostileOrigin), challenge);

            string challengeText = Base64UrlEncoder.Default.Encode(challenge);
            byte[] hostileType = System.Text.Encoding.UTF8.GetBytes("{\"type\":\"webauthn.create\\r\\n" + Forged + "\",\"challenge\":\"" + challengeText + "\",\"origin\":\"https://lumberjack.live\"}");
            PasskeyVerification type = verifier.Verify(authenticator.Register(challenge, clientData: hostileType), challenge);

            PasskeyVerification direct = PasskeyVerification.Fail(PasskeyVerificationFailure.MalformedClientData, "parser said: \r\n" + Forged + new string('B', 5000));
            return new DetailOutcome(
                origin.Failure, HasLineBreak(origin.Detail), origin.Detail!.Length, origin.Detail.Contains("https://evil.example"),
                type.Failure, HasLineBreak(type.Detail), type.Detail!.Contains(Forged),
                HasLineBreak(direct.Detail), direct.Detail!.Length);
        })
        .TheTest
        .ShouldPass<DetailOutcome>((because, outcome) =>
        {
            because.ItsTrue("the hostile origin is still refused as an origin", outcome.OriginFailure == PasskeyVerificationFailure.OriginNotAllowed);
            because.ItsTrue("the origin detail is one line", !outcome.OriginHasLineBreak);
            because.ItsTrue("the origin detail is bounded, length " + outcome.OriginDetailLength, outcome.OriginDetailLength < 250);
            because.ItsTrue("the origin detail still names the origin's start", outcome.OriginStillNamed);
            because.ItsTrue("the hostile type is refused as a wrong type", outcome.TypeFailure == PasskeyVerificationFailure.WrongType);
            because.ItsTrue("the type detail is one line", !outcome.TypeHasLineBreak);
            because.ItsTrue("the forged text survives only inline", outcome.TypeStillNamed);
            because.ItsTrue("any detail passed to Fail is one line", !outcome.DirectHasLineBreak);
            because.ItsTrue("any detail passed to Fail is bounded, length " + outcome.DirectLength, outcome.DirectLength < 450);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void KeepClientTextOutOfTheLog()
    {
        After.Setup(reg => reg.Set(new PasskeyFixture()))
        .When<PasskeyFixture>("fails a sign-up and a sign-in whose handle, origin and credential id carry line breaks", (fixture, reg) =>
        {
            ILogger? previous = Log.Default;
            CapturingLogger logger = new CapturingLogger();
            Log.Default = logger;
            try
            {
                string hostileHandle = "jane\r\n" + Forged + "-HANDLE";
                SyntheticAuthenticator authenticator = new SyntheticAuthenticator();
                PasskeyCreationOptions creation = fixture.Ceremony.BeginRegistration(hostileHandle, "Jane");
                byte[] challenge = Base64UrlEncoder.Default.Decode(creation.Challenge);
                PasskeyRegistrationResult registration = fixture.Ceremony.CompleteRegistration(hostileHandle, authenticator.Register(challenge, origin: "https://evil.example\\r\\n" + Forged + "-ORIGIN" + new string('C', 20000)) with { CeremonyId = creation.CeremonyId });

                PasskeyRequestOptions request = fixture.Ceremony.BeginAssertion(null);
                byte[] assertionChallenge = Base64UrlEncoder.Default.Decode(request.Challenge);
                PasskeySignInResult signIn = fixture.Ceremony.CompleteAssertion(authenticator.Assert(assertionChallenge, request.CeremonyId, id: "unknown\r\n" + Forged + "-CREDENTIAL" + U(0x2028) + "" + new string('D', 20000)));

                // A detail longer than the cap: Newtonsoft quotes the caller's 3,000-character property name.
                PasskeyCreationOptions longCreation = fixture.Ceremony.BeginRegistration("long-detail", "Jane");
                byte[] longChallenge = Base64UrlEncoder.Default.Decode(longCreation.Challenge);
                byte[] longClientData = System.Text.Encoding.UTF8.GetBytes("{\"" + new string('p', 3000) + "\":x}");
                PasskeyVerification longVerification = new PasskeyRegistrationVerifier(fixture.Options).Verify(authenticator.Register(longChallenge, clientData: longClientData), longChallenge);
                fixture.Ceremony.CompleteRegistration("long-detail", authenticator.Register(longChallenge, clientData: longClientData) with { CeremonyId = longCreation.CeremonyId });

                // The same long parser message through the challenge verifier, which returns it to the host.
                byte[] longAssertion = System.Text.Encoding.UTF8.GetBytes("{\"" + new string('p', 3000) + "\":x}");
                string exceptionMessage = string.Empty;
                try
                {
                    PasskeyAssertionResponse.FromJson(longAssertion);
                }
                catch (WebAuthnFormatException e)
                {
                    exceptionMessage = e.Message;
                }
                string verifierMessage = new PasskeyChallengeSignatureVerifier(fixture.Ceremony, fixture.Credentials)
                    .Verify(new ConfirmationChallenge { PersonHandle = "long-detail", ChallengeBytes = longChallenge, ExpiresUtc = DateTime.UtcNow.AddMinutes(1) }, longAssertion, null!)
                    .Message;

                // The Parse methods throw the same exception type with their own messages.
                string parseMessage = string.Empty;
                try
                {
                    ClientData.Parse(longClientData);
                }
                catch (WebAuthnFormatException e)
                {
                    parseMessage = e.Message;
                }
                string directMessage = new WebAuthnFormatException("bad\r\n" + Forged + new string('E', 5000)).Message;

                IReadOnlyList<LogEvent> events = logger.Events;
                List<string> values = events.SelectMany(e => e.MessageVariableValues ?? Array.Empty<string?>()).Where(v => v is not null).Select(v => v!).ToList();
                return new LogOutcome(
                    registration.Success, signIn.Success, registration.Message, events.Count,
                    values.Any(HasLineBreak),
                    values.Count == 0 ? 0 : values.Max(v => v.Length),
                    values.Any(v => v.Contains(Forged + "-HANDLE")),
                    values.Any(v => v.Contains(Forged + "-ORIGIN")),
                    values.Any(v => v.Contains(Forged + "-CREDENTIAL")),
                    longVerification.Detail!.Length > PasskeyVerification.MaxDetailLength,
                    longVerification.Detail.Substring(longVerification.Detail.LastIndexOf("...(+", StringComparison.Ordinal)),
                    values.Any(v => v == longVerification.Detail),
                    exceptionMessage.Length > PasskeyVerification.MaxDetailLength && !HasLineBreak(exceptionMessage),
                    exceptionMessage.Substring(Math.Max(0, exceptionMessage.LastIndexOf("...(+", StringComparison.Ordinal))),
                    verifierMessage.EndsWith(exceptionMessage, StringComparison.Ordinal),
                    verifierMessage.Length,
                    parseMessage.Length > 0 && parseMessage.Length < 450 && !HasLineBreak(parseMessage),
                    directMessage.Length < 450 && !HasLineBreak(directMessage) && directMessage.EndsWith("...(+4617 more)", StringComparison.Ordinal));
            }
            finally
            {
                Log.Default = previous;
                logger.StopLoggingThread();
            }
        })
        .TheTest
        .ShouldPass<LogOutcome>((because, outcome) =>
        {
            because.ItsTrue("the sign-up is refused", !outcome.Registered);
            because.ItsTrue("the sign-in is refused", !outcome.SignedIn);
            because.ItsTrue("the caller still gets only the generic message", outcome.RegistrationMessage is not null && !outcome.RegistrationMessage.Contains(Forged));
            because.ItsTrue("all three failures are logged, events " + outcome.Events, outcome.Events == 3);
            because.ItsTrue("no logged value contains a line break", !outcome.AnyLineBreak);
            because.ItsTrue("no logged value is unbounded, longest " + outcome.LongestValue, outcome.LongestValue < 460);
            because.ItsTrue("the handle is still logged, inline", outcome.HandleLogged);
            because.ItsTrue("the origin is still logged, inline", outcome.OriginLogged);
            because.ItsTrue("the credential id is still logged, inline", outcome.CredentialLogged);
            because.ItsTrue("the long detail was cut by Fail", outcome.LongDetailWasCut);
            because.ItsTrue("the log carries that detail unchanged, with the real dropped count " + outcome.LongDetailNote, outcome.LongDetailLoggedUnchanged);
            because.ItsTrue("the JSON exception's message is cut once, on one line, note " + outcome.ExceptionNote, outcome.ExceptionMessageCutOnce);
            because.ItsTrue("the challenge verifier returns that message uncut, with the same note", outcome.VerifierKeepsTheNote);
            because.ItsTrue("the challenge verifier's message is bounded, length " + outcome.VerifierMessageLength, outcome.VerifierMessageLength < 520);
            because.ItsTrue("ClientData.Parse throws a bounded one-line message", outcome.ParseMessageBounded);
            because.ItsTrue("any WebAuthnFormatException message is one bounded line with the real dropped count", outcome.DirectMessageBounded);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string U(int codePoint)
    {
        // Built from numbers so the source file stays ASCII and no editor can turn an escape into the character.
        return codePoint >= 0xD800 && codePoint <= 0xDFFF ? ((char)codePoint).ToString() : char.ConvertFromUtf32(codePoint);
    }

    private static bool HasLineBreak(string? text)
    {
        return text is not null && text.Any(c => char.IsControl(c) || c == (char)0x2028 || c == (char)0x2029);
    }

    /// <summary>A logger that keeps every committed event so a test can read what was logged.</summary>
    private sealed class CapturingLogger : Logger
    {
        private readonly List<LogEvent> _events = new List<LogEvent>();

        public CapturingLogger()
        {
            CommitCycleDelay = 0;
        }

        public IReadOnlyList<LogEvent> Events
        {
            get
            {
                BlockUntilEventQueueIsEmpty();
                lock (_events)
                {
                    return _events.ToList();
                }
            }
        }

        public override void CommitLogEvent(LogEvent logEvent)
        {
            lock (_events)
            {
                _events.Add(logEvent);
            }
        }
    }

    private sealed record DetailOutcome(PasskeyVerificationFailure OriginFailure, bool OriginHasLineBreak, int OriginDetailLength, bool OriginStillNamed, PasskeyVerificationFailure TypeFailure, bool TypeHasLineBreak, bool TypeStillNamed, bool DirectHasLineBreak, int DirectLength);

    private sealed record LogOutcome(bool Registered, bool SignedIn, string? RegistrationMessage, int Events, bool AnyLineBreak, int LongestValue, bool HandleLogged, bool OriginLogged, bool CredentialLogged, bool LongDetailWasCut, string LongDetailNote, bool LongDetailLoggedUnchanged, bool ExceptionMessageCutOnce, string ExceptionNote, bool VerifierKeepsTheNote, int VerifierMessageLength, bool ParseMessageBounded, bool DirectMessageBounded);
}
