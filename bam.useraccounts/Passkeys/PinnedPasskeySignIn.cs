using System.Security.Cryptography;
using Bam.Encryption;
using Bam.Logging;
using Bam.Protocol.Profile;
using Bam.Encryption.WebAuthn;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Signs in with exactly one pinned passkey and no account store (bam.useraccounts#43).  <see cref="Begin"/> issues a
/// single-use challenge that allows only the pinned credential; <see cref="Complete"/> takes that challenge, refuses any
/// other credential, verifies the assertion with <see cref="PasskeyAssertionVerifier"/> (origin, RP id,
/// user handle, user presence and verification policy, signature), and accepts
/// the authenticator's signature counter only if it advances past the stored one.
/// </summary>
/// <remarks>
/// A challenge is removed before it is verified, so a replayed or retried response finds nothing pending.  An
/// authenticator that reports a counter of 0 every time (common for synced passkeys) is accepted while the stored
/// counter is 0; once a non-zero counter has been accepted, a lower or equal one is refused
/// (<see cref="PasskeyVerificationFailure.SignCountRegressed"/>).  A counter the store can't read or write fails the
/// sign-in closed with <see cref="PasskeyVerificationFailure.CounterUnavailable"/>.
/// </remarks>
public sealed class PinnedPasskeySignIn
{
    private const string ChallengePrefix = "pinned-assertion:";

    private readonly PasskeyOptions _options;
    private readonly PinnedPasskeyCredential _credential;
    private readonly IConfirmationChallengeRepository _challenges;
    private readonly IPasskeyCounterStore _counters;
    private readonly PasskeyAssertionVerifier _verifier;
    private readonly TimeProvider _clock;

    /// <summary>
    /// Initializes the sign-in.  Validates <paramref name="options"/> and <paramref name="credential"/>, which must
    /// share an RP id.
    /// </summary>
    /// <exception cref="ArgumentException">The options or the pinned credential are not valid.</exception>
    public PinnedPasskeySignIn(PasskeyOptions options, PinnedPasskeyCredential credential, IConfirmationChallengeRepository challenges, IPasskeyCounterStore counters, IDetachedSignatureVerifier signatureVerifier)
        : this(options, credential, challenges, counters, signatureVerifier, TimeProvider.System)
    {
    }

    /// <summary>
    /// Initializes the sign-in on the host's clock, which sets and checks the challenge's lifetime (bam.useraccounts#136).
    /// Validates <paramref name="options"/> and <paramref name="credential"/>, which must share an RP id.
    /// </summary>
    /// <exception cref="ArgumentException">The options or the pinned credential are not valid.</exception>
    public PinnedPasskeySignIn(PasskeyOptions options, PinnedPasskeyCredential credential, IConfirmationChallengeRepository challenges, IPasskeyCounterStore counters, IDetachedSignatureVerifier signatureVerifier, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        _clock = clock;
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(credential);
        ArgumentNullException.ThrowIfNull(challenges);
        ArgumentNullException.ThrowIfNull(counters);
        ArgumentNullException.ThrowIfNull(signatureVerifier);
        options.Validate();
        credential.Validate(options);
        _options = options;
        _credential = credential;
        _challenges = challenges;
        _counters = counters;
        _verifier = new PasskeyAssertionVerifier(options, signatureVerifier);
    }

    private DateTime Now => _clock.GetUtcNow().UtcDateTime;

    /// <summary>Issues a challenge for the pinned credential, to pass to <c>navigator.credentials.get</c>.</summary>
    public PasskeyRequestOptions Begin()
    {
        byte[] challenge = RandomNumberGenerator.GetBytes(32);
        string ceremonyId = Base64UrlEncoder.Default.Encode(RandomNumberGenerator.GetBytes(16));
        _challenges.Save(new ConfirmationChallenge { PersonHandle = ChallengePrefix + ceremonyId, ChallengeBytes = challenge, ExpiresUtc = Now.Add(_options.ChallengeLifetime) });
        return new PasskeyRequestOptions
        {
            Challenge = Base64UrlEncoder.Default.Encode(challenge),
            RpId = _options.RpId,
            Timeout = (long)_options.Timeout.TotalMilliseconds,
            AllowCredentials = new List<PasskeyCredentialDescriptor> { new PasskeyCredentialDescriptor { Id = _credential.CredentialId } },
            UserVerification = _options.UserVerification,
            CeremonyId = ceremonyId
        };
    }

    /// <summary>
    /// Completes a sign-in begun with <see cref="Begin"/>.  On success the result's person handle is the pinned
    /// credential's <see cref="PinnedPasskeyCredential.Name"/>.
    /// </summary>
    /// <param name="response">The browser's assertion response, carrying the ceremony id from <see cref="Begin"/>.</param>
    public PasskeySignInResult Complete(PasskeyAssertionResponse? response)
    {
        if (response is null || string.IsNullOrEmpty(response.CeremonyId) || string.IsNullOrEmpty(response.Id))
        {
            return Failed(response?.Id, PasskeyVerificationFailure.NoPendingChallenge, "the assertion names no ceremony or credential.");
        }

        ConfirmationChallenge? challenge = _challenges.Take(ChallengePrefix + response.CeremonyId);
        if (challenge is null)
        {
            return Failed(response.Id, PasskeyVerificationFailure.NoPendingChallenge, "no sign-in is pending for the ceremony id.");
        }
        if (challenge.ExpiresUtc < Now)
        {
            return Failed(response.Id, PasskeyVerificationFailure.ChallengeExpired, "the sign-in challenge has expired.");
        }
        if (!string.Equals(response.Id, _credential.CredentialId, StringComparison.Ordinal))
        {
            return Failed(response.Id, PasskeyVerificationFailure.UnknownCredential, "the assertion is not from the pinned credential.");
        }

        long stored;
        try
        {
            stored = _counters.Read(_credential.CredentialId);
        }
        catch (Exception e)
        {
            return Failed(response.Id, PasskeyVerificationFailure.CounterUnavailable, "the stored sign counter could not be read: " + e.Message);
        }

        PasskeyVerification verification = _verifier.Verify(response, challenge.ChallengeBytes, _credential.ToCredentialData(stored, Now));
        if (!verification.Success || verification.AuthenticatorData is null)
        {
            return Failed(response.Id, verification.Failure, verification.Detail);
        }

        long reported = verification.AuthenticatorData.SignCount;
        if (reported > stored)
        {
            bool advanced;
            try
            {
                advanced = _counters.TryAdvance(_credential.CredentialId, stored, reported);
            }
            catch (Exception e)
            {
                return Failed(response.Id, PasskeyVerificationFailure.CounterUnavailable, "the sign counter could not be stored: " + e.Message);
            }
            if (!advanced)
            {
                return Failed(response.Id, PasskeyVerificationFailure.SignCountRegressed, $"the sign counter moved past {stored} during the sign-in.");
            }
        }

        return new PasskeySignInResult
        {
            Success = true,
            Failure = PasskeyVerificationFailure.None,
            PersonHandle = _credential.Name,
            CredentialId = _credential.CredentialId,
            KeyFingerprint = PublicKeyFingerprint.Of(_credential.PublicKeyPem),
            UserVerified = verification.AuthenticatorData.UserVerified,
            Message = "Signed in with the pinned passkey"
        };
    }

    private static PasskeySignInResult Failed(string? credentialId, PasskeyVerificationFailure failure, string? detail)
    {
        Log.Warn("Pinned passkey sign-in for credential {0} failed: {1} ({2})", WebAuthnText.Printable(credentialId), failure, WebAuthnText.Printable(detail ?? string.Empty, PasskeyVerification.MaxDetailLength));
        return new PasskeySignInResult { Success = false, Failure = failure, Message = PasskeyCeremony.VerificationFailedMessage };
    }
}
