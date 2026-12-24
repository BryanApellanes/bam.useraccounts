using System.Security.Cryptography;
using Bam.Encryption;
using Bam.Protocol;
using Bam.Protocol.Data;
using Bam.Protocol.Data.Common;
using Bam.Protocol.Data.Profile;
using Org.BouncyCastle.X509;

namespace Bam.UserAccounts;

/// <summary>
/// Confirms account ownership by proof of key possession: a caller is confirmed only by presenting
/// a valid signature, made with the private key matching the public key set registered under their
/// handle, over the challenge nonce previously issued for that handle.
/// </summary>
public class DeviceKeyAccountConfirmation : IAccountConfirmation
{
    /// <summary>
    /// The single failure message returned for every verification-stage failure (missing key
    /// set, malformed key material, or invalid signature).  Deliberately generic: distinct
    /// messages would let an unauthenticated caller probe whether a handle has a registered
    /// signing key.  The expected signing convention is documented on
    /// <see cref="IAccountConfirmation.VerifySignedChallenge(string, byte[])"/>.
    /// </summary>
    public const string VerificationFailedMessage = "Signature verification failed";

    private readonly ICertificateManager _certificateManager;
    private readonly IProfileRepository _profileRepository;
    private readonly IChallengeSignatureVerifier _signatureVerifier;
    private readonly IConfirmationChallengeRepository _challengeRepository;
    private readonly TimeProvider _clock;

    /// <summary>Initializes the confirmation over its collaborators, on the system clock.</summary>
    public DeviceKeyAccountConfirmation(
        ICertificateManager certificateManager,
        IProfileRepository profileRepository,
        IChallengeSignatureVerifier signatureVerifier,
        IConfirmationChallengeRepository challengeRepository)
        : this(certificateManager, profileRepository, signatureVerifier, challengeRepository, TimeProvider.System)
    {
    }

    /// <summary>Initializes the confirmation over its collaborators and the host's clock.</summary>
    /// <param name="clock">The host's clock: it sets and checks the challenge's lifetime (bam.useraccounts#136).</param>
    public DeviceKeyAccountConfirmation(
        ICertificateManager certificateManager,
        IProfileRepository profileRepository,
        IChallengeSignatureVerifier signatureVerifier,
        IConfirmationChallengeRepository challengeRepository,
        TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(clock);
        _clock = clock;
        _certificateManager = certificateManager;
        _profileRepository = profileRepository;
        _signatureVerifier = signatureVerifier;
        _challengeRepository = challengeRepository;
    }

    private DateTime Now => _clock.GetUtcNow().UtcDateTime;

    public ConfirmationChallenge CreateChallenge(string personHandle)
    {
        byte[] challengeBytes = new byte[32];
        RandomNumberGenerator.Fill(challengeBytes);

        ConfirmationChallenge challenge = new ConfirmationChallenge
        {
            PersonHandle = personHandle,
            ChallengeBytes = challengeBytes,
            ExpiresUtc = Now.AddMinutes(10)
        };

        _challengeRepository.Save(challenge);

        return challenge;
    }

    public ConfirmationResult VerifySignedChallenge(string personHandle, byte[] signedChallenge)
    {
        ConfirmationChallenge? challenge = _challengeRepository.Take(personHandle);
        if (challenge == null)
        {
            return new ConfirmationResult
            {
                Confirmed = false,
                Success = false,
                Message = "No pending challenge for this handle"
            };
        }

        if (Now > challenge.ExpiresUtc)
        {
            return new ConfirmationResult
            {
                Confirmed = false,
                Success = false,
                Message = "Challenge has expired"
            };
        }

        PublicKeySetData publicKeySet = _profileRepository.FindPublicKeySetByHandle(personHandle);
        if (publicKeySet == null || string.IsNullOrEmpty(publicKeySet.PublicRsaKey))
        {
            return new ConfirmationResult
            {
                Confirmed = false,
                Success = false,
                Message = VerificationFailedMessage
            };
        }

        ISignatureVerification verification;
        try
        {
            RsaPublicKey signerPublicKey = new RsaPublicKey(publicKeySet.PublicRsaKey);
            verification = _signatureVerifier.Verify(challenge, signedChallenge, signerPublicKey);
        }
        catch (Exception)
        {
            return new ConfirmationResult
            {
                Confirmed = false,
                Success = false,
                Message = VerificationFailedMessage
            };
        }

        if (!verification.Success)
        {
            return new ConfirmationResult
            {
                Confirmed = false,
                Success = false,
                Message = VerificationFailedMessage
            };
        }

        ActorData person = new ActorData
        {
            Handle = personHandle,
            Name = ResolveActorName(personHandle)
        };

        X509Certificate certificate = _certificateManager.CreateSignedCertificate(person);

        return new ConfirmationResult
        {
            Confirmed = true,
            Success = true,
            Certificate = certificate,
            Message = "Account confirmed via device key"
        };
    }

    private string ResolveActorName(string personHandle)
    {
        ProfileData profile = _profileRepository.FindProfileByHandle(personHandle)
            ?? _profileRepository.FindProfileByPersonHandle(personHandle);
        if (profile == null || string.IsNullOrEmpty(profile.Name))
        {
            return personHandle;
        }
        return profile.Name;
    }
}
