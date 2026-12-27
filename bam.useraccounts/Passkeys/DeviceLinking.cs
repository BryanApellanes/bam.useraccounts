using Bam.Encryption.WebAuthn;
using Bam.Logging;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// <see cref="IDeviceLinking"/> over link custody and the passkey ceremony (threeheadz-tracker#77).
/// <para>
/// It never registers a passkey by itself.  Approval runs the ceremony's handle-scoped assertion
/// (<see cref="IPasskeyCeremony.BeginAssertion"/>), keeps its ceremony id on the link, and on
/// completion refuses anything but a verified, user-verified assertion by the approver's own
/// passkey for that same ceremony.  Finishing runs
/// <see cref="IPasskeyCeremony.BeginAdditionalRegistration"/> and
/// <see cref="IPasskeyCeremony.CompleteAdditionalRegistration(string, PasskeyRegistrationResponse?)"/> for the approved handle.  Those
/// two require "an authenticated caller"; on this anonymous path the user-verified approval plus
/// the link secret, which only the requesting device holds, stand in for the session.  Nothing
/// else may call them anonymously.
/// </para>
/// <para>
/// State changes run under one lock, so a link finishes once per process.  Across instances the
/// store's row is the arbiter: <see cref="DeviceLinkRecord.AdvanceFrom"/> only moves a link forward,
/// and an ended link takes later writes only from the writer that ended it (its <c>EndToken</c>), so
/// finish registers nothing and deny reports nothing when another instance ended the link first.
/// (A persisted store reads and writes without a compare-and-set, so two writes interleaved between
/// the store's own read and write can still both pass; bam.useraccounts#74 tracks that.)  Links nobody approved are pruned a day after their code expires.  Wrong-code counts per session are kept in memory:
/// a restart forgets a lockout, which only gives a guesser a fresh five of 2^40.
/// </para>
/// </summary>
public sealed class DeviceLinking : IDeviceLinking
{
    /// <summary>The longest device name kept.</summary>
    public const int MaxDeviceNameLength = 48;

    /// <summary>The longest platform name kept.</summary>
    public const int MaxPlatformLength = 32;

    /// <summary>The name a device that gave none is shown under.</summary>
    public const string UnnamedDevice = "Unnamed device";

    private readonly IDeviceLinkRepository _links;
    private readonly IPasskeyCeremony _ceremony;
    private readonly IPasskeyInventory _inventory;
    private readonly IDeviceLinkNotice _notice;
    private readonly DeviceLinkCode _codes;
    private readonly DeviceLinkOptions _options;
    private readonly TimeProvider _clock;
    private readonly Dictionary<string, WrongCodes> _sessions = new Dictionary<string, WrongCodes>(StringComparer.Ordinal);
    private readonly object _lock = new object();

    private sealed class WrongCodes
    {
        public int Count { get; set; }

        public DateTime? LockedUntil { get; set; }
    }

    /// <summary>Initializes the linking over its collaborators.</summary>
    /// <param name="links">Link custody.</param>
    /// <param name="ceremony">The passkey ceremony.</param>
    /// <param name="inventory">The passkey inventory, to name the new passkey.</param>
    /// <param name="notice">Where finished links are announced.</param>
    /// <param name="codes">Code and secret maker.</param>
    /// <param name="options">The limits; validated here.</param>
    /// <param name="clock">The clock lifetimes and lockouts are measured with.</param>
    public DeviceLinking(IDeviceLinkRepository links, IPasskeyCeremony ceremony, IPasskeyInventory inventory, IDeviceLinkNotice notice,
        DeviceLinkCode codes, DeviceLinkOptions options, TimeProvider clock)
    {
        ArgumentNullException.ThrowIfNull(links);
        ArgumentNullException.ThrowIfNull(ceremony);
        ArgumentNullException.ThrowIfNull(inventory);
        ArgumentNullException.ThrowIfNull(notice);
        ArgumentNullException.ThrowIfNull(codes);
        ArgumentNullException.ThrowIfNull(options);
        ArgumentNullException.ThrowIfNull(clock);
        options.Validate();
        _links = links;
        _ceremony = ceremony;
        _inventory = inventory;
        _notice = notice;
        _codes = codes;
        _options = options;
        _clock = clock;
    }

    private DateTime Now => _clock.GetUtcNow().UtcDateTime;

    /// <summary>How long after its code expires a link nobody approved is kept.</summary>
    public static readonly TimeSpan PruneAfter = TimeSpan.FromDays(1);

    private static readonly TimeSpan PruneEvery = TimeSpan.FromMinutes(1);

    private DateTime _lastPrune = DateTime.MinValue;

    /// <inheritdoc />
    public DeviceLinkOpened Open(string? deviceName, string? platform)
    {
        string code = _codes.NewCode();
        string secret = _codes.NewSecret();
        DateTime now = Now;
        DeviceLinkRecord record = new DeviceLinkRecord
        {
            LinkId = Base64UrlEncoder.Default.Encode(System.Security.Cryptography.RandomNumberGenerator.GetBytes(16)),
            CodeHash = DeviceLinkCode.Hash(code),
            SecretHash = DeviceLinkCode.Hash(secret),
            DeviceName = PasskeyName.Clean(deviceName, MaxDeviceNameLength) ?? UnnamedDevice,
            Platform = PasskeyName.Clean(platform, MaxPlatformLength) ?? string.Empty,
            State = nameof(DeviceLinkState.Pending),
            RequestedUtc = now,
            ExpiresUtc = now.Add(_options.Lifetime)
        };
        lock (_lock)
        {
            _links.Add(record);
            PruneNow(now);
        }
        Log.Info("Device link {0} opened by \"{1}\"", record.LinkId, WebAuthnText.Printable(record.DeviceName));
        return new DeviceLinkOpened
        {
            Refusal = DeviceLinkRefusal.None,
            LinkId = record.LinkId,
            LinkSecret = secret,
            UserCode = DeviceLinkCode.Display(code),
            ExpiresUtc = record.ExpiresUtc,
            ExpiresIn = _options.Lifetime,
            Interval = _options.PollInterval
        };
    }

    /// <inheritdoc />
    public DeviceLinkPreview Preview(string personHandle, string? code, string sessionKey)
    {
        lock (_lock)
        {
            DeviceLinkRefusal refusal = FindByCode(personHandle, code, sessionKey, out DeviceLinkRecord? record);
            if (record is null)
            {
                return new DeviceLinkPreview { Refusal = refusal };
            }
            return new DeviceLinkPreview
            {
                Refusal = DeviceLinkRefusal.None,
                LinkId = record.LinkId,
                DeviceName = record.DeviceName,
                Platform = record.Platform,
                RequestedUtc = record.RequestedUtc
            };
        }
    }

    /// <inheritdoc />
    public DeviceLinkApprovalStart BeginApproval(string personHandle, string? code, string sessionKey)
    {
        lock (_lock)
        {
            DeviceLinkRefusal refusal = FindByCode(personHandle, code, sessionKey, out DeviceLinkRecord? record);
            if (record is null)
            {
                return new DeviceLinkApprovalStart { Refusal = refusal };
            }
            // Handle-scoped, so the ceremony itself refuses another person's passkey; user verification is asked for
            // here and enforced again at completion, where a client that dropped it can't skip it.
            PasskeyRequestOptions options = _ceremony.BeginAssertion(personHandle) with { UserVerification = "required" };
            record.ApprovalHandle = personHandle;
            record.ApprovalCeremonyId = options.CeremonyId;
            _links.Update(record);
            return new DeviceLinkApprovalStart { Refusal = DeviceLinkRefusal.None, LinkId = record.LinkId, Options = options };
        }
    }

    /// <inheritdoc />
    public DeviceLinkDecision CompleteApproval(string personHandle, string? linkId, PasskeyAssertionResponse? response)
    {
        if (string.IsNullOrWhiteSpace(personHandle) || string.IsNullOrWhiteSpace(linkId) || response is null)
        {
            return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.Invalid };
        }
        lock (_lock)
        {
            DeviceLinkRecord? record = _links.Find(linkId);
            DeviceLinkRefusal state = Settle(record);
            if (record is null || state != DeviceLinkRefusal.Pending)
            {
                // An approved link (state None) can't be approved again: never answer success here.
                return new DeviceLinkDecision { Refusal = record is null ? DeviceLinkRefusal.CodeInvalid : state == DeviceLinkRefusal.None ? DeviceLinkRefusal.ApprovalRefused : state };
            }
            // The ceremony is the one this link's begin recorded, not one the client names (bam.useraccounts#185): the
            // assertion signs its challenge, so an assertion made for any other ceremony fails CompleteAssertion's
            // challenge check, as Finish does with the claim's ceremony. Real clients send the platform's assertion,
            // which carries no ceremony id; a client that does name one must name this one.
            string? ceremonyId = record.ApprovalCeremonyId;
            bool begunByThem = !string.IsNullOrEmpty(ceremonyId)
                && string.Equals(record.ApprovalHandle, personHandle, StringComparison.Ordinal);
            bool namesThisCeremony = string.IsNullOrEmpty(response.CeremonyId)
                || string.Equals(response.CeremonyId, ceremonyId, StringComparison.Ordinal);
            // One attempt per begin: whatever happens next, a new approval needs a new begin.
            record.ApprovalCeremonyId = null;
            record.ApprovalHandle = null;
            if (!begunByThem || !namesThisCeremony)
            {
                _links.Update(record);
                return ApprovalRefused(record, personHandle, "the assertion is not for this link's approval ceremony.");
            }
            // Verification through the stored approval is one step under the lock every passkey removal takes
            // (bam.useraccounts#196): a removal either comes first, and the approving passkey is refused, or comes
            // after, and finds the link approved and ends it.  Removal never takes this class's lock, so the order holds.
            PasskeySignInResult verified;
            lock (PasskeyInventory.RemovalLock)
            {
                verified = _ceremony.CompleteAssertion(response with { CeremonyId = ceremonyId });
                if (!verified.Success || !string.Equals(verified.PersonHandle, personHandle, StringComparison.Ordinal))
                {
                    _links.Update(record);
                    return ApprovalRefused(record, personHandle, "the assertion did not verify for the approver: " + verified.Failure);
                }
                if (!verified.UserVerified)
                {
                    _links.Update(record);
                    return ApprovalRefused(record, personHandle, "the assertion was not user-verified.");
                }
                if (!StillHeld(personHandle, verified.CredentialId))
                {
                    _links.Update(record);
                    return ApprovalRefused(record, personHandle, "the approving passkey is no longer on the account.");
                }
                DateTime now = Now;
                record.State = nameof(DeviceLinkState.Approved);
                record.ApprovedHandle = personHandle;
                record.ApprovedUtc = now;
                record.ClaimExpiresUtc = now.Add(_options.ClaimWindow);
                _links.Update(record);
            }
            Log.Warn("Device link {0} (\"{1}\") approved by {2} with passkey {3}", record.LinkId, WebAuthnText.Printable(record.DeviceName),
                WebAuthnText.Printable(personHandle), WebAuthnText.Printable(verified.CredentialId ?? string.Empty));
            return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.None, LinkId = record.LinkId };
        }
    }

    // Whether the approving passkey is still one of the person's passkeys, as the inventory lists them (pending rows aren't).
    private bool StillHeld(string personHandle, string? credentialId)
    {
        return !string.IsNullOrEmpty(credentialId)
            && _inventory.List(personHandle).Any(credential => string.Equals(credential.CredentialId, credentialId, StringComparison.Ordinal));
    }

    /// <inheritdoc />
    public DeviceLinkDecision Deny(string personHandle, string? linkId)
    {
        if (string.IsNullOrWhiteSpace(personHandle) || string.IsNullOrWhiteSpace(linkId))
        {
            return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.Invalid };
        }
        lock (_lock)
        {
            DeviceLinkRecord? record = _links.Find(linkId);
            DeviceLinkRefusal state = Settle(record);
            if (record is null)
            {
                return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.CodeInvalid };
            }
            // The approver can take an approval back until the device finishes; nobody else can touch it, and
            // to them it looks like no link at all.
            bool approvedByThem = state == DeviceLinkRefusal.None && string.Equals(record.ApprovedHandle, personHandle, StringComparison.Ordinal);
            if (state == DeviceLinkRefusal.None && !approvedByThem)
            {
                return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.CodeInvalid };
            }
            if (state != DeviceLinkRefusal.Pending && !approvedByThem)
            {
                return new DeviceLinkDecision { Refusal = state };
            }
            if (!End(record, DeviceLinkState.Denied))
            {
                // Another instance ended the link first (consumed or expired it): the deny didn't happen.
                DeviceLinkRefusal ended = Settle(_links.Find(record.LinkId));
                Log.Warn("Device link {0}: deny by {1} refused, the link had already ended", record.LinkId, WebAuthnText.Printable(personHandle));
                return new DeviceLinkDecision { Refusal = ended is DeviceLinkRefusal.None or DeviceLinkRefusal.Pending ? DeviceLinkRefusal.Used : ended };
            }
            Log.Info("Device link {0} denied by {1}", record.LinkId, WebAuthnText.Printable(personHandle));
            return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.None, LinkId = record.LinkId };
        }
    }

    /// <inheritdoc />
    public DeviceLinkClaim Claim(string? linkId, string? linkSecret)
    {
        lock (_lock)
        {
            DeviceLinkRefusal refusal = Holder(linkId, linkSecret, out DeviceLinkRecord? record);
            if (record is null)
            {
                return new DeviceLinkClaim { Refusal = refusal, Interval = _options.PollInterval };
            }
            if (refusal != DeviceLinkRefusal.None)
            {
                return new DeviceLinkClaim { Refusal = refusal, Interval = _options.PollInterval };
            }
            string handle = record.ApprovedHandle!;
            // The claim's ceremony is recorded on the link and finish completes exactly that one (bam.useraccounts#23),
            // so another add-a-passkey for this person during the claim window starts its own and disturbs nothing.
            // A second claim starts a new ceremony and the record follows it; the older one just expires.
            PasskeyCreationOptions options = _ceremony.BeginAdditionalRegistration(handle, handle);
            record.RegistrationCeremonyId = options.CeremonyId;
            if (!_links.Update(record))
            {
                // The store refuses only a link that is gone or ended elsewhere (finished, denied, expired).  Finish
                // could never complete this ceremony, so hand out no options: the device would make a passkey for
                // nothing (bam.useraccounts#80).  The begun ceremony is never completed and expires.
                DeviceLinkRefusal ended = Settle(_links.Find(record.LinkId));
                Log.Warn("Device link {0}: claim refused, recording its registration ceremony was refused ({1})", record.LinkId, ended.ToString());
                return new DeviceLinkClaim { Refusal = ended is DeviceLinkRefusal.None or DeviceLinkRefusal.Pending ? DeviceLinkRefusal.Used : ended, Interval = _options.PollInterval };
            }
            return new DeviceLinkClaim { Refusal = DeviceLinkRefusal.None, Options = options, Interval = _options.PollInterval };
        }
    }

    /// <inheritdoc />
    public DeviceLinkFinished Finish(string? linkId, string? linkSecret, PasskeyRegistrationResponse? response, string? passkeyName)
    {
        string handle;
        DeviceLinkRecord? record;
        lock (_lock)
        {
            DeviceLinkRefusal refusal = Holder(linkId, linkSecret, out record);
            if (record is null || refusal != DeviceLinkRefusal.None)
            {
                return new DeviceLinkFinished { Refusal = refusal };
            }
            if (response is null)
            {
                return new DeviceLinkFinished { Refusal = DeviceLinkRefusal.Invalid };
            }
            // Used up before the ceremony runs, so a link finishes once even if the registration fails.
            handle = record.ApprovedHandle!;
            if (!End(record, DeviceLinkState.Consumed))
            {
                // Another instance ended this link first (consumed, denied or expired it): register nothing.
                DeviceLinkRefusal ended = Settle(_links.Find(record.LinkId));
                return new DeviceLinkFinished { Refusal = ended is DeviceLinkRefusal.None or DeviceLinkRefusal.Pending ? DeviceLinkRefusal.Used : ended };
            }
        }
        // The ceremony is the claim's, from the link, never one the device names: a device holding the link secret can
        // complete only the ceremony begun for it.
        PasskeyRegistrationResult registered = _ceremony.CompleteAdditionalRegistration(handle, response with { CeremonyId = record.RegistrationCeremonyId });
        if (!registered.Success || string.IsNullOrEmpty(registered.CredentialId))
        {
            Log.Warn("Device link {0} for {1}: the new device's passkey did not register: {2}", record.LinkId, WebAuthnText.Printable(handle), registered.Failure);
            return new DeviceLinkFinished { Refusal = DeviceLinkRefusal.RegistrationFailed };
        }
        lock (_lock)
        {
            record.LinkedCredentialId = registered.CredentialId;
            if (!_links.Update(record))
            {
                Log.Warn("Device link {0}: recording passkey {1} on the link was refused", record.LinkId, WebAuthnText.Printable(registered.CredentialId));
            }
        }
        // The device names its own passkey, so the name is cleaned like a device name: no control, format or
        // bidi characters to disguise it in the account's list.
        _inventory.Rename(handle, registered.CredentialId, PasskeyName.Clean(passkeyName, MaxDeviceNameLength) ?? record.DeviceName);
        try
        {
            _notice.Linked(handle, record.DeviceName, registered.CredentialId);
        }
        catch (Exception e)
        {
            Log.Warn("Device link {0}: the notice failed: {1}", record.LinkId, WebAuthnText.Printable(e.Message, PasskeyVerification.MaxDetailLength));
        }
        return new DeviceLinkFinished
        {
            Refusal = DeviceLinkRefusal.None,
            PersonHandle = handle,
            CredentialId = registered.CredentialId,
            KeyFingerprint = registered.KeyFingerprint
        };
    }

    /// <inheritdoc />
    public IReadOnlyList<DeviceLinkRecord> LinkedBy(string personHandle)
    {
        return string.IsNullOrWhiteSpace(personHandle) ? new List<DeviceLinkRecord>() : _links.FindApprovedBy(personHandle);
    }

    // The pending link a typed code names, counting a miss against the session.  Call under _lock.
    private DeviceLinkRefusal FindByCode(string personHandle, string? code, string sessionKey, out DeviceLinkRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(personHandle) || string.IsNullOrWhiteSpace(sessionKey))
        {
            return DeviceLinkRefusal.Invalid;
        }
        DateTime now = Now;
        if (_sessions.TryGetValue(sessionKey, out WrongCodes? wrong) && wrong.LockedUntil is DateTime until)
        {
            if (now < until)
            {
                return DeviceLinkRefusal.Locked;
            }
            _sessions.Remove(sessionKey);
        }
        string? normalized = DeviceLinkCode.Normalize(code);
        DeviceLinkRecord? found = normalized is null ? null : _links.FindPendingByCode(DeviceLinkCode.Hash(normalized));
        if (found is not null && Settle(found) == DeviceLinkRefusal.Pending)
        {
            record = found;
            return DeviceLinkRefusal.None;
        }
        WrongCodes count = _sessions.TryGetValue(sessionKey, out WrongCodes? existing) ? existing : new WrongCodes();
        count.Count++;
        if (count.Count >= _options.MaxWrongCodes)
        {
            count.LockedUntil = now.Add(_options.SessionLockout);
            Log.Warn("Device linking locked for a session of {0}: {1} wrong codes", WebAuthnText.Printable(personHandle), count.Count);
        }
        _sessions[sessionKey] = count;
        return found is null ? DeviceLinkRefusal.CodeInvalid : DeviceLinkRefusal.Expired;
    }

    // The link the new device names, checked against its secret and settled; None only when approved and claimable.
    private DeviceLinkRefusal Holder(string? linkId, string? linkSecret, out DeviceLinkRecord? record)
    {
        record = null;
        if (string.IsNullOrWhiteSpace(linkId) || string.IsNullOrWhiteSpace(linkSecret))
        {
            return DeviceLinkRefusal.Invalid;
        }
        DeviceLinkRecord? found = _links.Find(linkId);
        if (found is null)
        {
            return DeviceLinkRefusal.CodeInvalid;
        }
        DeviceLinkRefusal state = Settle(found);
        if (state == DeviceLinkRefusal.Locked)
        {
            record = found;
            return DeviceLinkRefusal.Locked;
        }
        if (!DeviceLinkCode.Matches(found.SecretHash, linkSecret))
        {
            found.WrongSecrets++;
            if (found.WrongSecrets >= _options.MaxWrongSecrets && (state == DeviceLinkRefusal.Pending || state == DeviceLinkRefusal.None))
            {
                End(found, DeviceLinkState.Locked);
                Log.Warn("Device link {0} locked: {1} wrong secrets", found.LinkId, found.WrongSecrets);
            }
            else
            {
                _links.Update(found);
            }
            // The same answer as an unknown id: a wrong secret says nothing about the link.
            return DeviceLinkRefusal.CodeInvalid;
        }
        record = found;
        return state;
    }

    // Moves a link past its deadline to Expired, and says where it stands: Pending, None (approved and
    // claimable), or the refusal its end means.
    private DeviceLinkRefusal Settle(DeviceLinkRecord? record)
    {
        if (record is null)
        {
            return DeviceLinkRefusal.CodeInvalid;
        }
        DateTime now = Now;
        switch (record.CurrentState())
        {
            case DeviceLinkState.Pending:
                if (now > record.ExpiresUtc)
                {
                    End(record, DeviceLinkState.Expired);
                    return DeviceLinkRefusal.Expired;
                }
                return DeviceLinkRefusal.Pending;
            case DeviceLinkState.Approved:
                if (record.ClaimExpiresUtc is not DateTime claimBy || now > claimBy || string.IsNullOrEmpty(record.ApprovedHandle))
                {
                    End(record, DeviceLinkState.Expired);
                    return DeviceLinkRefusal.Expired;
                }
                return DeviceLinkRefusal.None;
            case DeviceLinkState.Consumed:
                return DeviceLinkRefusal.Used;
            case DeviceLinkState.Denied:
                return DeviceLinkRefusal.Denied;
            case DeviceLinkState.Locked:
                return DeviceLinkRefusal.Locked;
            default:
                return DeviceLinkRefusal.Expired;
        }
    }

    // Ends a link; false when the store refused, because the link had already ended elsewhere.
    private bool End(DeviceLinkRecord record, DeviceLinkState state)
    {
        return DeviceLinkRevocation.End(_links, record, state, Now);
    }

    // At most once a minute, drops links nobody approved a day after their code expired.
    private void PruneNow(DateTime now)
    {
        if (now - _lastPrune < PruneEvery)
        {
            return;
        }
        _lastPrune = now;
        try
        {
            int removed = _links.Prune(now - PruneAfter);
            if (removed > 0)
            {
                Log.Info("Device links: pruned {0} that nobody approved", removed);
            }
        }
        catch (Exception e)
        {
            Log.Warn("Device links: pruning failed: {0}", WebAuthnText.Printable(e.Message, PasskeyVerification.MaxDetailLength));
        }
    }

    private static DeviceLinkDecision ApprovalRefused(DeviceLinkRecord record, string personHandle, string why)
    {
        Log.Warn("Device link {0}: approval by {1} refused: {2}", record.LinkId, WebAuthnText.Printable(personHandle), WebAuthnText.Printable(why, PasskeyVerification.MaxDetailLength));
        return new DeviceLinkDecision { Refusal = DeviceLinkRefusal.ApprovalRefused, LinkId = record.LinkId };
    }
}
