using System.Text.RegularExpressions;
using Bam.Encryption.Cose;

namespace Bam.UserAccounts.Passkeys;

/// <summary>
/// Relying-party policy for passkey (WebAuthn) ceremonies: the RP id and name, the origins a
/// browser or a native app may present, whether user verification is required, challenge lifetime and the
/// algorithms offered at registration.  Call <see cref="Validate"/> (done by
/// <see cref="PasskeysServiceRegistration.AddPasskeys"/>) before use.
/// </summary>
public sealed class PasskeyOptions
{
    /// <summary>The prefix of the origin an Android app presents: <c>android:apk-key-hash:</c> followed by a base64url hash of the app's signing certificate.</summary>
    public const string AndroidAppOriginPrefix = "android:apk-key-hash:";

    // The prefix, then unpadded base64url and nothing else.
    private static readonly Regex AndroidAppOrigin = new Regex(@"\Aandroid:apk-key-hash:[A-Za-z0-9_-]+\z", RegexOptions.CultureInvariant);

    /// <summary>The RP id: a registrable domain suffix of every allowed origin's host (e.g. <c>lumberjack.live</c>).</summary>
    public string RpId { get; set; } = null!;

    /// <summary>The human-readable relying-party name shown by the authenticator.</summary>
    public string RpName { get; set; } = null!;

    /// <summary>The exact origins (scheme, host, port) a browser may present in <c>clientDataJSON</c>.</summary>
    public List<string> AllowedOrigins { get; set; } = new List<string>();

    /// <summary>
    /// The origins native apps may present in <c>clientDataJSON</c>, matched as exact strings.  An
    /// Android app that uses Credential Manager presents <c>android:apk-key-hash:&lt;base64url hash
    /// of its signing certificate&gt;</c> instead of an https origin, so each signing key that may
    /// sign the app (debug, upload, Play app signing) needs its own entry.  Default empty: no
    /// native Android app is accepted.  Apple apps present <c>https://&lt;rp id&gt;</c> and are
    /// covered by <see cref="AllowedOrigins"/>.
    /// </summary>
    public List<string> AllowedAppOrigins { get; set; } = new List<string>();

    /// <summary>
    /// Origins on other domains at which a ceremony for <see cref="RpId"/> may run (WebAuthn Related Origin Requests,
    /// bam.useraccounts#42).  For example, with <see cref="RpId"/> <c>whoiam.is</c>, listing
    /// <c>https://test.airroamer.co</c> lets that site sign in with a whoiam.is passkey.  Each entry is an exact https
    /// origin (scheme, host, port) whose host is not <see cref="RpId"/> or a subdomain of it; those belong in
    /// <see cref="AllowedOrigins"/>.  The list is named here and never fetched.
    /// </summary>
    /// <remarks>
    /// <para>
    /// The browser only runs such a ceremony when <c>https://&lt;RpId&gt;/.well-known/webauthn</c> lists the origin
    /// in its <c>origins</c>; this list is the verifier's side of that agreement, and a ceremony from an origin it
    /// doesn't name is refused whatever the well-known file says.  Default empty: no related origin is accepted.
    /// </para>
    /// <para>
    /// List only origins this host itself serves.  The related site (airroamer.co) lists its own origin here; the
    /// RP id's home host (whoiam.is) never lists another site, and names it only in its well-known file.  Whatever
    /// this list names can complete a sign-in into this host's sessions: if whoiam.is listed airroamer here, a page
    /// on airroamer could relay a whoiam.is passkey assertion into a whoiam.is session (bam.useraccounts#50 review).
    /// </para>
    /// <para>
    /// Related origins count for sign-in only (<see cref="IsAssertionOriginAllowed"/>).  Registration uses
    /// <see cref="IsOriginAllowed"/>, which ignores this list, so a passkey for the RP id is never registered at a
    /// related origin.  The account endpoints' request-origin guard admits a related origin only from that origin's
    /// own host.
    /// </para>
    /// </remarks>
    public List<string> RelatedOrigins { get; set; } = new List<string>();

    /// <summary>When true, assertions and registrations without the user-verified flag are refused. Default false (user verification <c>preferred</c>).</summary>
    public bool RequireUserVerification { get; set; }

    /// <summary>How long an issued challenge stays valid. Default five minutes.</summary>
    public TimeSpan ChallengeLifetime { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>
    /// How long a passkey must have been registered before it can recover the key set after the
    /// key-set passkey is lost (bam.protocol#85).  A session or passkey an attacker added recently
    /// can't take the key set.  Default seven days; must be positive.
    /// </summary>
    public TimeSpan RecoveryCredentialAge { get; set; } = TimeSpan.FromDays(7);

    /// <summary>
    /// How long a lost-device recovery waits before the key set moves, during which any signed-in
    /// session of the person can cancel it (bam.protocol#85).  Default 72 hours; must be positive.
    /// </summary>
    public TimeSpan RecoveryDelay { get; set; } = TimeSpan.FromHours(72);

    /// <summary>The timeout hint sent to the browser. Default sixty seconds.</summary>
    public TimeSpan Timeout { get; set; } = TimeSpan.FromSeconds(60);

    /// <summary>The algorithms offered in <c>pubKeyCredParams</c>, in preference order. Default ES256 then RS256.</summary>
    public List<CoseAlgorithm> Algorithms { get; set; } = new List<CoseAlgorithm> { CoseAlgorithm.ES256, CoseAlgorithm.RS256 };

    /// <summary>The <c>residentKey</c> preference sent at registration. Default <c>preferred</c>.</summary>
    public string ResidentKey { get; set; } = "preferred";

    /// <summary>The <c>userVerification</c> value sent to the browser, derived from <see cref="RequireUserVerification"/>.</summary>
    public string UserVerification => RequireUserVerification ? "required" : "preferred";

    /// <summary>
    /// Checks the options are coherent: a bare lowercase host as <see cref="RpId"/>, at least one origin
    /// (browser or related), browser origins that are absolute http(s) origins whose host is the RP id or a
    /// subdomain of it, related origins that are https origins on another domain, app origins that are
    /// each <see cref="AndroidAppOriginPrefix"/> followed by unpadded base64url (the list may be
    /// empty but not null), and at least one supported algorithm.
    /// </summary>
    /// <exception cref="ArgumentException">The options are not valid.</exception>
    public void Validate()
    {
        if (string.IsNullOrWhiteSpace(RpId))
        {
            throw new ArgumentException("PasskeyOptions.RpId is required.");
        }
        if (RpId.Contains('/') || RpId.Contains(':') || RpId.Contains(' '))
        {
            throw new ArgumentException($"PasskeyOptions.RpId '{RpId}' must be a bare host name without scheme, port or path.");
        }
        if (!string.Equals(RpId, RpId.ToLowerInvariant(), StringComparison.Ordinal))
        {
            throw new ArgumentException($"PasskeyOptions.RpId '{RpId}' must be lowercase.");
        }
        if (string.IsNullOrWhiteSpace(RpName))
        {
            throw new ArgumentException("PasskeyOptions.RpName is required.");
        }
        if (AllowedOrigins == null)
        {
            throw new ArgumentException("PasskeyOptions.AllowedOrigins must not be null; use an empty list when every ceremony runs at a related origin.");
        }
        if (RelatedOrigins == null)
        {
            throw new ArgumentException("PasskeyOptions.RelatedOrigins must not be null; use an empty list to accept no related origins.");
        }
        if (AllowedOrigins.Count == 0 && RelatedOrigins.Count == 0)
        {
            throw new ArgumentException("PasskeyOptions.AllowedOrigins must list at least one origin, unless RelatedOrigins does.");
        }
        foreach (string origin in AllowedOrigins)
        {
            if (!Uri.TryCreate(origin, UriKind.Absolute, out Uri? uri) || (uri.Scheme != Uri.UriSchemeHttps && uri.Scheme != Uri.UriSchemeHttp))
            {
                throw new ArgumentException($"PasskeyOptions.AllowedOrigins entry '{origin}' is not an absolute http(s) origin.");
            }
            if (uri.PathAndQuery != "/" || !string.IsNullOrEmpty(uri.Fragment))
            {
                throw new ArgumentException($"PasskeyOptions.AllowedOrigins entry '{origin}' must be an origin (scheme, host, port) with no path.");
            }
            if (!IsRegistrableSuffix(uri.Host, RpId))
            {
                throw new ArgumentException($"PasskeyOptions.AllowedOrigins entry '{origin}' has host '{uri.Host}', which is not '{RpId}' or a subdomain of it.");
            }
        }
        foreach (string related in RelatedOrigins)
        {
            if (related is null || related.Any(char.IsWhiteSpace) || !Uri.TryCreate(related, UriKind.Absolute, out Uri? uri) || uri.Scheme != Uri.UriSchemeHttps)
            {
                throw new ArgumentException($"PasskeyOptions.RelatedOrigins entry '{related}' is not an absolute https origin.");
            }
            if (uri.PathAndQuery != "/" || !string.IsNullOrEmpty(uri.Fragment) || !string.IsNullOrEmpty(uri.UserInfo))
            {
                throw new ArgumentException($"PasskeyOptions.RelatedOrigins entry '{related}' must be an origin (scheme, host, port) with no path.");
            }
            if (IsRegistrableSuffix(uri.Host, RpId))
            {
                throw new ArgumentException($"PasskeyOptions.RelatedOrigins entry '{related}' is on '{RpId}'; list it in AllowedOrigins instead.");
            }
        }
        if (AllowedAppOrigins == null)
        {
            throw new ArgumentException("PasskeyOptions.AllowedAppOrigins must not be null; use an empty list to accept no native apps.");
        }
        foreach (string appOrigin in AllowedAppOrigins)
        {
            if (appOrigin is null || !AndroidAppOrigin.IsMatch(appOrigin))
            {
                throw new ArgumentException($"PasskeyOptions.AllowedAppOrigins entries must be '{AndroidAppOriginPrefix}' followed by an unpadded base64url certificate hash.");
            }
        }
        if (Algorithms == null || Algorithms.Count == 0)
        {
            throw new ArgumentException("PasskeyOptions.Algorithms must list at least one algorithm.");
        }
        foreach (CoseAlgorithm algorithm in Algorithms)
        {
            if (!CoseAlgorithms.IsSupported((long)algorithm))
            {
                throw new ArgumentException($"PasskeyOptions.Algorithms entry {algorithm} is not supported.");
            }
        }
        if (ChallengeLifetime <= TimeSpan.Zero)
        {
            throw new ArgumentException("PasskeyOptions.ChallengeLifetime must be positive.");
        }
        // Lost-device recovery keeps both limits (bam.protocol#85, owner decision 2026-11-12): a
        // host can lengthen or shorten them, never turn either off.
        if (RecoveryCredentialAge <= TimeSpan.Zero)
        {
            throw new ArgumentException("PasskeyOptions.RecoveryCredentialAge must be positive.");
        }
        if (RecoveryDelay <= TimeSpan.Zero)
        {
            throw new ArgumentException("PasskeyOptions.RecoveryDelay must be positive.");
        }
        // Browsers ignore a residentKey value they don't know, so a typo would silently drop the preference.
        if (ResidentKey is not ("discouraged" or "preferred" or "required"))
        {
            throw new ArgumentException($"PasskeyOptions.ResidentKey '{ResidentKey}' must be discouraged, preferred or required (lowercase).");
        }
    }

    /// <summary>
    /// Returns whether an origin presented by a browser matches one of <see cref="AllowedOrigins"/> on scheme, host
    /// (case-insensitively) and port, or an origin presented by a native app is
    /// one of <see cref="AllowedAppOrigins"/> exactly.  The two lists never cross: an app origin is
    /// only ever compared, as a whole string and case-sensitively, with the app list.  <see cref="RelatedOrigins"/>
    /// is not consulted: this is the check for registration and for the account endpoints' request-origin guard.
    /// Sign-in uses <see cref="IsAssertionOriginAllowed"/>.
    /// </summary>
    /// <param name="origin">The origin from <c>clientDataJSON</c>.</param>
    public bool IsOriginAllowed(string? origin)
    {
        if (string.IsNullOrEmpty(origin) || origin.Any(char.IsWhiteSpace))
        {
            return false;
        }
        if (origin.StartsWith(AndroidAppOriginPrefix, StringComparison.Ordinal))
        {
            // A certificate hash is an identifier, not a URI: exact match or nothing.  The base64url
            // alphabet is case-sensitive, so a case-insensitive comparison would accept a different hash.
            return AllowedAppOrigins is not null && AllowedAppOrigins.Contains(origin, StringComparer.Ordinal);
        }
        if (!Uri.TryCreate(origin, UriKind.Absolute, out Uri? presented)
            || (presented.Scheme != Uri.UriSchemeHttps && presented.Scheme != Uri.UriSchemeHttp))
        {
            return false;
        }
        if (presented.AbsolutePath != "/" || !string.IsNullOrEmpty(presented.Query) || !string.IsNullOrEmpty(presented.Fragment) || !string.IsNullOrEmpty(presented.UserInfo))
        {
            // A browser origin is scheme://host[:port] and nothing else.
            return false;
        }
        foreach (string allowed in AllowedOrigins)
        {
            if (SameOrigin(allowed, presented))
            {
                return true;
            }
        }
        return false;
    }

    /// <summary>
    /// Returns whether an origin may complete a sign-in (an assertion): any origin <see cref="IsOriginAllowed"/>
    /// accepts, or an https origin that matches one of <see cref="RelatedOrigins"/> on scheme, host
    /// (case-insensitively) and port.
    /// </summary>
    /// <param name="origin">The origin from <c>clientDataJSON</c>.</param>
    public bool IsAssertionOriginAllowed(string? origin)
    {
        if (IsOriginAllowed(origin))
        {
            return true;
        }
        if (RelatedOrigins is null
            || string.IsNullOrEmpty(origin) || origin.Any(char.IsWhiteSpace)
            || !Uri.TryCreate(origin, UriKind.Absolute, out Uri? presented)
            || presented.Scheme != Uri.UriSchemeHttps
            || presented.AbsolutePath != "/" || !string.IsNullOrEmpty(presented.Query) || !string.IsNullOrEmpty(presented.Fragment) || !string.IsNullOrEmpty(presented.UserInfo))
        {
            // A related origin is an https origin and nothing else, even when the options were never validated.
            return false;
        }
        foreach (string related in RelatedOrigins)
        {
            if (SameOrigin(related, presented))
            {
                return true;
            }
        }
        return false;
    }

    private static bool SameOrigin(string? listed, Uri presented)
    {
        return listed is not null
            && Uri.TryCreate(listed, UriKind.Absolute, out Uri? listedUri)
            && string.Equals(listedUri.Scheme, presented.Scheme, StringComparison.OrdinalIgnoreCase)
            && string.Equals(listedUri.Host, presented.Host, StringComparison.OrdinalIgnoreCase)
            && listedUri.Port == presented.Port;
    }

    private static bool IsRegistrableSuffix(string host, string rpId)
    {
        return string.Equals(host, rpId, StringComparison.OrdinalIgnoreCase)
            || host.EndsWith("." + rpId, StringComparison.OrdinalIgnoreCase);
    }
}
