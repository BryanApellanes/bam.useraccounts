using Bam.Protocol.Data;
using Bam.Protocol.Data.Server;

namespace Bam.UserAccounts;

public class RegistrationResult : UserAccountResponse
{
    /// <summary>
    /// The message <c>UserAccountService</c> returns when the profile store refuses a handle that a person or an agent
    /// already holds. It doesn't name the reason; <see cref="HandleTaken"/> does, where the policy allows it.
    /// </summary>
    public const string RegistrationRefusedMessage = "Registration could not be completed";

    /// <summary>
    /// Gets or sets whether the registration was refused because a person or an agent already holds the handle
    /// (bam.useraccounts#99, #101). <c>UserAccountService</c> sets it only when the host's
    /// <c>SignUpPolicy.AllowHandleAvailabilityCheck</c> is on, the rule passkey sign-up follows; with the check off, the
    /// flag is withheld.
    /// <para>
    /// Withholding the flag doesn't make handles private. A valid registration that is refused still tells the caller
    /// the handle is unavailable, by its outcome. A host that must keep handles private keeps direct registration away
    /// from anonymous callers (see bamsvc#15).
    /// </para>
    /// </summary>
    public bool HandleTaken { get; set; }

    public AccountData? AccountData { get; set; }
    public IProfile? Profile { get; set; }
}
