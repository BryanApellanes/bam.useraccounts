using Bam.Protocol.Data;
using Bam.Protocol.Data.Server;

namespace Bam.UserAccounts;

public class RegistrationResult : UserAccountResponse
{
    /// <summary>
    /// The message a refused registration carries. It's the same for a taken handle as for any other store refusal,
    /// so it never says which handles exist. <see cref="HandleTaken"/> carries that, only where the policy allows it.
    /// </summary>
    public const string RegistrationRefusedMessage = "Registration could not be completed";

    /// <summary>
    /// Gets or sets whether the registration was refused because a person or an agent already holds the handle
    /// (bam.useraccounts#99, #101). <c>UserAccountService</c> sets it only when the host's
    /// <c>SignUpPolicy.AllowHandleAvailabilityCheck</c> is on, the same rule passkey sign-up follows; with the check off,
    /// a taken handle is indistinguishable from any other refusal.
    /// </summary>
    public bool HandleTaken { get; set; }

    public AccountData? AccountData { get; set; }
    public IProfile? Profile { get; set; }
}
