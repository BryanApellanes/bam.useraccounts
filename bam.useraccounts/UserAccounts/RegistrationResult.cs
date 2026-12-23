using Bam.Protocol.Data;
using Bam.Protocol.Data.Server;

namespace Bam.UserAccounts;

public class RegistrationResult : UserAccountResponse
{
    /// <summary>
    /// The message a refused registration carries. It's the same for a taken handle as for any other store refusal,
    /// so an anonymous caller can't use it to learn which handles exist. A caller whose policy allows availability
    /// checks can read <see cref="HandleTaken"/> instead.
    /// </summary>
    public const string RegistrationRefusedMessage = "Registration could not be completed";

    /// <summary>
    /// Gets or sets whether the registration was refused because a person or an agent already holds the handle
    /// (bam.useraccounts#99, #101).
    /// </summary>
    public bool HandleTaken { get; set; }

    public AccountData? AccountData { get; set; }
    public IProfile? Profile { get; set; }
}
