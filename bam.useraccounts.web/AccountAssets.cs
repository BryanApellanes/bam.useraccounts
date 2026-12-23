using System.Reflection;
using System.Security.Cryptography;
using Microsoft.Extensions.FileProviders;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The URLs the account pages load the browser module and stylesheet from, each with a version in its query
/// (<c>?v=</c>) taken from the file's content (bam.useraccounts#82).  A deploy that changes a file changes its URL,
/// so no browser or proxy can serve a copy cached under the old one in its place: a script from before a wire
/// change, such as bam.useraccounts#79's registration ceremony id, would otherwise refuse sign-up until it expired.
/// </summary>
public sealed class AccountAssets
{
    /// <summary>Hex characters of the content hash kept in the version: 64 bits, plenty to tell releases apart.</summary>
    public const int VersionLength = 16;

    /// <summary>Builds the URLs from the files as the host serves them.</summary>
    /// <param name="module">The module's version.</param>
    /// <param name="stylesheet">The stylesheet's version.</param>
    public AccountAssets(string module, string stylesheet)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(module);
        ArgumentException.ThrowIfNullOrWhiteSpace(stylesheet);
        ModuleVersion = module;
        StylesheetVersion = stylesheet;
    }

    /// <summary>The module's version: its content hash, or the library's version when the host can't read the file.</summary>
    public string ModuleVersion { get; }

    /// <summary>The stylesheet's version, the same way.</summary>
    public string StylesheetVersion { get; }

    /// <summary>The module's URL, <see cref="AccountRoutes.Module"/> with its version.</summary>
    public string Module => AccountRoutes.Module + "?v=" + ModuleVersion;

    /// <summary>The stylesheet's URL, <see cref="AccountRoutes.Stylesheet"/> with its version.</summary>
    public string Stylesheet => AccountRoutes.Stylesheet + "?v=" + StylesheetVersion;

    /// <summary>
    /// Reads both files through the host's web root (which serves the class library's static web assets under
    /// <c>_content</c>) and versions each by a SHA-256 of its bytes.  A file the host can't read falls back to
    /// the library's informational version, which still changes with each release.
    /// </summary>
    /// <param name="webRoot">The host's web-root file provider.</param>
    /// <returns>The versioned URLs.</returns>
    public static AccountAssets From(IFileProvider webRoot)
    {
        ArgumentNullException.ThrowIfNull(webRoot);
        return new AccountAssets(VersionOf(webRoot, AccountRoutes.Module), VersionOf(webRoot, AccountRoutes.Stylesheet));
    }

    /// <summary>The version a file gets: the start of its SHA-256 in lower-case hex, or the library's version.</summary>
    /// <param name="webRoot">The host's web-root file provider.</param>
    /// <param name="route">The file's route, rooted at the web root.</param>
    /// <returns>The version.</returns>
    public static string VersionOf(IFileProvider webRoot, string route)
    {
        IFileInfo file = webRoot.GetFileInfo(route.TrimStart('/'));
        if (!file.Exists || file.IsDirectory)
        {
            return LibraryVersion;
        }
        using Stream stream = file.CreateReadStream();
        byte[] hash = SHA256.HashData(stream);
        return Convert.ToHexString(hash).ToLowerInvariant().Substring(0, VersionLength);
    }

    /// <summary>The library's informational version, made safe for a query string; "0" when there is none.</summary>
    public static string LibraryVersion { get; } = QuerySafe(typeof(AccountAssets).Assembly.GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion);

    private static string QuerySafe(string? version)
    {
        string kept = new string((version ?? string.Empty).Where(character => char.IsAsciiLetterOrDigit(character) || character == '.' || character == '-').ToArray());
        return kept.Length == 0 ? "0" : kept;
    }
}
