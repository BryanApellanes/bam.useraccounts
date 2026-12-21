using System.Security.Cryptography;
using Microsoft.Extensions.FileProviders;

namespace Bam.UserAccounts.Web;

/// <summary>
/// The account pages' script and stylesheet URLs, each with a version taken from the file's bytes
/// (bam.useraccounts#82).  A changed file gets a new URL, so a browser can't serve an older cached copy
/// in its place, and an unchanged one keeps its cache across deploys.  The hash is computed once, on first
/// use.  The unversioned paths still serve the same files (static files ignore the query), so a page
/// cached before this change still finds its script.
/// </summary>
public sealed class AccountAssets
{
    /// <summary>The query parameter that carries the version.</summary>
    public const string VersionParameter = "v";

    /// <summary>Characters of the hash used as the version: 64 bits, base64url.</summary>
    public const int VersionLength = 11;

    private readonly Lazy<string> _module;
    private readonly Lazy<string> _stylesheet;

    /// <summary>Reads the assets from <paramref name="webRoot"/>, the host's web root file provider.</summary>
    /// <param name="webRoot">The host's web root, which serves the class library's static web assets.</param>
    public AccountAssets(IFileProvider webRoot)
    {
        ArgumentNullException.ThrowIfNull(webRoot);
        _module = new Lazy<string>(() => Versioned(webRoot, AccountRoutes.Module));
        _stylesheet = new Lazy<string>(() => Versioned(webRoot, AccountRoutes.Stylesheet));
    }

    /// <summary>The browser module's URL, with its version.</summary>
    public string Module => _module.Value;

    /// <summary>The stylesheet's URL, with its version.</summary>
    public string Stylesheet => _stylesheet.Value;

    /// <summary>
    /// <paramref name="route"/> with <c>?v=</c> and the first <see cref="VersionLength"/> characters of the
    /// base64url SHA-256 of the file's bytes, or <paramref name="route"/> unchanged when the web root
    /// doesn't have the file (a host that serves the assets some other way still gets a working URL).
    /// </summary>
    /// <param name="webRoot">The web root.</param>
    /// <param name="route">The asset's site-relative path, starting with <c>/</c>.</param>
    /// <returns>The URL to put in the page.</returns>
    public static string Versioned(IFileProvider webRoot, string route)
    {
        ArgumentNullException.ThrowIfNull(webRoot);
        ArgumentNullException.ThrowIfNull(route);
        IFileInfo file = webRoot.GetFileInfo(route.TrimStart('/'));
        if (!file.Exists || file.IsDirectory)
        {
            return route;
        }
        using Stream stream = file.CreateReadStream();
        byte[] hash = SHA256.HashData(stream);
        string version = Convert.ToBase64String(hash).TrimEnd('=').Replace('+', '-').Replace('/', '_')[..VersionLength];
        return route + "?" + VersionParameter + "=" + version;
    }
}
