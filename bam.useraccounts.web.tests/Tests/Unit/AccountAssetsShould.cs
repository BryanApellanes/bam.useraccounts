using System.Net;
using System.Text.RegularExpressions;
using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.Extensions.FileProviders;

namespace Bam.UserAccounts.Web.Tests.Unit;

/// <summary>Versioned URLs for the account pages' script and stylesheet (bam.useraccounts#82).</summary>
[UnitTestMenu("AccountAssets Should", Selector = "aas")]
public class AccountAssetsShould : UnitTestMenuContainer
{
    public AccountAssetsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void VersionAnAssetByItsBytes()
    {
        When.A<string>("versions a file, the same bytes again, changed bytes, and a file the web root doesn't have",
            () =>
            {
                string root = Path.Combine(Path.GetTempPath(), "bam.useraccounts.web.tests", nameof(VersionAnAssetByItsBytes), Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(Path.Combine(root, "_content", "bam.useraccounts.web"));
                return root;
            },
            root =>
            {
                string file = Path.Combine(root, "_content", "bam.useraccounts.web", "passkeys.js");
                File.WriteAllText(file, "export const a = 1;");
                string first;
                string again;
                using (PhysicalFileProvider provider = new PhysicalFileProvider(root))
                {
                    first = AccountAssets.Versioned(provider, AccountRoutes.Module);
                    again = new AccountAssets(provider).Module;
                }
                File.WriteAllText(file, "export const a = 2;");
                string changed;
                string missing;
                using (PhysicalFileProvider provider = new PhysicalFileProvider(root))
                {
                    changed = AccountAssets.Versioned(provider, AccountRoutes.Module);
                    missing = AccountAssets.Versioned(provider, AccountRoutes.Stylesheet);
                }
                Directory.Delete(root, true);
                return new VersionsOutcome(first, again, changed, missing);
            })
        .TheTest
        .ShouldPass<VersionsOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the URL is the route with a version ({outcome.First})", Regex.IsMatch(outcome.First, "^" + Regex.Escape(AccountRoutes.Module) + "\\?v=[A-Za-z0-9_-]{" + AccountAssets.VersionLength + "}$"));
            because.ItsTrue("the same bytes give the same URL", outcome.Again == outcome.First);
            because.ItsTrue($"changed bytes give a new one ({outcome.Changed})", outcome.Changed != outcome.First && outcome.Changed.StartsWith(AccountRoutes.Module + "?v=", StringComparison.Ordinal));
            because.ItsTrue($"a file the web root doesn't have keeps its plain path ({outcome.Missing})", outcome.Missing == AccountRoutes.Stylesheet);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void PutTheVersionedUrlsInThePages()
    {
        When.A<AccountHost>("renders the sign-in page and fetches the script and stylesheet by the URLs it names, and by the plain paths",
            () => new AccountHost(),
            host =>
            {
                using (host)
                {
                    AccountReply page = host.Get("/account/signin");
                    string module = Attribute(page.Body, "script", "src");
                    string stylesheet = Attribute(page.Body, "link", "href");
                    AccountReply moduleReply = host.Get(module);
                    AccountReply stylesheetReply = host.Get(stylesheet);
                    // The expected URLs are versioned from the bytes the host served, written where a web root has them.
                    string served = Path.Combine(Path.GetTempPath(), "bam.useraccounts.web.tests", nameof(PutTheVersionedUrlsInThePages), Guid.NewGuid().ToString("N"));
                    string folder = Path.Combine(served, "_content", "bam.useraccounts.web");
                    Directory.CreateDirectory(folder);
                    File.WriteAllBytes(Path.Combine(folder, "passkeys.js"), moduleReply.Bytes);
                    File.WriteAllBytes(Path.Combine(folder, "account.css"), stylesheetReply.Bytes);
                    string expectedModule;
                    string expectedStylesheet;
                    using (PhysicalFileProvider provider = new PhysicalFileProvider(served))
                    {
                        expectedModule = AccountAssets.Versioned(provider, AccountRoutes.Module);
                        expectedStylesheet = AccountAssets.Versioned(provider, AccountRoutes.Stylesheet);
                    }
                    Directory.Delete(served, true);
                    return new PagesOutcome(module, stylesheet, expectedModule, expectedStylesheet,
                        moduleReply, stylesheetReply, host.Get(AccountRoutes.Module));
                }
            })
        .TheTest
        .ShouldPass<PagesOutcome>((because, _, outcome) =>
        {
            because.ItsTrue($"the page loads the script by its versioned URL ({outcome.Module})", outcome.Module == outcome.ExpectedModule && outcome.Module.Contains("?v=", StringComparison.Ordinal));
            because.ItsTrue($"and the stylesheet ({outcome.Stylesheet})", outcome.Stylesheet == outcome.ExpectedStylesheet && outcome.Stylesheet.Contains("?v=", StringComparison.Ordinal));
            because.ItsTrue($"the versioned script is served ({outcome.ModuleReply.Status})", outcome.ModuleReply.Status == HttpStatusCode.OK && outcome.ModuleReply.Body.Contains("export async function register", StringComparison.Ordinal));
            because.ItsTrue($"so is the versioned stylesheet ({outcome.StylesheetReply.Status})", outcome.StylesheetReply.Status == HttpStatusCode.OK);
            because.ItsTrue($"and the plain path still serves the script, for pages cached before this ({outcome.PlainReply.Status})", outcome.PlainReply.Status == HttpStatusCode.OK && outcome.PlainReply.Body == outcome.ModuleReply.Body);
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Attribute(string html, string element, string attribute)
    {
        Match match = Regex.Match(html, "<" + element + "[^>]*\\s" + attribute + "=\"(?<value>/_content/bam\\.useraccounts\\.web/[^\"]+)\"");
        return WebUtility.HtmlDecode(match.Groups["value"].Value);
    }

    private sealed record VersionsOutcome(string First, string Again, string Changed, string Missing);

    private sealed record PagesOutcome(string Module, string Stylesheet, string ExpectedModule, string ExpectedStylesheet, AccountReply ModuleReply, AccountReply StylesheetReply, AccountReply PlainReply);
}
