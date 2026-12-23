using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Bam.DependencyInjection;
using Bam.Test;
using Bam.UserAccounts.Web.Tests.TestClasses;
using Microsoft.Extensions.FileProviders;

namespace Bam.UserAccounts.Web.Tests.Unit;

[UnitTestMenu("AccountAssets Should", Selector = "aass")]
public class AccountAssetsShould : UnitTestMenuContainer
{
    public AccountAssetsShould(ServiceRegistry serviceRegistry) : base(serviceRegistry) { }

    [UnitTest]
    public void LoadTheModuleAndStylesheetUnderTheirContentVersion()
    {
        When.A<AccountHost>("renders the sign-up page and fetches the URLs it names", () => new AccountHost(), (host) =>
        {
            try
            {
                AccountReply page = host.Get("/account/signup");
                string module = Regex.Match(page.Body, "src=\"(/_content/bam\\.useraccounts\\.web/passkeys\\.js\\?v=[^\"]*)\"").Groups[1].Value;
                string stylesheet = Regex.Match(page.Body, "href=\"(/_content/bam\\.useraccounts\\.web/account\\.css\\?v=[^\"]*)\"").Groups[1].Value;
                AccountReply moduleReply = host.Get(module.Length == 0 ? AccountRoutes.Module : module);
                AccountReply stylesheetReply = host.Get(stylesheet.Length == 0 ? AccountRoutes.Stylesheet : stylesheet);
                string expected = Hash(File.ReadAllBytes(Path.Combine(AppContext.BaseDirectory, "BrowserModule", "passkeys.js")));
                return new PageOutcome(module, stylesheet, moduleReply, stylesheetReply, expected);
            }
            finally
            {
                host.Dispose();
            }
        })
        .TheTest
        .ShouldPass<PageOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the page loads the module under its content hash ({outcome.Module}, expected v={outcome.ExpectedModuleVersion})",
                outcome.Module == AccountRoutes.Module + "?v=" + outcome.ExpectedModuleVersion);
            because.ItsTrue($"and the stylesheet under a version of the same shape ({outcome.Stylesheet})", Regex.IsMatch(outcome.Stylesheet, "\\?v=[0-9a-f]{16}$"));
            because.ItsTrue($"both versioned URLs are served ({outcome.ModuleReply.Status} {outcome.ModuleReply.MediaType} | {outcome.StylesheetReply.Status} {outcome.StylesheetReply.MediaType})",
                outcome.ModuleReply.Status == HttpStatusCode.OK && outcome.ModuleReply.MediaType == "text/javascript"
                && outcome.StylesheetReply.Status == HttpStatusCode.OK && outcome.StylesheetReply.MediaType == "text/css");
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    [UnitTest]
    public void ChangeTheVersionWhenTheFileChanges()
    {
        When.A<string>("versions a module, changes it, then removes it", () => Directory.CreateTempSubdirectory("account-assets-").FullName, (root) =>
        {
            try
            {
                string folder = Path.Combine(root, "_content", "bam.useraccounts.web");
                Directory.CreateDirectory(folder);
                string module = Path.Combine(folder, "passkeys.js");
                File.WriteAllBytes(module, Encoding.UTF8.GetBytes("export const wire = 1;"));
                string first;
                string again;
                string changed;
                AccountAssets assets;
                using (PhysicalFileProvider provider = new PhysicalFileProvider(root))
                {
                    first = AccountAssets.VersionOf(provider, AccountRoutes.Module);
                    again = AccountAssets.VersionOf(provider, AccountRoutes.Module);
                }
                File.WriteAllBytes(module, Encoding.UTF8.GetBytes("export const wire = 2;"));
                using (PhysicalFileProvider provider = new PhysicalFileProvider(root))
                {
                    changed = AccountAssets.VersionOf(provider, AccountRoutes.Module);
                    assets = AccountAssets.From(provider);
                }
                File.Delete(module);
                string missing;
                using (PhysicalFileProvider provider = new PhysicalFileProvider(root))
                {
                    missing = AccountAssets.VersionOf(provider, AccountRoutes.Module);
                }
                return new VersionOutcome(first, again, changed, missing, assets, Hash(Encoding.UTF8.GetBytes("export const wire = 2;")));
            }
            finally
            {
                Directory.Delete(root, true);
            }
        })
        .TheTest
        .ShouldPass<VersionOutcome>((because, outcome) =>
        {
            because.ItsTrue($"the same bytes give the same version ({outcome.First})", outcome.First == outcome.Again && Regex.IsMatch(outcome.First, "^[0-9a-f]{16}$"));
            because.ItsTrue($"changed bytes give a new one ({outcome.Changed})", outcome.Changed != outcome.First && outcome.Changed == outcome.ExpectedChanged);
            because.ItsTrue($"the module URL carries it ({outcome.Assets.Module})", outcome.Assets.Module == AccountRoutes.Module + "?v=" + outcome.Changed);
            because.ItsTrue($"a file the host can't read falls back to the library's version ({outcome.Missing} | {outcome.Assets.Stylesheet})",
                outcome.Missing == AccountAssets.LibraryVersion && outcome.Assets.StylesheetVersion == AccountAssets.LibraryVersion);
            because.ItsTrue($"which is safe in a query string ({AccountAssets.LibraryVersion})", Regex.IsMatch(AccountAssets.LibraryVersion, "^[A-Za-z0-9.-]+$"));
        })
        .SoBeHappy()
        .UnlessItFailed();
    }

    private static string Hash(byte[] bytes)
    {
        return Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant().Substring(0, AccountAssets.VersionLength);
    }

    private sealed record PageOutcome(string Module, string Stylesheet, AccountReply ModuleReply, AccountReply StylesheetReply, string ExpectedModuleVersion);

    private sealed record VersionOutcome(string First, string Again, string Changed, string Missing, AccountAssets Assets, string ExpectedChanged);
}
