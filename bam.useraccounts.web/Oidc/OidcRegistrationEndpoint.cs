using System.Text;
using Bam.Logging;
using Bam.UserAccounts.Oidc;
using Microsoft.AspNetCore.Http;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace Bam.UserAccounts.Web.Oidc;

/// <summary>
/// <c>POST /oauth/register</c> (RFC 7591, bam.useraccounts#113): open self-registration with the owner's limits.  It
/// counts the request against the daily limits first, reads at most <see cref="MaxBodyBytes"/> of JSON, and hands the
/// metadata to <see cref="ClientRegistration"/>.  It answers any origin without credentials, like the metadata
/// documents, so a browser-based MCP client can register; nothing here reads a cookie.
/// </summary>
public static class OidcRegistrationEndpoint
{
    /// <summary>The largest request body read.</summary>
    public const int MaxBodyBytes = 16 * 1024;

    private static readonly JsonSerializerSettings Settings = new JsonSerializerSettings { NullValueHandling = NullValueHandling.Ignore };

    private static readonly JsonSerializer Reader = JsonSerializer.Create(new JsonSerializerSettings
    {
        MissingMemberHandling = MissingMemberHandling.Ignore,
        MaxDepth = 8,
        DateParseHandling = DateParseHandling.None
    });

    /// <summary>Registers a client.</summary>
    /// <param name="context">The request.</param>
    /// <param name="registration">The registration.</param>
    /// <param name="limits">The daily limits.</param>
    /// <returns>201 with the client information, or an RFC 7591 error.</returns>
    public static async Task<IResult> RegisterAsync(HttpContext context, ClientRegistration registration, OidcRequestLimits limits)
    {
        Headers(context);
        if (!limits.TryRegisterFrom(context))
        {
            return Limited(context);
        }
        if (!(context.Request.ContentType ?? string.Empty).StartsWith("application/json", StringComparison.OrdinalIgnoreCase))
        {
            return Error(StatusCodes.Status400BadRequest, ClientRegistrationPolicy.InvalidClientMetadata, "Send the metadata as application/json.");
        }
        if (context.Request.ContentLength > MaxBodyBytes)
        {
            return Error(StatusCodes.Status413PayloadTooLarge, ClientRegistrationPolicy.InvalidClientMetadata, $"The metadata must be at most {MaxBodyBytes} bytes.");
        }
        byte[]? body = await ReadBodyAsync(context);
        if (body is null)
        {
            return Error(StatusCodes.Status413PayloadTooLarge, ClientRegistrationPolicy.InvalidClientMetadata, $"The metadata must be at most {MaxBodyBytes} bytes.");
        }
        ClientRegistrationRequest? request;
        try
        {
            using JsonTextReader reader = new JsonTextReader(new StringReader(new UTF8Encoding(false, true).GetString(body)));
            JToken token = JToken.ReadFrom(reader, new JsonLoadSettings { DuplicatePropertyNameHandling = DuplicatePropertyNameHandling.Error });
            request = token.Type == JTokenType.Object ? token.ToObject<ClientRegistrationRequest>(Reader) : null;
        }
        catch (Exception e) when (e is JsonException or DecoderFallbackException or ArgumentException or InvalidCastException or FormatException)
        {
            request = null;
        }
        if (request is null)
        {
            return Error(StatusCodes.Status400BadRequest, ClientRegistrationPolicy.InvalidClientMetadata, "The metadata must be a JSON object with the RFC 7591 field types.");
        }
        ClientRegistrationResult result;
        try
        {
            result = registration.Register(request, limits.TryAcceptRegistration);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // The store failed: fixed text, never the message.
            Log.Warn("OpenID client registration failed: {0}", e.GetType().Name);
            context.Response.Headers.RetryAfter = "5";
            return Error(StatusCodes.Status503ServiceUnavailable, "temporarily_unavailable", "Try again shortly.");
        }
        if (result.Limited)
        {
            return Limited(context);
        }
        if (result.Registered is null)
        {
            return Error(StatusCodes.Status400BadRequest, result.Refused!.Error, result.Refused.Description);
        }
        return Results.Content(JsonConvert.SerializeObject(result.Registered, Settings), "application/json", Encoding.UTF8, StatusCodes.Status201Created);
    }

    private static IResult Limited(HttpContext context)
    {
        context.Response.Headers.RetryAfter = ((int)OidcRequestLimits.RegistrationWindow.TotalSeconds).ToString(System.Globalization.CultureInfo.InvariantCulture);
        return Error(StatusCodes.Status429TooManyRequests, "temporarily_unavailable", "Too many registrations; try again tomorrow.");
    }

    /// <summary>The CORS preflight for <see cref="RegisterAsync"/>.</summary>
    /// <param name="context">The request.</param>
    /// <returns>204.</returns>
    public static IResult Preflight(HttpContext context)
    {
        Headers(context);
        context.Response.Headers.AccessControlAllowMethods = "POST";
        context.Response.Headers.AccessControlAllowHeaders = "content-type";
        context.Response.Headers.AccessControlMaxAge = "600";
        return Results.NoContent();
    }

    private static void Headers(HttpContext context)
    {
        context.Response.Headers.CacheControl = "no-store";
        context.Response.Headers.AccessControlAllowOrigin = "*";
        context.Response.Headers.XContentTypeOptions = "nosniff";
    }

    // Reads the body up to the limit; null when it's longer, so a missing or false Content-Length can't get past it.
    private static async Task<byte[]?> ReadBodyAsync(HttpContext context)
    {
        byte[] buffer = new byte[MaxBodyBytes + 1];
        int total = 0;
        while (total < buffer.Length)
        {
            int read = await context.Request.Body.ReadAsync(buffer.AsMemory(total, buffer.Length - total), context.RequestAborted);
            if (read == 0)
            {
                break;
            }
            total += read;
        }
        return total > MaxBodyBytes ? null : buffer.AsSpan(0, total).ToArray();
    }

    private static IResult Error(int status, string error, string description)
    {
        string json = JsonConvert.SerializeObject(new RegistrationErrorBody(error, description));
        return Results.Content(json, "application/json", Encoding.UTF8, status);
    }

    private sealed record RegistrationErrorBody([property: JsonProperty("error")] string Error, [property: JsonProperty("error_description")] string ErrorDescription);
}
