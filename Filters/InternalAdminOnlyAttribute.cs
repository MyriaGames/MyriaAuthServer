using System.Net;
using System.Security.Cryptography;
using System.Text;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Mvc.Filters;
using Myria.Server.Auth.Services;

namespace Myria.Server.Auth.Filters
{
    // Same two independent gates AuthController.AdminResetPassword uses, as a reusable filter for
    // the whole operator API: the caller must be on loopback (this service is bound to 0.0.0.0, so
    // that isn't automatic) AND present the shared Admin:InternalSecret. Behind a same-host
    // reverse proxy, RemoteIpAddress is the real visitor's IP (resolved by the ForwardedHeaders
    // middleware, which only trusts X-Forwarded-For from loopback/configured proxies - see
    // Program.cs), so proxied internet clients never count as "on this machine".
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class InternalAdminOnlyAttribute : Attribute, IAuthorizationFilter
    {
        public void OnAuthorization(AuthorizationFilterContext context)
        {
            var http = context.HttpContext;
            var remoteIp = http.Connection.RemoteIpAddress;
            // "On this machine" = loopback, OR the peer address equals the address it connected TO
            // (the admin site reaching this service via its own public hostname/IP so the TLS
            // certificate matches). An off-box client can never have remote == local address.
            var localIp = http.Connection.LocalIpAddress;
            if (remoteIp is null || !(IPAddress.IsLoopback(remoteIp) || remoteIp.Equals(localIp)))
            {
                Deny(context, "not-on-this-machine");
                return;
            }

            var expected = http.RequestServices.GetRequiredService<IConfiguration>()["Admin:InternalSecret"];
            var provided = http.Request.Headers["X-Internal-Secret"].ToString();
            if (string.IsNullOrWhiteSpace(expected) || string.IsNullOrEmpty(provided) ||
                !CryptographicOperations.FixedTimeEquals(
                    Encoding.UTF8.GetBytes(provided), Encoding.UTF8.GetBytes(expected)))
            {
                Deny(context, string.IsNullOrEmpty(provided) ? "no-secret" : "wrong-secret");
                return;
            }

            // Reads (lists, lookups) happen on every admin-site page view; only changes are worth a line.
            if (!HttpMethods.IsGet(http.Request.Method))
                SecurityLog.Info(Logger(http), "auth.admin.call", null, "allowed", Describe(http));
        }

        // Security review 2026-11-26, A09 F1: a refused operator call (wrong secret, not from this machine)
        // used to leave no trace.
        private static void Deny(AuthorizationFilterContext context, string reason)
        {
            context.Result = new StatusCodeResult(StatusCodes.Status403Forbidden);
            SecurityLog.Warn(Logger(context.HttpContext), "auth.admin.denied", null, "refused",
                $"{reason};{Describe(context.HttpContext)}");
        }

        private static ILogger Logger(HttpContext http) =>
            http.RequestServices.GetRequiredService<ILoggerFactory>().CreateLogger("Myria.Server.Auth.Security");

        private static string Describe(HttpContext http) => $"{http.Request.Method}:{http.Request.Path}";
    }
}
