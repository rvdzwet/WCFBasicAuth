using System;
using System.Net;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Web;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;
using WCFBasicAuth.Security;

namespace WCFBasicAuth.Modules
{
    /// <summary>
    /// ASP.NET HTTP Module that intercepts incoming requests at the IIS pipeline level.
    /// Supports native IIS authentication validation check, Active Directory fallback validation, and service authorization.
    /// </summary>
    public class BasicAuthHttpModule : IHttpModule
    {
        private static IBasicAuthValidator _validator;
        private static IBasicAuthLogger _logger;
        private static IBasicAuthAuthorizer _authorizer;
        private static string _realm = "EnterpriseWCF";

        /// <summary>
        /// Programmatically configures the global validator, logger, and authorizer for the HTTP module.
        /// If not called, defaults to <see cref="ActiveDirectoryBasicAuthValidator"/>, <see cref="TraceSourceBasicAuthLogger"/>, and <see cref="DefaultBasicAuthAuthorizer"/>.
        /// </summary>
        public static void Configure(IBasicAuthValidator validator, IBasicAuthLogger logger, string realm = "EnterpriseWCF", IBasicAuthAuthorizer authorizer = null)
        {
            _validator = validator;
            _logger = logger;
            _authorizer = authorizer;
            if (!string.IsNullOrWhiteSpace(realm)) _realm = realm;
        }

        public void Init(HttpApplication context)
        {
            context.AuthenticateRequest += OnAuthenticateRequest;
            context.EndRequest += OnEndRequest;
        }

        private void OnAuthenticateRequest(object sender, EventArgs e)
        {
            var app = (HttpApplication)sender;
            var context = app.Context;

            if (context == null || context.Request == null) return;

            string endpoint = context.Request.Path;
            string clientIp = context.Request.UserHostAddress ?? "Unknown";

            // 1. Check if IIS validated credentials natively
            if (context.User != null && context.User.Identity.IsAuthenticated)
            {
                if (!GetAuthorizer().Authorize(context.User, endpoint))
                {
                    GetLogger().LogFailure(context.User.Identity.Name, endpoint, clientIp, "Access denied: caller not authorized for this endpoint.");
                    RejectAuthorization(context, "Access denied: caller is not authorized to access this service endpoint.");
                    return;
                }

                Thread.CurrentPrincipal = context.User;
                BasicAuthSecurityContext.Current = new BasicAuthSecurityContext
                {
                    Principal = context.User,
                    IsIisValidated = true
                };
                GetLogger().LogSuccess(context.User.Identity.Name, endpoint, clientIp);
                return;
            }

            // 2. Check Authorization HTTP Header
            string authHeader = context.Request.Headers["Authorization"];
            if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
            {
                string base64Creds = authHeader.Substring("Basic ".Length).Trim();
                try
                {
                    byte[] bytes = Convert.FromBase64String(base64Creds);
                    string credentials = Encoding.UTF8.GetString(bytes);
                    int colonIdx = credentials.IndexOf(':');

                    if (colonIdx > 0)
                    {
                        string username = credentials.Substring(0, colonIdx);
                        string password = credentials.Substring(colonIdx + 1);

                        var validator = GetValidator();
                        if (validator.Validate(username, password, out IPrincipal principal))
                        {
                            if (!GetAuthorizer().Authorize(principal, endpoint))
                            {
                                GetLogger().LogFailure(username, endpoint, clientIp, "Access denied: caller not authorized for this endpoint.");
                                RejectAuthorization(context, "Access denied: caller is not authorized to access this service endpoint.");
                                return;
                            }

                            context.User = principal;
                            Thread.CurrentPrincipal = principal;

                            BasicAuthSecurityContext.Current = new BasicAuthSecurityContext
                            {
                                InboundAuthorizationHeader = authHeader,
                                InboundCredential = ParseCredential(username, password),
                                Principal = principal,
                                IsIisValidated = false
                            };

                            GetLogger().LogSuccess(username, endpoint, clientIp);
                            return;
                        }
                        else
                        {
                            GetLogger().LogFailure(username, endpoint, clientIp, "Invalid credentials in HTTP Module.");
                            RejectRequest(context, "Invalid credentials.");
                            return;
                        }
                    }
                }
                catch (FormatException)
                {
                    GetLogger().LogFailure("Unknown", endpoint, clientIp, "Malformed Base64 authorization header.");
                    RejectRequest(context, "Malformed Base64 header.");
                    return;
                }
            }

            // If no header, we do not reject here immediately unless anonymous access is disabled or required by WCF;
            // WCF DispatchMessageInspector or EndRequest will issue 401 if needed.
        }

        private void OnEndRequest(object sender, EventArgs e)
        {
            var app = (HttpApplication)sender;
            var context = app.Context;

            if (context != null && context.Response != null && context.Response.StatusCode == 401)
            {
                if (string.IsNullOrEmpty(context.Response.Headers["WWW-Authenticate"]))
                {
                    context.Response.AddHeader("WWW-Authenticate", $"Basic realm=\"{_realm}\"");
                }
            }
        }

        private void RejectRequest(HttpContext context, string reason)
        {
            context.Response.StatusCode = 401;
            context.Response.StatusDescription = "Unauthorized";
            context.Response.AddHeader("WWW-Authenticate", $"Basic realm=\"{_realm}\"");
            context.ApplicationInstance.CompleteRequest();
        }

        private void RejectAuthorization(HttpContext context, string reason)
        {
            context.Response.StatusCode = 403;
            context.Response.StatusDescription = "Forbidden";
            context.Response.Write(reason);
            context.ApplicationInstance.CompleteRequest();
        }

        private NetworkCredential ParseCredential(string username, string password)
        {
            int slashIdx = username.IndexOf('\\');
            if (slashIdx >= 0)
            {
                return new NetworkCredential(username.Substring(slashIdx + 1), password, username.Substring(0, slashIdx));
            }
            return new NetworkCredential(username, password);
        }

        private IBasicAuthValidator GetValidator()
        {
            return _validator ?? (_validator = new ActiveDirectoryBasicAuthValidator());
        }

        private IBasicAuthLogger GetLogger()
        {
            return _logger ?? (_logger = new TraceSourceBasicAuthLogger());
        }

        private IBasicAuthAuthorizer GetAuthorizer()
        {
            return _authorizer ?? (_authorizer = new DefaultBasicAuthAuthorizer());
        }

        public void Dispose()
        {
        }
    }
}
