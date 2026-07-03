using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Principal;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.ServiceModel.Dispatcher;
using System.ServiceModel.Security;
using System.Text;
using System.Threading;
using System.Web;
using System.IdentityModel.Policy;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;
using WCFBasicAuth.Security;

namespace WCFBasicAuth.Inspectors
{
    /// <summary>
    /// WCF Dispatch Message Inspector that intercepts inbound service calls, extracts and validates
    /// Basic Authentication HTTP headers, supports native IIS Basic Auth validation, and configures
    /// the .NET security principal across WCF and ASP.NET contexts.
    /// </summary>
    public class BasicAuthDispatchMessageInspector : IDispatchMessageInspector
    {
        private readonly IBasicAuthValidator _validator;
        private readonly IBasicAuthLogger _logger;
        private readonly IBasicAuthAuthorizer _authorizer;
        private readonly string _realm;

        public BasicAuthDispatchMessageInspector(IBasicAuthValidator validator, IBasicAuthLogger logger, string realm = "EnterpriseWCF", IBasicAuthAuthorizer authorizer = null)
        {
            _validator = validator ?? throw new ArgumentNullException(nameof(validator));
            _logger = logger ?? throw new ArgumentNullException(nameof(logger));
            _realm = string.IsNullOrWhiteSpace(realm) ? "EnterpriseWCF" : realm;
            _authorizer = authorizer ?? new DefaultBasicAuthAuthorizer();
        }

        public object AfterReceiveRequest(ref Message request, IClientChannel channel, InstanceContext instanceContext)
        {
            string endpoint = request?.Headers?.Action ?? request?.Headers?.To?.ToString() ?? "UnknownEndpoint";
            string clientIp = GetClientIp(request);

            // 1. Check if IIS has already validated credentials natively (OS / IIS level Basic or Windows Auth)
            if (HttpContext.Current != null && HttpContext.Current.User != null && HttpContext.Current.User.Identity.IsAuthenticated)
            {
                var iisPrincipal = HttpContext.Current.User;
                string iisUser = iisPrincipal.Identity.Name;

                if (!_authorizer.Authorize(iisPrincipal, endpoint))
                {
                    _logger.LogFailure(iisUser, endpoint, clientIp, "Access denied: caller not authorized for this service endpoint.");
                    RejectAuthorization("Access denied: caller is not authorized to access this service endpoint.");
                    return 403;
                }

                // Establish WCF and thread security context from IIS native validation
                SetPrincipalContext(iisPrincipal, ref request, isIisValidated: true);
                _logger.LogSuccess(iisUser, endpoint, clientIp);
                return true; // Correlation state indicating success
            }

            // 2. Check for HTTP Authorization header in WCF message properties
            if (request.Properties.TryGetValue(HttpRequestMessageProperty.Name, out var propObj) && propObj is HttpRequestMessageProperty httpProp)
            {
                string authHeader = httpProp.Headers["Authorization"];
                if (!string.IsNullOrWhiteSpace(authHeader) && authHeader.StartsWith("Basic ", StringComparison.OrdinalIgnoreCase))
                {
                    string base64Credentials = authHeader.Substring("Basic ".Length).Trim();
                    try
                    {
                        byte[] credentialBytes = Convert.FromBase64String(base64Credentials);
                        string credentials = Encoding.UTF8.GetString(credentialBytes);
                        int colonIdx = credentials.IndexOf(':');

                        if (colonIdx > 0)
                        {
                            string username = credentials.Substring(0, colonIdx);
                            string password = credentials.Substring(colonIdx + 1);

                            // Store raw header and parsed credential in async local context for East-West forwarding
                            var securityContext = new BasicAuthSecurityContext
                            {
                                InboundAuthorizationHeader = authHeader,
                                InboundCredential = ParseCredential(username, password),
                                IsIisValidated = false
                            };
                            BasicAuthSecurityContext.Current = securityContext;

                            // 3. Validate via IBasicAuthValidator (e.g. Active Directory or AppSettings)
                            if (_validator.Validate(username, password, out IPrincipal principal))
                            {
                                if (!_authorizer.Authorize(principal, endpoint))
                                {
                                    _logger.LogFailure(username, endpoint, clientIp, "Access denied: caller not authorized for this service endpoint.");
                                    RejectAuthorization("Access denied: caller is not authorized to access this service endpoint.");
                                    return 403;
                                }

                                securityContext.Principal = principal;
                                SetPrincipalContext(principal, ref request, isIisValidated: false);
                                _logger.LogSuccess(username, endpoint, clientIp);
                                return true;
                            }
                            else
                            {
                                _logger.LogFailure(username, endpoint, clientIp, "Invalid username or password.");
                                RejectRequest("Invalid credentials.");
                                return false;
                            }
                        }
                    }
                    catch (FormatException)
                    {
                        _logger.LogFailure("Unknown", endpoint, clientIp, "Malformed Base64 authorization header.");
                        RejectRequest("Malformed Base64 authorization header.");
                        return false;
                    }
                }
            }

            // 4. Missing Authorization header
            _logger.LogFailure("Anonymous", endpoint, clientIp, "Missing HTTP Authorization header.");
            RejectRequest("Authentication required.");
            return false;
        }

        public void BeforeSendReply(ref Message reply, object correlationState)
        {
            // If correlationState is false, authentication failed; ensure HTTP 401 is sent on the WCF reply message
            if (correlationState is bool success && !success)
            {
                if (reply == null)
                {
                    reply = Message.CreateMessage(MessageVersion.None, null);
                }

                HttpResponseMessageProperty httpReplyProp;
                if (reply.Properties.TryGetValue(HttpResponseMessageProperty.Name, out var propObj) && propObj is HttpResponseMessageProperty prop)
                {
                    httpReplyProp = prop;
                }
                else
                {
                    httpReplyProp = new HttpResponseMessageProperty();
                    reply.Properties[HttpResponseMessageProperty.Name] = httpReplyProp;
                }

                httpReplyProp.StatusCode = HttpStatusCode.Unauthorized;
                httpReplyProp.StatusDescription = "Unauthorized";
                httpReplyProp.Headers["WWW-Authenticate"] = $"Basic realm=\"{_realm}\"";
            }
            else if (correlationState is int statusCode && statusCode == 403)
            {
                if (reply == null)
                {
                    reply = Message.CreateMessage(MessageVersion.None, null);
                }

                HttpResponseMessageProperty httpReplyProp;
                if (reply.Properties.TryGetValue(HttpResponseMessageProperty.Name, out var propObj) && propObj is HttpResponseMessageProperty prop)
                {
                    httpReplyProp = prop;
                }
                else
                {
                    httpReplyProp = new HttpResponseMessageProperty();
                    reply.Properties[HttpResponseMessageProperty.Name] = httpReplyProp;
                }

                httpReplyProp.StatusCode = HttpStatusCode.Forbidden;
                httpReplyProp.StatusDescription = "Forbidden";
            }
        }

        private void SetPrincipalContext(IPrincipal principal, ref Message request, bool isIisValidated)
        {
            Thread.CurrentPrincipal = principal;
            if (HttpContext.Current != null)
            {
                HttpContext.Current.User = principal;
            }

            // Configure WCF ServiceSecurityContext
            var policy = new BasicAuthAuthorizationPolicy(principal);
            var policies = new List<IAuthorizationPolicy> { policy }.AsReadOnly();
            var securityContext = new ServiceSecurityContext(policies);

            SecurityMessageProperty secProp = request.Properties.Security ?? new SecurityMessageProperty();
            secProp.ServiceSecurityContext = securityContext;
            request.Properties.Security = secProp;

            if (BasicAuthSecurityContext.Current == null)
            {
                BasicAuthSecurityContext.Current = new BasicAuthSecurityContext();
            }
            BasicAuthSecurityContext.Current.Principal = principal;
            BasicAuthSecurityContext.Current.IsIisValidated = isIisValidated;
        }

        private void RejectRequest(string reason)
        {
            if (HttpContext.Current != null && HttpContext.Current.Response != null)
            {
                try
                {
                    HttpContext.Current.Response.StatusCode = 401;
                    HttpContext.Current.Response.StatusDescription = "Unauthorized";
                    HttpContext.Current.Response.AddHeader("WWW-Authenticate", $"Basic realm=\"{_realm}\"");
                    HttpContext.Current.Response.End();
                }
                catch (ThreadAbortException)
                {
                    // Response.End() throws ThreadAbortException in ASP.NET; let it propagate to terminate pipeline
                    throw;
                }
                catch (Exception)
                {
                    // Fallback to WCF UnauthorizedAccessException if Response.End fails
                }
            }

            throw new UnauthorizedAccessException($"[HTTP 401] {reason} Realm: '{_realm}'");
        }

        private void RejectAuthorization(string reason)
        {
            if (HttpContext.Current != null && HttpContext.Current.Response != null)
            {
                try
                {
                    HttpContext.Current.Response.StatusCode = 403;
                    HttpContext.Current.Response.StatusDescription = "Forbidden";
                    HttpContext.Current.Response.Write(reason);
                    HttpContext.Current.Response.End();
                }
                catch (ThreadAbortException)
                {
                    throw;
                }
                catch (Exception)
                {
                }
            }

            throw new UnauthorizedAccessException($"[HTTP 403] {reason}");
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

        private string GetClientIp(Message request)
        {
            if (request.Properties.TryGetValue(RemoteEndpointMessageProperty.Name, out var propObj) && propObj is RemoteEndpointMessageProperty endpointProp)
            {
                return endpointProp.Address;
            }
            if (HttpContext.Current != null && HttpContext.Current.Request != null)
            {
                return HttpContext.Current.Request.UserHostAddress ?? "Local";
            }
            return "Unknown";
        }
    }
}
