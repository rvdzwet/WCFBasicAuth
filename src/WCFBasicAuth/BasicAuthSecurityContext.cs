using System;
using System.Net;
using System.Security.Principal;
using System.Threading;

namespace WCFBasicAuth
{
    /// <summary>
    /// Provides access to the current Basic Authentication security context across WCF and ASP.NET boundaries.
    /// Uses <see cref="AsyncLocal{T}"/> to preserve context across asynchronous operations and thread hops.
    /// </summary>
    public class BasicAuthSecurityContext
    {
        private static readonly AsyncLocal<BasicAuthSecurityContext> _current = new AsyncLocal<BasicAuthSecurityContext>();

        /// <summary>
        /// Gets or sets the security context for the current logical execution flow.
        /// </summary>
        public static BasicAuthSecurityContext Current
        {
            get => _current.Value;
            set => _current.Value = value;
        }

        /// <summary>
        /// Gets the raw Authorization HTTP header string (e.g. "Basic Q09SUFx1c2VyOnBhc3M=") received on the inbound request.
        /// </summary>
        public string InboundAuthorizationHeader { get; set; }

        /// <summary>
        /// Gets the parsed network credential (username, password, domain) presented on the inbound request.
        /// Useful for downstream identity forwarding / delegation in East-West service calls.
        /// </summary>
        public NetworkCredential InboundCredential { get; set; }

        /// <summary>
        /// Gets the authenticated principal established by basic authentication or IIS native authentication.
        /// </summary>
        public IPrincipal Principal { get; set; }

        /// <summary>
        /// Gets a value indicating whether IIS validated the credentials natively at the OS/IIS level.
        /// </summary>
        public bool IsIisValidated { get; set; }
    }
}
