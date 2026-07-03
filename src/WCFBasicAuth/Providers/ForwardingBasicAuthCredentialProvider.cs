using System;
using System.Net;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// An implementation of <see cref="IBasicAuthCredentialProvider"/> that automatically forwards
    /// the inbound caller's credential to outbound East-West service calls (Impersonation / Delegation).
    /// If no inbound credential is present in the current execution context, falls back to a secondary provider.
    /// </summary>
    public class ForwardingBasicAuthCredentialProvider : IBasicAuthCredentialProvider
    {
        private readonly IBasicAuthCredentialProvider _fallbackProvider;

        /// <summary>
        /// Initializes a new instance of <see cref="ForwardingBasicAuthCredentialProvider"/> with an optional fallback provider.
        /// </summary>
        /// <param name="fallbackProvider">The fallback credential provider to use if no inbound credential is available in the current thread context.</param>
        public ForwardingBasicAuthCredentialProvider(IBasicAuthCredentialProvider fallbackProvider = null)
        {
            _fallbackProvider = fallbackProvider;
        }

        public NetworkCredential GetCredential(Uri targetServiceUri)
        {
            var context = BasicAuthSecurityContext.Current;
            if (context != null && context.InboundCredential != null)
            {
                return context.InboundCredential;
            }

            return _fallbackProvider?.GetCredential(targetServiceUri);
        }
    }
}
