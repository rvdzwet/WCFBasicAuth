using System;
using System.Net;

namespace WCFBasicAuth.Interfaces
{
    /// <summary>
    /// Defines the contract for resolving outbound Basic Authentication credentials
    /// for East-West service-to-service communication.
    /// </summary>
    public interface IBasicAuthCredentialProvider
    {
        /// <summary>
        /// Retrieves the network credentials (username, password, and optional domain)
        /// required to authenticate against the specified target service URI.
        /// </summary>
        /// <param name="targetServiceUri">The endpoint URI of the target service being called.</param>
        /// <returns>A <see cref="NetworkCredential"/> containing the credentials to attach, or null if no credentials should be injected.</returns>
        NetworkCredential GetCredential(Uri targetServiceUri);
    }
}
