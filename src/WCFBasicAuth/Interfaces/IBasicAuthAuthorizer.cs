using System.Security.Principal;

namespace WCFBasicAuth.Interfaces
{
    /// <summary>
    /// Defines an extensible enterprise authorizer responsible for evaluating whether an authenticated
    /// security principal is permitted to access a specific WCF service endpoint.
    /// </summary>
    public interface IBasicAuthAuthorizer
    {
        /// <summary>
        /// Evaluates whether the specified <paramref name="principal"/> is authorized to access <paramref name="endpointUri"/>.
        /// </summary>
        /// <param name="principal">The authenticated security principal representing the caller.</param>
        /// <param name="endpointUri">The target service endpoint address or URI.</param>
        /// <returns><c>true</c> if access is granted; otherwise, <c>false</c>.</returns>
        bool Authorize(IPrincipal principal, string endpointUri);
    }
}
