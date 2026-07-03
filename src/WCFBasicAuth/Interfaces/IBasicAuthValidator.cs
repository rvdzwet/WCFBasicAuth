using System.Security.Principal;

namespace WCFBasicAuth.Interfaces
{
    /// <summary>
    /// Defines the contract for validating incoming Basic Authentication credentials
    /// and establishing an authenticated security principal.
    /// </summary>
    public interface IBasicAuthValidator
    {
        /// <summary>
        /// Validates the specified username and password.
        /// </summary>
        /// <param name="username">The username presented in the Basic Authentication header (may include domain prefix or suffix).</param>
        /// <param name="password">The plaintext password presented in the header.</param>
        /// <param name="principal">When validation succeeds, contains an <see cref="IPrincipal"/> representing the authenticated user and their roles/groups.</param>
        /// <returns>True if authentication succeeds; otherwise, false.</returns>
        bool Validate(string username, string password, out IPrincipal principal);
    }
}
