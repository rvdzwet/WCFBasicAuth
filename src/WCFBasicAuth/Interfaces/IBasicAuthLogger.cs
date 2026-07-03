using System;

namespace WCFBasicAuth.Interfaces
{
    /// <summary>
    /// Defines the contract for logging authentication events, security auditing,
    /// and diagnostic tracking across enterprise services.
    /// </summary>
    public interface IBasicAuthLogger
    {
        /// <summary>
        /// Logs a successful authentication attempt.
        /// </summary>
        /// <param name="username">The username that authenticated successfully.</param>
        /// <param name="endpoint">The service endpoint address or action.</param>
        /// <param name="clientIp">The client IP address if available.</param>
        void LogSuccess(string username, string endpoint, string clientIp);

        /// <summary>
        /// Logs an authentication failure (e.g. invalid credentials, missing header, or account locked).
        /// </summary>
        /// <param name="username">The username attempted (or empty if missing).</param>
        /// <param name="endpoint">The service endpoint address or action.</param>
        /// <param name="clientIp">The client IP address if available.</param>
        /// <param name="reason">The reason for authentication rejection.</param>
        void LogFailure(string username, string endpoint, string clientIp, string reason);

        /// <summary>
        /// Logs an internal error or exception during authentication processing.
        /// </summary>
        /// <param name="endpoint">The service endpoint address or action.</param>
        /// <param name="ex">The exception that occurred.</param>
        void LogError(string endpoint, Exception ex);
    }
}
