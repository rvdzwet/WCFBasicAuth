using System;
using System.Diagnostics;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// Default implementation of <see cref="IBasicAuthLogger"/> using standard .NET <see cref="TraceSource"/>.
    /// Trace output can be captured using web.config trace listeners (e.g., Windows Event Log, file, or enterprise SIEM platforms like Splunk / Azure Monitor).
    /// </summary>
    public class TraceSourceBasicAuthLogger : IBasicAuthLogger
    {
        private static readonly TraceSource Source = new TraceSource("WCFBasicAuth", SourceLevels.Information);

        public void LogSuccess(string username, string endpoint, string clientIp)
        {
            string msg = $"[AUTH SUCCESS] User: '{username}' | Endpoint: '{endpoint}' | Client IP: '{clientIp}'";
            Source.TraceEvent(TraceEventType.Information, 100, msg);
        }

        public void LogFailure(string username, string endpoint, string clientIp, string reason)
        {
            string msg = $"[AUTH FAILURE] User: '{username}' | Endpoint: '{endpoint}' | Client IP: '{clientIp}' | Reason: {reason}";
            Source.TraceEvent(TraceEventType.Warning, 401, msg);
        }

        public void LogError(string endpoint, Exception ex)
        {
            string msg = $"[AUTH ERROR] Endpoint: '{endpoint}' | Exception: {ex.Message}\r\n{ex.StackTrace}";
            Source.TraceEvent(TraceEventType.Error, 500, msg);
        }
    }
}
