using System;
using System.Collections.Generic;
using System.Configuration;
using System.Net;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// Default implementation of <see cref="IBasicAuthCredentialProvider"/> for East-West service-to-service calls.
    /// Resolves target endpoint credentials from an in-memory map or web.config / app.config appSettings keys.
    /// </summary>
    public class ConfigBasicAuthCredentialProvider : IBasicAuthCredentialProvider
    {
        private readonly List<(string UriPrefix, NetworkCredential Credential)> _credentials 
            = new List<(string, NetworkCredential)>();
        private NetworkCredential _defaultCredential;

        public ConfigBasicAuthCredentialProvider()
        {
        }

        public ConfigBasicAuthCredentialProvider(NetworkCredential defaultCredential)
        {
            _defaultCredential = defaultCredential;
        }

        /// <summary>
        /// Registers a specific credential to be used when calling any service URL starting with the specified prefix.
        /// </summary>
        public void AddCredential(string uriPrefix, string username, string password, string domain = null)
        {
            if (string.IsNullOrWhiteSpace(uriPrefix)) throw new ArgumentNullException(nameof(uriPrefix));
            _credentials.Add((uriPrefix, new NetworkCredential(username, password, domain ?? "")));
        }

        /// <summary>
        /// Sets a default fallback credential to attach when no specific URI prefix matches.
        /// </summary>
        public void SetDefaultCredential(string username, string password, string domain = null)
        {
            _defaultCredential = new NetworkCredential(username, password, domain ?? "");
        }

        /// <summary>
        /// Loads outbound credentials from web.config / app.config appSettings.
        /// Keys formatted as "WCFAuth:Client:{UriPrefix_Or_Default}".
        /// Value format: "domain\username:password" or "username:password"
        /// </summary>
        public static ConfigBasicAuthCredentialProvider FromAppSettings()
        {
            var provider = new ConfigBasicAuthCredentialProvider();
            foreach (string key in ConfigurationManager.AppSettings.Keys)
            {
                if (key != null && key.StartsWith("WCFAuth:Client:", StringComparison.OrdinalIgnoreCase))
                {
                    string target = key.Substring("WCFAuth:Client:".Length);
                    string val = ConfigurationManager.AppSettings[key];
                    if (!string.IsNullOrEmpty(val))
                    {
                        string[] parts = val.Split(new[] { ':' }, 2);
                        if (parts.Length == 2)
                        {
                            string userPart = parts[0];
                            string password = parts[1];
                            string domain = null;
                            string username = userPart;

                            int slashIdx = userPart.IndexOf('\\');
                            if (slashIdx >= 0)
                            {
                                domain = userPart.Substring(0, slashIdx);
                                username = userPart.Substring(slashIdx + 1);
                            }

                            if (string.Equals(target, "Default", StringComparison.OrdinalIgnoreCase))
                            {
                                provider.SetDefaultCredential(username, password, domain);
                            }
                            else
                            {
                                provider.AddCredential(target, username, password, domain);
                            }
                        }
                    }
                }
            }
            return provider;
        }

        public NetworkCredential GetCredential(Uri targetServiceUri)
        {
            if (targetServiceUri == null) return _defaultCredential;

            string uriString = targetServiceUri.ToString();

            // Search in reverse order (most recently added / most specific)
            for (int i = _credentials.Count - 1; i >= 0; i--)
            {
                if (uriString.StartsWith(_credentials[i].UriPrefix, StringComparison.OrdinalIgnoreCase))
                {
                    return _credentials[i].Credential;
                }
            }

            return _defaultCredential;
        }
    }
}
