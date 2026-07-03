using System;
using System.Collections.Generic;
using System.Configuration;
using System.Security.Principal;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// Configuration and in-memory dictionary based validator for fallback environments,
    /// unit testing, or simple local development setups.
    /// Reads user credentials from an in-memory map or appSettings.
    /// </summary>
    public class ConfigBasicAuthValidator : IBasicAuthValidator
    {
        private readonly Dictionary<string, (string Password, string[] Roles)> _users 
            = new Dictionary<string, (string, string[])>(StringComparer.OrdinalIgnoreCase);

        /// <summary>
        /// Initializes a new empty instance of <see cref="ConfigBasicAuthValidator"/>.
        /// </summary>
        public ConfigBasicAuthValidator()
        {
        }

        /// <summary>
        /// Initializes a new instance of <see cref="ConfigBasicAuthValidator"/> populated from an in-memory dictionary.
        /// </summary>
        public ConfigBasicAuthValidator(IDictionary<string, string> userPasswords)
        {
            if (userPasswords != null)
            {
                foreach (var kvp in userPasswords)
                {
                    AddUser(kvp.Key, kvp.Value, new[] { "Users" });
                }
            }
        }

        /// <summary>
        /// Registers a user and password with specific roles in the in-memory validator store.
        /// </summary>
        public void AddUser(string username, string password, params string[] roles)
        {
            if (string.IsNullOrWhiteSpace(username)) throw new ArgumentNullException(nameof(username));
            _users[username] = (password ?? "", roles ?? new string[0]);
        }

        /// <summary>
        /// Loads credentials from web.config / app.config appSettings keys formatted as "WCFAuth:User:{username}".
        /// Value format: "password;role1,role2"
        /// </summary>
        public static ConfigBasicAuthValidator FromAppSettings()
        {
            var validator = new ConfigBasicAuthValidator();
            foreach (string key in ConfigurationManager.AppSettings.Keys)
            {
                if (key != null && key.StartsWith("WCFAuth:User:", StringComparison.OrdinalIgnoreCase))
                {
                    string username = key.Substring("WCFAuth:User:".Length);
                    string val = ConfigurationManager.AppSettings[key];
                    if (!string.IsNullOrEmpty(val))
                    {
                        string[] parts = val.Split(new[] { ';' }, 2);
                        string password = parts[0];
                        string[] roles = parts.Length > 1 ? parts[1].Split(',') : new[] { "Users" };
                        validator.AddUser(username, password, roles);
                    }
                }
            }
            return validator;
        }

        public bool Validate(string username, string password, out IPrincipal principal)
        {
            principal = null;

            if (string.IsNullOrWhiteSpace(username) || password == null)
            {
                return false;
            }

            // Strip domain prefix if present for simple matching
            string cleanUser = username;
            int slashIdx = username.IndexOf('\\');
            if (slashIdx >= 0)
            {
                cleanUser = username.Substring(slashIdx + 1);
            }

            if (_users.TryGetValue(cleanUser, out var userInfo) || _users.TryGetValue(username, out userInfo))
            {
                if (string.Equals(userInfo.Password, password, StringComparison.Ordinal))
                {
                    var identity = new GenericIdentity(username, "BasicConfig");
                    principal = new GenericPrincipal(identity, userInfo.Roles);
                    return true;
                }
            }

            return false;
        }
    }
}
