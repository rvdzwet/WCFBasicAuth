using System;
using System.Collections.Generic;
using System.Linq;
using System.Security.Principal;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// Default implementation of <see cref="IBasicAuthAuthorizer"/> that evaluates an authenticated caller
    /// against configured lists of allowed usernames and Active Directory domain roles.
    /// </summary>
    public class DefaultBasicAuthAuthorizer : IBasicAuthAuthorizer
    {
        private readonly HashSet<string> _allowedUsers;
        private readonly HashSet<string> _allowedRoles;

        public DefaultBasicAuthAuthorizer()
            : this(Enumerable.Empty<string>(), Enumerable.Empty<string>())
        {
        }

        public DefaultBasicAuthAuthorizer(string commaSeparatedUsers, string commaSeparatedRoles)
            : this(ParseCommaSeparated(commaSeparatedUsers), ParseCommaSeparated(commaSeparatedRoles))
        {
        }

        public DefaultBasicAuthAuthorizer(IEnumerable<string> allowedUsers, IEnumerable<string> allowedRoles)
        {
            _allowedUsers = new HashSet<string>(allowedUsers ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
            _allowedRoles = new HashSet<string>(allowedRoles ?? Enumerable.Empty<string>(), StringComparer.OrdinalIgnoreCase);
        }

        public bool Authorize(IPrincipal principal, string endpointUri)
        {
            // If no specific users or roles are configured, allow all authenticated callers
            if (_allowedUsers.Count == 0 && _allowedRoles.Count == 0)
            {
                return true;
            }

            if (principal?.Identity == null || !principal.Identity.IsAuthenticated)
            {
                return false;
            }

            string username = principal.Identity.Name;
            if (!string.IsNullOrEmpty(username))
            {
                // 1. Check direct username match
                if (_allowedUsers.Contains(username))
                {
                    return true;
                }

                // 2. Check stripped domain prefix (e.g. CORP\user -> user)
                int slashIdx = username.IndexOf('\\');
                if (slashIdx >= 0)
                {
                    string shortName = username.Substring(slashIdx + 1);
                    if (_allowedUsers.Contains(shortName))
                    {
                        return true;
                    }
                }

                // 3. Check UPN format (e.g. user@corp.local -> user)
                int atIdx = username.IndexOf('@');
                if (atIdx > 0)
                {
                    string upnShort = username.Substring(0, atIdx);
                    if (_allowedUsers.Contains(upnShort))
                    {
                        return true;
                    }
                }
            }

            // 4. Check role / group memberships
            if (_allowedRoles.Count > 0)
            {
                foreach (string role in _allowedRoles)
                {
                    if (principal.IsInRole(role))
                    {
                        return true;
                    }

                    // Check role without domain prefix
                    int slashIdx = role.IndexOf('\\');
                    if (slashIdx >= 0)
                    {
                        string shortRole = role.Substring(slashIdx + 1);
                        if (principal.IsInRole(shortRole))
                        {
                            return true;
                        }
                    }
                }
            }

            return false;
        }

        private static IEnumerable<string> ParseCommaSeparated(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return Enumerable.Empty<string>();
            return input.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries)
                        .Select(s => s.Trim())
                        .Where(s => !string.IsNullOrEmpty(s));
        }
    }
}
