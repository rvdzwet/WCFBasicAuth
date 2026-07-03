using System;
using System.Collections.Generic;
using System.DirectoryServices.AccountManagement;
using System.Security.Principal;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Providers
{
    /// <summary>
    /// Enterprise Active Directory (AD) validator for WCF Basic Authentication.
    /// Validates usernames and passwords against Windows Active Directory (or local SAM)
    /// using <see cref="PrincipalContext"/>. Automatically extracts domain names from NetBIOS
    /// (DOMAIN\user) and UPN (user@domain.com) formats, and populates the authenticated
    /// principal with AD group memberships for role-based authorization.
    /// </summary>
    public class ActiveDirectoryBasicAuthValidator : IBasicAuthValidator
    {
        private readonly string _defaultDomain;
        private readonly ContextType _contextType;
        private readonly bool _retrieveGroups;

        /// <summary>
        /// Initializes a new instance of <see cref="ActiveDirectoryBasicAuthValidator"/>.
        /// </summary>
        /// <param name="defaultDomain">The default NetBIOS domain or DNS domain name to use when no domain is prefix/suffix is supplied by the client.</param>
        /// <param name="contextType">The directory context type (<see cref="ContextType.Domain"/> for Active Directory or <see cref="ContextType.Machine"/> for local SAM).</param>
        /// <param name="retrieveGroups">If true, queries AD for the user's group memberships and includes them as roles in the returned <see cref="IPrincipal"/>.</param>
        public ActiveDirectoryBasicAuthValidator(string defaultDomain = null, ContextType contextType = ContextType.Domain, bool retrieveGroups = true)
        {
            _defaultDomain = defaultDomain;
            _contextType = contextType;
            _retrieveGroups = retrieveGroups;
        }

        public bool Validate(string username, string password, out IPrincipal principal)
        {
            principal = null;

            if (string.IsNullOrWhiteSpace(username) || string.IsNullOrEmpty(password))
            {
                return false;
            }

            string domain = _defaultDomain;
            string cleanUsername = username;

            // Parse DOMAIN\username (NetBIOS format)
            int slashIdx = username.IndexOf('\\');
            if (slashIdx > 0)
            {
                domain = username.Substring(0, slashIdx);
                cleanUsername = username.Substring(slashIdx + 1);
            }
            else
            {
                // Parse username@domain.com (UPN format)
                int atIdx = username.IndexOf('@');
                if (atIdx > 0)
                {
                    cleanUsername = username.Substring(0, atIdx);
                    domain = username.Substring(atIdx + 1);
                }
            }

            try
            {
                // Create the PrincipalContext for the specified domain or machine
                using (var context = string.IsNullOrEmpty(domain) 
                    ? new PrincipalContext(_contextType) 
                    : new PrincipalContext(_contextType, domain))
                {
                    // Validate credentials against domain controller / local SAM
                    bool isValid = context.ValidateCredentials(cleanUsername, password);
                    if (!isValid)
                    {
                        return false;
                    }

                    var roles = new List<string>();
                    string identityName = string.IsNullOrEmpty(domain) ? cleanUsername : $"{domain}\\{cleanUsername}";

                    if (_retrieveGroups)
                    {
                        try
                        {
                            using (var userPrincipal = UserPrincipal.FindByIdentity(context, IdentityType.SamAccountName, cleanUsername) ??
                                                       UserPrincipal.FindByIdentity(context, IdentityType.UserPrincipalName, username))
                            {
                                if (userPrincipal != null)
                                {
                                    foreach (var group in userPrincipal.GetAuthorizationGroups())
                                    {
                                        if (!string.IsNullOrEmpty(group.Name))
                                        {
                                            roles.Add(group.Name);
                                            // Also add DOMAIN\GroupName format
                                            if (!string.IsNullOrEmpty(domain) && !group.Name.Contains("\\"))
                                            {
                                                roles.Add($"{domain}\\{group.Name}");
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        catch (Exception)
                        {
                            // If AD group querying fails due to permissions or trust relationships,
                            // still allow authentication to succeed with basic identity.
                        }
                    }

                    var identity = new GenericIdentity(identityName, "BasicAD");
                    principal = new GenericPrincipal(identity, roles.ToArray());
                    return true;
                }
            }
            catch (Exception ex)
            {
                // Domain unreachable or account locked/disabled
                System.Diagnostics.Trace.WriteLine($"[ActiveDirectoryBasicAuthValidator] Error validating user '{username}': {ex.Message}");
                return false;
            }
        }
    }
}
