using System;
using System.Configuration;
using System.ServiceModel.Configuration;
using WCFBasicAuth.Behaviors;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;

namespace WCFBasicAuth.Configuration
{
    /// <summary>
    /// A WCF <see cref="BehaviorExtensionElement"/> that enables zero-code Basic Authentication
    /// registration in web.config or machine.config across enterprise services.
    /// </summary>
    public class BasicAuthBehaviorExtensionElement : BehaviorExtensionElement
    {
        public override Type BehaviorType => typeof(BasicAuthEndpointBehavior);

        [ConfigurationProperty("realm", DefaultValue = "EnterpriseWCF", IsRequired = false)]
        public string Realm
        {
            get => (string)this["realm"];
            set => this["realm"] = value;
        }

        [ConfigurationProperty("validatorType", DefaultValue = "", IsRequired = false)]
        public string ValidatorType
        {
            get => (string)this["validatorType"];
            set => this["validatorType"] = value;
        }

        [ConfigurationProperty("credentialProviderType", DefaultValue = "", IsRequired = false)]
        public string CredentialProviderType
        {
            get => (string)this["credentialProviderType"];
            set => this["credentialProviderType"] = value;
        }

        [ConfigurationProperty("loggerType", DefaultValue = "", IsRequired = false)]
        public string LoggerType
        {
            get => (string)this["loggerType"];
            set => this["loggerType"] = value;
        }

        [ConfigurationProperty("authorizerType", DefaultValue = "", IsRequired = false)]
        public string AuthorizerType
        {
            get => (string)this["authorizerType"];
            set => this["authorizerType"] = value;
        }

        [ConfigurationProperty("allowedRoles", IsDefaultCollection = false)]
        public AllowedRoleElementCollection AllowedRoles
        {
            get => (AllowedRoleElementCollection)this["allowedRoles"];
        }

        [ConfigurationProperty("allowedUsers", IsDefaultCollection = false)]
        public AllowedUserElementCollection AllowedUsers
        {
            get => (AllowedUserElementCollection)this["allowedUsers"];
        }

        [ConfigurationProperty("allowedRolesString", DefaultValue = "", IsRequired = false)]
        public string AllowedRolesString
        {
            get => (string)this["allowedRolesString"];
            set => this["allowedRolesString"] = value;
        }

        [ConfigurationProperty("allowedUsersString", DefaultValue = "", IsRequired = false)]
        public string AllowedUsersString
        {
            get => (string)this["allowedUsersString"];
            set => this["allowedUsersString"] = value;
        }

        protected override object CreateBehavior()
        {
            IBasicAuthValidator validator = null;
            if (!string.IsNullOrWhiteSpace(ValidatorType))
            {
                Type type = Type.GetType(ValidatorType);
                if (type != null && typeof(IBasicAuthValidator).IsAssignableFrom(type))
                {
                    validator = (IBasicAuthValidator)Activator.CreateInstance(type);
                }
            }
            if (validator == null)
            {
                validator = new ActiveDirectoryBasicAuthValidator();
            }

            IBasicAuthCredentialProvider credProvider = null;
            if (!string.IsNullOrWhiteSpace(CredentialProviderType))
            {
                Type type = Type.GetType(CredentialProviderType);
                if (type != null && typeof(IBasicAuthCredentialProvider).IsAssignableFrom(type))
                {
                    credProvider = (IBasicAuthCredentialProvider)Activator.CreateInstance(type);
                }
            }
            if (credProvider == null)
            {
                credProvider = ConfigBasicAuthCredentialProvider.FromAppSettings();
            }

            IBasicAuthLogger logger = null;
            if (!string.IsNullOrWhiteSpace(LoggerType))
            {
                Type type = Type.GetType(LoggerType);
                if (type != null && typeof(IBasicAuthLogger).IsAssignableFrom(type))
                {
                    logger = (IBasicAuthLogger)Activator.CreateInstance(type);
                }
            }
            if (logger == null)
            {
                logger = new TraceSourceBasicAuthLogger();
            }

            IBasicAuthAuthorizer authorizer = null;
            if (!string.IsNullOrWhiteSpace(AuthorizerType))
            {
                Type type = Type.GetType(AuthorizerType);
                if (type != null && typeof(IBasicAuthAuthorizer).IsAssignableFrom(type))
                {
                    authorizer = (IBasicAuthAuthorizer)Activator.CreateInstance(type);
                }
            }
            if (authorizer == null)
            {
                var usersList = new System.Collections.Generic.List<string>();
                if (AllowedUsers != null)
                {
                    foreach (AllowedUserElement u in AllowedUsers) usersList.Add(u.Value);
                }
                if (!string.IsNullOrWhiteSpace(AllowedUsersString))
                {
                    usersList.AddRange(AllowedUsersString.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries));
                }

                var rolesList = new System.Collections.Generic.List<string>();
                if (AllowedRoles != null)
                {
                    foreach (AllowedRoleElement r in AllowedRoles) rolesList.Add(r.Value);
                }
                if (!string.IsNullOrWhiteSpace(AllowedRolesString))
                {
                    rolesList.AddRange(AllowedRolesString.Split(new[] { ',', ';' }, StringSplitOptions.RemoveEmptyEntries));
                }

                authorizer = new DefaultBasicAuthAuthorizer(usersList, rolesList);
            }

            return new BasicAuthEndpointBehavior(validator, credProvider, logger, Realm, authorizer);
        }
    }
}
