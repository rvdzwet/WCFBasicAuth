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

            return new BasicAuthEndpointBehavior(validator, credProvider, logger, Realm);
        }
    }
}
