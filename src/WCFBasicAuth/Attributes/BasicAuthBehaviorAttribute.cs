using System;
using System.Collections.ObjectModel;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.ServiceModel.Description;
using WCFBasicAuth.Behaviors;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;

namespace WCFBasicAuth.Attributes
{
    /// <summary>
    /// A declarative class attribute that applies Basic Authentication middleware to a WCF service implementation class.
    /// Supports specifying custom validator types or defaults to Active Directory validation.
    /// </summary>
    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false, Inherited = true)]
    public class BasicAuthBehaviorAttribute : Attribute, IServiceBehavior
    {
        /// <summary>
        /// Gets or sets the authentication realm presented in HTTP 401 WWW-Authenticate headers.
        /// Defaults to "EnterpriseWCF".
        /// </summary>
        public string Realm { get; set; } = "EnterpriseWCF";

        /// <summary>
        /// Gets or sets the <see cref="Type"/> implementing <see cref="IBasicAuthValidator"/>.
        /// Defaults to <see cref="ActiveDirectoryBasicAuthValidator"/> if null.
        /// </summary>
        public Type ValidatorType { get; set; }

        /// <summary>
        /// Gets or sets the <see cref="Type"/> implementing <see cref="IBasicAuthLogger"/>.
        /// Defaults to <see cref="TraceSourceBasicAuthLogger"/> if null.
        /// </summary>
        public Type LoggerType { get; set; }

        public void AddBindingParameters(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase, Collection<ServiceEndpoint> endpoints, BindingParameterCollection bindingParameters)
        {
        }

        public void ApplyDispatchBehavior(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase)
        {
            IBasicAuthValidator validator = null;
            if (ValidatorType != null && typeof(IBasicAuthValidator).IsAssignableFrom(ValidatorType))
            {
                validator = (IBasicAuthValidator)Activator.CreateInstance(ValidatorType);
            }
            else
            {
                validator = new ActiveDirectoryBasicAuthValidator();
            }

            IBasicAuthLogger logger = null;
            if (LoggerType != null && typeof(IBasicAuthLogger).IsAssignableFrom(LoggerType))
            {
                logger = (IBasicAuthLogger)Activator.CreateInstance(LoggerType);
            }
            else
            {
                logger = new TraceSourceBasicAuthLogger();
            }

            var serviceBehavior = new BasicAuthServiceBehavior(validator, logger, Realm);
            serviceBehavior.ApplyDispatchBehavior(serviceDescription, serviceHostBase);
        }

        public void Validate(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase)
        {
        }
    }
}
