using System;
using System.Collections.ObjectModel;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.ServiceModel.Description;
using System.ServiceModel.Dispatcher;
using WCFBasicAuth.Inspectors;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;

namespace WCFBasicAuth.Behaviors
{
    /// <summary>
    /// A WCF <see cref="IServiceBehavior"/> that applies basic authentication message inspectors
    /// to all endpoints hosted within a <see cref="ServiceHostBase"/>.
    /// </summary>
    public class BasicAuthServiceBehavior : IServiceBehavior
    {
        private readonly IBasicAuthValidator _validator;
        private readonly IBasicAuthLogger _logger;
        private readonly IBasicAuthAuthorizer _authorizer;
        private readonly string _realm;

        public BasicAuthServiceBehavior()
            : this(new ActiveDirectoryBasicAuthValidator(), new TraceSourceBasicAuthLogger(), "EnterpriseWCF", new DefaultBasicAuthAuthorizer())
        {
        }

        public BasicAuthServiceBehavior(IBasicAuthValidator validator, IBasicAuthLogger logger, string realm = "EnterpriseWCF", IBasicAuthAuthorizer authorizer = null)
        {
            _validator = validator ?? new ActiveDirectoryBasicAuthValidator();
            _logger = logger ?? new TraceSourceBasicAuthLogger();
            _realm = realm ?? "EnterpriseWCF";
            _authorizer = authorizer ?? new DefaultBasicAuthAuthorizer();
        }

        public void AddBindingParameters(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase, Collection<ServiceEndpoint> endpoints, BindingParameterCollection bindingParameters)
        {
        }

        public void ApplyDispatchBehavior(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase)
        {
            if (serviceHostBase != null && serviceHostBase.ChannelDispatchers != null)
            {
                foreach (ChannelDispatcherBase cdb in serviceHostBase.ChannelDispatchers)
                {
                    if (cdb is ChannelDispatcher channelDispatcher)
                    {
                        foreach (EndpointDispatcher endpointDispatcher in channelDispatcher.Endpoints)
                        {
                            if (!endpointDispatcher.IsSystemEndpoint)
                            {
                                endpointDispatcher.DispatchRuntime.MessageInspectors.Add(
                                    new BasicAuthDispatchMessageInspector(_validator, _logger, _realm, _authorizer));
                            }
                        }
                    }
                }
            }
        }

        public void Validate(ServiceDescription serviceDescription, ServiceHostBase serviceHostBase)
        {
        }
    }
}
