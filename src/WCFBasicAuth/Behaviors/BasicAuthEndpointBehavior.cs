using System;
using System.ServiceModel.Channels;
using System.ServiceModel.Description;
using System.ServiceModel.Dispatcher;
using WCFBasicAuth.Inspectors;
using WCFBasicAuth.Interfaces;
using WCFBasicAuth.Providers;

namespace WCFBasicAuth.Behaviors
{
    /// <summary>
    /// A WCF <see cref="IEndpointBehavior"/> that attaches basic authentication message inspectors
    /// to endpoints for inbound validation (server) and outbound header injection (client).
    /// </summary>
    public class BasicAuthEndpointBehavior : IEndpointBehavior
    {
        private readonly IBasicAuthValidator _validator;
        private readonly IBasicAuthCredentialProvider _credentialProvider;
        private readonly IBasicAuthLogger _logger;
        private readonly IBasicAuthAuthorizer _authorizer;
        private readonly string _realm;

        public BasicAuthEndpointBehavior()
            : this(new ActiveDirectoryBasicAuthValidator(), new ConfigBasicAuthCredentialProvider(), new TraceSourceBasicAuthLogger(), "EnterpriseWCF", new DefaultBasicAuthAuthorizer())
        {
        }

        public BasicAuthEndpointBehavior(IBasicAuthValidator validator, IBasicAuthCredentialProvider credentialProvider, IBasicAuthLogger logger, string realm = "EnterpriseWCF", IBasicAuthAuthorizer authorizer = null)
        {
            _validator = validator ?? new ActiveDirectoryBasicAuthValidator();
            _credentialProvider = credentialProvider ?? new ConfigBasicAuthCredentialProvider();
            _logger = logger ?? new TraceSourceBasicAuthLogger();
            _realm = realm ?? "EnterpriseWCF";
            _authorizer = authorizer ?? new DefaultBasicAuthAuthorizer();
        }

        public void AddBindingParameters(ServiceEndpoint endpoint, BindingParameterCollection bindingParameters)
        {
        }

        public void ApplyClientBehavior(ServiceEndpoint endpoint, ClientRuntime clientRuntime)
        {
            if (clientRuntime != null)
            {
                clientRuntime.ClientMessageInspectors.Add(new BasicAuthClientMessageInspector(_credentialProvider));
            }
        }

        public void ApplyDispatchBehavior(ServiceEndpoint endpoint, EndpointDispatcher endpointDispatcher)
        {
            if (endpointDispatcher != null && endpointDispatcher.DispatchRuntime != null)
            {
                endpointDispatcher.DispatchRuntime.MessageInspectors.Add(new BasicAuthDispatchMessageInspector(_validator, _logger, _realm, _authorizer));
            }
        }

        public void Validate(ServiceEndpoint endpoint)
        {
        }
    }
}
