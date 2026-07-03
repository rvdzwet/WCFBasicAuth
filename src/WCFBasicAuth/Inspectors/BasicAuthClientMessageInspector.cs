using System;
using System.Net;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.ServiceModel.Dispatcher;
using System.Text;
using WCFBasicAuth.Interfaces;

namespace WCFBasicAuth.Inspectors
{
    /// <summary>
    /// WCF Client Message Inspector that automatically resolves target credentials from an
    /// <see cref="IBasicAuthCredentialProvider"/> and injects Basic Authentication HTTP headers
    /// into outbound requests for internal East-West service-to-service communication.
    /// </summary>
    public class BasicAuthClientMessageInspector : IClientMessageInspector
    {
        private readonly IBasicAuthCredentialProvider _credentialProvider;

        public BasicAuthClientMessageInspector(IBasicAuthCredentialProvider credentialProvider)
        {
            _credentialProvider = credentialProvider ?? throw new ArgumentNullException(nameof(credentialProvider));
        }

        public object BeforeSendRequest(ref Message request, IClientChannel channel)
        {
            Uri targetUri = channel?.RemoteAddress?.Uri ?? request?.Headers?.To;
            if (targetUri != null)
            {
                NetworkCredential credential = _credentialProvider.GetCredential(targetUri);
                if (credential != null && !string.IsNullOrEmpty(credential.UserName))
                {
                    string userPart = string.IsNullOrEmpty(credential.Domain) 
                        ? credential.UserName 
                        : $"{credential.Domain}\\{credential.UserName}";
                    
                    string rawCreds = $"{userPart}:{credential.Password}";
                    string base64Creds = Convert.ToBase64String(Encoding.UTF8.GetBytes(rawCreds));
                    string authHeaderValue = $"Basic {base64Creds}";

                    HttpRequestMessageProperty httpProp;
                    if (request.Properties.TryGetValue(HttpRequestMessageProperty.Name, out var propObj) && propObj is HttpRequestMessageProperty prop)
                    {
                        httpProp = prop;
                    }
                    else
                    {
                        httpProp = new HttpRequestMessageProperty();
                        request.Properties[HttpRequestMessageProperty.Name] = httpProp;
                    }

                    httpProp.Headers["Authorization"] = authHeaderValue;
                }
            }

            return null;
        }

        public void AfterReceiveReply(ref Message reply, object correlationState)
        {
            // No action needed on reply for basic auth client inspector
        }
    }
}
