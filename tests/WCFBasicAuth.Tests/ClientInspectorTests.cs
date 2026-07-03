using System;
using System.Net;
using System.ServiceModel.Channels;
using WCFBasicAuth.Inspectors;
using WCFBasicAuth.Providers;
using Xunit;

namespace WCFBasicAuth.Tests
{
    public class ClientInspectorTests
    {
        [Fact]
        public void BeforeSendRequest_WithMatchingCredential_InjectsAuthorizationHeader()
        {
            var provider = new ConfigBasicAuthCredentialProvider();
            provider.AddCredential("http://target.local/", "svc-user", "secret", "CORP");

            var inspector = new BasicAuthClientMessageInspector(provider);

            Message request = Message.CreateMessage(MessageVersion.None, "http://target.local/Service.svc");
            request.Headers.To = new Uri("http://target.local/Service.svc");

            inspector.BeforeSendRequest(ref request, null);

            Assert.True(request.Properties.TryGetValue(HttpRequestMessageProperty.Name, out var propObj));
            var httpProp = (HttpRequestMessageProperty)propObj;
            string expectedCred = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("CORP\\svc-user:secret"));
            Assert.Equal($"Basic {expectedCred}", httpProp.Headers["Authorization"]);
        }

        [Fact]
        public void BeforeSendRequest_WithoutDomain_InjectsUsernameOnlyHeader()
        {
            var provider = new ConfigBasicAuthCredentialProvider();
            provider.SetDefaultCredential("simple-user", "simple-pass");

            var inspector = new BasicAuthClientMessageInspector(provider);

            Message request = Message.CreateMessage(MessageVersion.None, "http://target.local/Service.svc");
            request.Headers.To = new Uri("http://target.local/Service.svc");

            inspector.BeforeSendRequest(ref request, null);

            Assert.True(request.Properties.TryGetValue(HttpRequestMessageProperty.Name, out var propObj));
            var httpProp = (HttpRequestMessageProperty)propObj;
            string expectedCred = Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("simple-user:simple-pass"));
            Assert.Equal($"Basic {expectedCred}", httpProp.Headers["Authorization"]);
        }
    }
}
