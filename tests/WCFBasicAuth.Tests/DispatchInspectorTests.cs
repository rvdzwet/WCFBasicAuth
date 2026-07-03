using System;
using System.Collections.Generic;
using System.Net;
using System.ServiceModel;
using System.ServiceModel.Channels;
using System.Threading;
using System.Web;
using WCFBasicAuth.Inspectors;
using WCFBasicAuth.Providers;
using Xunit;

namespace WCFBasicAuth.Tests
{
    public class DispatchInspectorTests
    {
        [Fact]
        public void AfterReceiveRequest_ValidBasicAuthHeader_SetsPrincipalAndReturnsTrue()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("testuser", "password123", "Admin");
            var logger = new TraceSourceBasicAuthLogger();

            var inspector = new BasicAuthDispatchMessageInspector(validator, logger, "TestRealm");

            Message request = Message.CreateMessage(MessageVersion.None, "http://test.local/action");
            var httpProp = new HttpRequestMessageProperty();
            string authHeader = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("testuser:password123"));
            httpProp.Headers["Authorization"] = authHeader;
            request.Properties[HttpRequestMessageProperty.Name] = httpProp;

            try
            {
                object state = inspector.AfterReceiveRequest(ref request, null, null);

                Assert.True((bool)state);
                Assert.NotNull(Thread.CurrentPrincipal);
                Assert.Equal("testuser", Thread.CurrentPrincipal.Identity.Name);
                Assert.True(Thread.CurrentPrincipal.IsInRole("Admin"));
                Assert.NotNull(BasicAuthSecurityContext.Current);
                Assert.Equal("testuser", BasicAuthSecurityContext.Current.Principal.Identity.Name);
                Assert.False(BasicAuthSecurityContext.Current.IsIisValidated);
            }
            finally
            {
                Thread.CurrentPrincipal = null;
                BasicAuthSecurityContext.Current = null;
            }
        }

        [Fact]
        public void AfterReceiveRequest_MissingHeader_ThrowsUnauthorizedAccessException()
        {
            var validator = new ConfigBasicAuthValidator();
            var logger = new TraceSourceBasicAuthLogger();
            var inspector = new BasicAuthDispatchMessageInspector(validator, logger, "TestRealm");

            Message request = Message.CreateMessage(MessageVersion.None, "http://test.local/action");

            var ex = Assert.Throws<UnauthorizedAccessException>(() =>
            {
                inspector.AfterReceiveRequest(ref request, null, null);
            });
            Assert.Contains("Authentication required", ex.Message);
        }

        [Fact]
        public void BeforeSendReply_WhenCorrelationStateIsFalse_Sets401AndWwwAuthenticate()
        {
            var validator = new ConfigBasicAuthValidator();
            var logger = new TraceSourceBasicAuthLogger();
            var inspector = new BasicAuthDispatchMessageInspector(validator, logger, "TestRealm");

            Message reply = Message.CreateMessage(MessageVersion.None, null);

            inspector.BeforeSendReply(ref reply, false);

            Assert.True(reply.Properties.TryGetValue(HttpResponseMessageProperty.Name, out var propObj));
            var httpProp = (HttpResponseMessageProperty)propObj;
            Assert.Equal(HttpStatusCode.Unauthorized, httpProp.StatusCode);
            Assert.Equal("Basic realm=\"TestRealm\"", httpProp.Headers["WWW-Authenticate"]);
        }
    }
}
