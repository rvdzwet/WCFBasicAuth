using System;
using System.Net;
using WCFBasicAuth.Providers;
using Xunit;

namespace WCFBasicAuth.Tests
{
    public class CredentialProviderTests
    {
        [Fact]
        public void ConfigProvider_MatchingUriPrefix_ReturnsSpecificCredential()
        {
            var provider = new ConfigBasicAuthCredentialProvider();
            provider.AddCredential("http://billing-service.local/", "svc-billing", "Pass1", "CORP");
            provider.AddCredential("http://inventory-service.local/", "svc-inventory", "Pass2", "CORP");
            provider.SetDefaultCredential("svc-default", "DefaultPass", "CORP");

            var cred = provider.GetCredential(new Uri("http://billing-service.local/OrderBilling.svc"));

            Assert.NotNull(cred);
            Assert.Equal("svc-billing", cred.UserName);
            Assert.Equal("Pass1", cred.Password);
            Assert.Equal("CORP", cred.Domain);
        }

        [Fact]
        public void ConfigProvider_NoMatch_ReturnsDefaultCredential()
        {
            var provider = new ConfigBasicAuthCredentialProvider();
            provider.AddCredential("http://billing-service.local/", "svc-billing", "Pass1", "CORP");
            provider.SetDefaultCredential("svc-default", "DefaultPass", "CORP");

            var cred = provider.GetCredential(new Uri("http://other-service.local/SomeService.svc"));

            Assert.NotNull(cred);
            Assert.Equal("svc-default", cred.UserName);
            Assert.Equal("DefaultPass", cred.Password);
            Assert.Equal("CORP", cred.Domain);
        }

        [Fact]
        public void ForwardingProvider_WithInboundContext_ReturnsInboundCredential()
        {
            var fallback = new ConfigBasicAuthCredentialProvider();
            fallback.SetDefaultCredential("fallback-user", "pass", "CORP");

            var forwarding = new ForwardingBasicAuthCredentialProvider(fallback);

            try
            {
                BasicAuthSecurityContext.Current = new BasicAuthSecurityContext
                {
                    InboundCredential = new NetworkCredential("inbound-caller", "inbound-pass", "DOMAIN")
                };

                var cred = forwarding.GetCredential(new Uri("http://any-service.local/"));

                Assert.NotNull(cred);
                Assert.Equal("inbound-caller", cred.UserName);
                Assert.Equal("inbound-pass", cred.Password);
                Assert.Equal("DOMAIN", cred.Domain);
            }
            finally
            {
                BasicAuthSecurityContext.Current = null;
            }
        }

        [Fact]
        public void ForwardingProvider_NoInboundContext_ReturnsFallbackCredential()
        {
            var fallback = new ConfigBasicAuthCredentialProvider();
            fallback.SetDefaultCredential("fallback-user", "pass", "CORP");

            var forwarding = new ForwardingBasicAuthCredentialProvider(fallback);

            try
            {
                BasicAuthSecurityContext.Current = null;

                var cred = forwarding.GetCredential(new Uri("http://any-service.local/"));

                Assert.NotNull(cred);
                Assert.Equal("fallback-user", cred.UserName);
                Assert.Equal("pass", cred.Password);
                Assert.Equal("CORP", cred.Domain);
            }
            finally
            {
                BasicAuthSecurityContext.Current = null;
            }
        }
    }
}
