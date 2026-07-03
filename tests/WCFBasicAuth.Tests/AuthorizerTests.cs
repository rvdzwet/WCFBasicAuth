using System;
using System.Collections.Generic;
using System.Net;
using System.Security.Principal;
using System.ServiceModel.Channels;
using System.Threading;
using WCFBasicAuth.Inspectors;
using WCFBasicAuth.Providers;
using Xunit;

namespace WCFBasicAuth.Tests
{
    public class AuthorizerTests
    {
        [Fact]
        public void DefaultBasicAuthAuthorizer_EmptyRules_AllowsAll()
        {
            var authorizer = new DefaultBasicAuthAuthorizer();
            var principal = new GenericPrincipal(new GenericIdentity("testuser"), new string[0]);

            bool result = authorizer.Authorize(principal, "http://test.local/service");

            Assert.True(result);
        }

        [Fact]
        public void DefaultBasicAuthAuthorizer_AllowedUsers_MatchesUsernameAndShortName()
        {
            var authorizer = new DefaultBasicAuthAuthorizer("CORP\\svc-billing, admin", "");

            var directMatch = new GenericPrincipal(new GenericIdentity("CORP\\svc-billing"), new string[0]);
            var shortMatch = new GenericPrincipal(new GenericIdentity("DOMAIN\\admin"), new string[0]);
            var noMatch = new GenericPrincipal(new GenericIdentity("CORP\\otheruser"), new string[0]);

            Assert.True(authorizer.Authorize(directMatch, "http://test.local/service"));
            Assert.True(authorizer.Authorize(shortMatch, "http://test.local/service"));
            Assert.False(authorizer.Authorize(noMatch, "http://test.local/service"));
        }

        [Fact]
        public void DefaultBasicAuthAuthorizer_AllowedRoles_MatchesRoleMembership()
        {
            var authorizer = new DefaultBasicAuthAuthorizer("", "CORP\\OrderAdmins, DOMAIN\\Finance");

            var roleMatch = new GenericPrincipal(new GenericIdentity("user1"), new[] { "CORP\\OrderAdmins" });
            var shortRoleMatch = new GenericPrincipal(new GenericIdentity("user2"), new[] { "Finance" }); // Matches DOMAIN\Finance without prefix
            var noRoleMatch = new GenericPrincipal(new GenericIdentity("user3"), new[] { "CORP\\Guest" });

            Assert.True(authorizer.Authorize(roleMatch, "http://test.local/service"));
            Assert.True(authorizer.Authorize(shortRoleMatch, "http://test.local/service"));
            Assert.False(authorizer.Authorize(noRoleMatch, "http://test.local/service"));
        }

        [Fact]
        public void DefaultBasicAuthAuthorizer_UnauthenticatedPrincipal_ReturnsFalse()
        {
            var authorizer = new DefaultBasicAuthAuthorizer("admin", "");
            var unauthenticated = new GenericPrincipal(new GenericIdentity(""), new string[0]);

            Assert.False(authorizer.Authorize(unauthenticated, "http://test.local/service"));
            Assert.False(authorizer.Authorize(null, "http://test.local/service"));
        }

        [Fact]
        public void DispatchMessageInspector_WithAuthorizer_RejectsUnauthorizedCallerWith403()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("testuser", "password123", "Guest");
            var logger = new TraceSourceBasicAuthLogger();
            var authorizer = new DefaultBasicAuthAuthorizer("", "Admin"); // Only allow Admin role

            var inspector = new BasicAuthDispatchMessageInspector(validator, logger, "TestRealm", authorizer);

            Message request = Message.CreateMessage(MessageVersion.None, "http://test.local/action");
            var httpProp = new HttpRequestMessageProperty();
            string authHeader = "Basic " + Convert.ToBase64String(System.Text.Encoding.UTF8.GetBytes("testuser:password123"));
            httpProp.Headers["Authorization"] = authHeader;
            request.Properties[HttpRequestMessageProperty.Name] = httpProp;

            try
            {
                Assert.Throws<UnauthorizedAccessException>(() => inspector.AfterReceiveRequest(ref request, null, null));
            }
            finally
            {
                Thread.CurrentPrincipal = null;
                BasicAuthSecurityContext.Current = null;
            }
        }

        [Fact]
        public void DispatchMessageInspector_BeforeSendReply_Sets403ForbiddenOnReply()
        {
            var validator = new ConfigBasicAuthValidator();
            var logger = new TraceSourceBasicAuthLogger();
            var inspector = new BasicAuthDispatchMessageInspector(validator, logger, "TestRealm");

            Message reply = Message.CreateMessage(MessageVersion.None, null);
            inspector.BeforeSendReply(ref reply, 403); // Simulate 403 correlation state

            Assert.True(reply.Properties.TryGetValue(HttpResponseMessageProperty.Name, out var propObj));
            var httpReplyProp = (HttpResponseMessageProperty)propObj;
            Assert.Equal(HttpStatusCode.Forbidden, httpReplyProp.StatusCode);
            Assert.Equal("Forbidden", httpReplyProp.StatusDescription);
        }
    }
}
