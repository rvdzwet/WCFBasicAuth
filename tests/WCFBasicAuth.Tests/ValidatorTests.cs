using System;
using System.Collections.Generic;
using System.Security.Principal;
using WCFBasicAuth.Providers;
using Xunit;

namespace WCFBasicAuth.Tests
{
    public class ValidatorTests
    {
        [Fact]
        public void ConfigValidator_ValidCredentials_ReturnsTrueAndSetsPrincipal()
        {
            var users = new Dictionary<string, string>
            {
                { "jsmith", "Secret123" }
            };
            var validator = new ConfigBasicAuthValidator(users);

            bool isValid = validator.Validate("jsmith", "Secret123", out IPrincipal principal);

            Assert.True(isValid);
            Assert.NotNull(principal);
            Assert.Equal("jsmith", principal.Identity.Name);
            Assert.True(principal.Identity.IsAuthenticated);
            Assert.True(principal.IsInRole("Users"));
        }

        [Fact]
        public void ConfigValidator_DomainPrefixStripped_Success()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("jsmith", "Secret123", "Admin", "Finance");

            bool isValid = validator.Validate("CORP\\jsmith", "Secret123", out IPrincipal principal);

            Assert.True(isValid);
            Assert.NotNull(principal);
            Assert.True(principal.IsInRole("Admin"));
            Assert.True(principal.IsInRole("Finance"));
        }

        [Fact]
        public void ConfigValidator_InvalidPassword_ReturnsFalse()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("jsmith", "Secret123");

            bool isValid = validator.Validate("jsmith", "WrongPassword", out IPrincipal principal);

            Assert.False(isValid);
            Assert.Null(principal);
        }

        [Fact]
        public void ConfigValidator_UnknownUser_ReturnsFalse()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("jsmith", "Secret123");

            bool isValid = validator.Validate("unknown_user", "Secret123", out IPrincipal principal);

            Assert.False(isValid);
            Assert.Null(principal);
        }

        [Fact]
        public void ConfigValidator_NullOrEmptyInput_ReturnsFalse()
        {
            var validator = new ConfigBasicAuthValidator();
            validator.AddUser("jsmith", "Secret123");

            Assert.False(validator.Validate("", "Secret123", out _));
            Assert.False(validator.Validate("jsmith", null, out _));
            Assert.False(validator.Validate(null, null, out _));
        }
    }
}
