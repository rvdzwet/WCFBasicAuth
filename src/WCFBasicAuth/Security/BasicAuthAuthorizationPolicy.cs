using System;
using System.Collections.Generic;
using System.IdentityModel.Claims;
using System.IdentityModel.Policy;
using System.Security.Principal;

namespace WCFBasicAuth.Security
{
    /// <summary>
    /// WCF authorization policy that establishes the security context and principal
    /// after Basic Authentication validation succeeds.
    /// </summary>
    public class BasicAuthAuthorizationPolicy : IAuthorizationPolicy
    {
        private readonly IPrincipal _principal;
        private readonly string _id;

        public BasicAuthAuthorizationPolicy(IPrincipal principal)
        {
            _principal = principal ?? throw new ArgumentNullException(nameof(principal));
            _id = Guid.NewGuid().ToString();
        }

        public string Id => _id;

        public ClaimSet Issuer => ClaimSet.System;

        public bool Evaluate(EvaluationContext evaluationContext, ref object state)
        {
            // Add the principal to the WCF evaluation context properties
            evaluationContext.Properties["Principal"] = _principal;
            evaluationContext.Properties["Identities"] = new List<IIdentity> { _principal.Identity };
            return true;
        }
    }
}
