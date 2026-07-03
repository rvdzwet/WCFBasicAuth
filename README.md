# WCF Basic Authentication Middleware

[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Build Status](https://img.shields.io/badge/build-passing-brightgreen.svg)]()
[![Target Framework](https://img.shields.io/badge/.NET%20Framework-4.8-blue.svg)]()

> [!NOTE]
> **For Managers & Decision Makers**: Check out the **[Executive Summary & Non-Technical Guide](EXECUTIVE_SUMMARY.md)** for a business case overview, Active Directory compliance impact, zero-code deployment savings, and our recommended 4-phase enterprise rollout strategy.

Enterprise Basic Authentication middleware for **Windows Communication Foundation (WCF)** services targeting `.NET Framework 4.8`. Designed to secure **400+ enterprise services** across both external (**North-South**) and internal service-to-service (**East-West**) communication.

---

## 🏗️ Architecture & Core Principles

```mermaid
graph TD
    Client[External Client / UI / Postman] -->|HTTP Basic Auth Header| IIS[IIS / ASP.NET Host]
    IIS -->|1. IIS Native OS Validation Check| Middleware[WCFBasicAuth Middleware]
    Middleware -->|2. Active Directory Fallback Validation| AD[(Windows Active Directory)]
    Middleware -->|3. Establish Principal| WCFService[WCF Service Operation]
    WCFService -->|4. East-West Outbound Call| ClientInspector[WCF Client Inspector]
    ClientInspector -->|Inject Auth Header| InternalService[Internal WCF Service]
```

### Key Capabilities
1. **Hybrid IIS Native & Active Directory Validation**:
   - **IIS Native Validation**: If IIS Basic Authentication is enabled at the OS/IIS level, IIS authenticates the user before WCF executes. Our middleware automatically detects IIS validation (`HttpContext.Current.User.Identity.IsAuthenticated`), logs the audit event, and populates the WCF `ServiceSecurityContext` with the native Windows token.
   - **Active Directory Fallback Validation**: When IIS Anonymous Authentication is enabled (allowing custom authentication handling), our middleware intercepts the `Authorization: Basic <base64>` HTTP header and validates credentials directly against your domain controller using `System.DirectoryServices.AccountManagement.PrincipalContext`.
2. **Automated East-West Credential Propagation**:
   - Services calling other services (East-West) automatically resolve target AD service account credentials via `ConfigBasicAuthCredentialProvider` or forward the caller's identity via `ForwardingBasicAuthCredentialProvider`.
3. **Zero-Code Enterprise Deployment**:
   - Can be registered as a `<behaviorExtensions>` element in `machine.config` or IIS Shared Configuration to secure dozens or hundreds of applications without modifying individual service source code.

---

## 🚀 Getting Started & Configuration Guide

You can apply the middleware to your services using three distinct methods: **XML Configuration**, **Class Attribute**, or **Programmatic Setup**.

### Method 1: Zero-Code XML Configuration (`web.config` / `machine.config`) — *Recommended for Enterprise*

Step 1: Register the behavior extension in `<system.serviceModel>`:
```xml
<system.serviceModel>
  <extensions>
    <behaviorExtensions>
      <!-- Register the basicAuth extension element -->
      <add name="basicAuth" type="WCFBasicAuth.Configuration.BasicAuthBehaviorExtensionElement, WCFBasicAuth" />
    </behaviorExtensions>
  </extensions>

  <behaviors>
    <endpointBehaviors>
      <behavior name="SecureEndpointBehavior">
        <!-- Apply Basic Auth with default Active Directory validator and config credential provider -->
        <basicAuth realm="EnterpriseAD" />
      </behavior>
    </endpointBehaviors>
  </behaviors>

  <services>
    <service name="MyNamespace.OrderService">
      <endpoint address="" binding="basicHttpBinding" contract="MyNamespace.IOrderService" 
                behaviorConfiguration="SecureEndpointBehavior" />
    </service>
  </services>
</system.serviceModel>
```

Step 2: Configure outbound client credentials for East-West calls in `<appSettings>`:
```xml
<appSettings>
  <!-- Format: WCFAuth:Client:{UriPrefix_Or_Default} = domain\username:password -->
  <add key="WCFAuth:Client:http://internal-billing.corp.local/" value="CORP\svc-billing:SecretPass123" />
  <add key="WCFAuth:Client:http://internal-inventory.corp.local/" value="CORP\svc-inventory:SecretPass456" />
  <add key="WCFAuth:Client:Default" value="CORP\svc-default:SecretPass789" />
</appSettings>
```

---

### Method 2: Declarative Class Attribute (`[BasicAuthBehavior]`)

If you prefer code-level configuration over XML, simply decorate your service implementation class:

```csharp
using WCFBasicAuth.Attributes;

[BasicAuthBehavior(Realm = "EnterpriseAD")]
public class OrderService : IOrderService
{
    public Order GetOrder(int orderId)
    {
        // Check authenticated principal
        var user = System.Threading.Thread.CurrentPrincipal;
        if (!user.IsInRole("CORP\\OrderAdmins"))
        {
            throw new System.Security.SecurityException("Access denied.");
        }
        
        return new Order { Id = orderId };
    }
}
```

---

### Method 3: Programmatic API & Custom ServiceHost

For self-hosted Windows Services or custom `ServiceHostFactory` implementations:

```csharp
using System.ServiceModel;
using WCFBasicAuth.Behaviors;
using WCFBasicAuth.Providers;

var host = new ServiceHost(typeof(OrderService), new Uri("http://localhost:8080/OrderService"));

// Create behaviors
var validator = new ActiveDirectoryBasicAuthValidator(defaultDomain: "CORP");
var credProvider = ConfigBasicAuthCredentialProvider.FromAppSettings();
var logger = new TraceSourceBasicAuthLogger();

var basicAuthBehavior = new BasicAuthServiceBehavior(validator, logger, "EnterpriseAD");
host.Description.Behaviors.Add(basicAuthBehavior);

host.Open();
```

---

## 🌐 IIS Native Authentication vs. Middleware Validation

To ensure maximum security and flexibility across diverse hosting topologies:

1. **When IIS Basic Authentication is ENABLED in IIS**:
   - IIS handles the base64 decoding and validates against the Windows OS/Active Directory LSA (`LogonUser`).
   - Our WCF message inspector and ASP.NET HTTP module check `HttpContext.Current.User.Identity.IsAuthenticated`.
   - When detected, the middleware bypasses redundant AD lookups while still establishing the WCF `ServiceSecurityContext` and emitting structured audit logs.
2. **When IIS Anonymous Authentication is ENABLED (IIS Basic Auth Disabled)**:
   - Our middleware takes over, extracting the `Authorization: Basic <base64>` header.
   - It invokes `ActiveDirectoryBasicAuthValidator` (`System.DirectoryServices.AccountManagement.PrincipalContext`) to query Active Directory.
   - Upon successful domain authentication, the user's AD group memberships are fetched and assigned as roles on the `.NET` Principal.

---

## 🛡️ Service-Level Authorization (Access Control across 400+ Services)

To ensure that not every authenticated account or service can call sensitive endpoints, the middleware provides automated service-level authorization via `IBasicAuthAuthorizer`. When configured, any caller who is authenticated but not in the allowed user list or Active Directory domain roles will be rejected with **HTTP 403 Forbidden** (distinguishing authorization rejections from HTTP 401 authentication failures) and trigger a security audit event.

### 1. Nested XML Configuration (`web.config` / `machine.config`)
Administrators can define verbose, structured collections of allowed domain users and roles on WCF behavior extensions:
```xml
<behaviors>
  <!-- 1. Global Default Behavior in machine.config (applies baseline rules to all endpoints without behaviorConfiguration) -->
  <endpointBehaviors>
    <behavior>
      <basicAuth realm="EnterpriseAD">
        <allowedRoles>
          <add value="CORP\Domain Users" />
        </allowedRoles>
      </basicAuth>
    </behavior>

    <!-- 2. Named Service-Specific Behavior (referenced via behaviorConfiguration="FinanceAuth") -->
    <behavior name="FinanceAuth">
      <basicAuth realm="EnterpriseAD">
        <allowedRoles>
          <add value="CORP\FinanceUsers" />
          <add value="CORP\OrderAdmins" />
        </allowedRoles>
        <allowedUsers>
          <add value="CORP\svc-billing" />
        </allowedUsers>
      </basicAuth>
    </behavior>
  </endpointBehaviors>
</behaviors>
```

### 2. Declarative Attribute & Programmatic Authorization
You can also define allowed callers directly on your service implementation class or in code:
```csharp
// Attribute-level authorization
[BasicAuthBehavior(Realm = "EnterpriseAD", AllowedRoles = "CORP\\OrderAdmins, DOMAIN\\Finance", AllowedUsers = "CORP\\svc-billing")]
public class OrderService : IOrderService { ... }

// Programmatic authorization
var authorizer = new DefaultBasicAuthAuthorizer("CORP\\svc-billing", "CORP\\OrderAdmins");
var behavior = new BasicAuthServiceBehavior(validator, logger, "EnterpriseAD", authorizer);
```

---

## 🔗 East-West Service-to-Service Calls

When Service A calls Service B, attach our client inspector to the WCF channel factory:

```csharp
using System.ServiceModel;
using WCFBasicAuth.Behaviors;
using WCFBasicAuth.Providers;

var factory = new ChannelFactory<IBillingService>("BillingEndpoint");
var credProvider = ConfigBasicAuthCredentialProvider.FromAppSettings();

// Attach the BasicAuthEndpointBehavior to the client factory
factory.Endpoint.Behaviors.Add(new BasicAuthEndpointBehavior(
    validator: null, 
    credentialProvider: credProvider, 
    logger: null));

IBillingService client = factory.CreateChannel();

// When called, Authorization: Basic <base64> header is automatically attached!
client.ProcessBilling(new BillingRequest { OrderId = 123 });
```

---

## 🐍 Non-WCF Clients (ASP.NET Core, Python, Node.js, cURL)

Any application can interact with your secured WCF services by setting standard HTTP headers:

#### C# / ASP.NET Core (`HttpClient`)
```csharp
var client = new HttpClient();
var creds = Convert.ToBase64String(System.Text.Encoding.ASCII.GetBytes("CORP\\svc-client:Secret123"));
client.DefaultRequestHeaders.Authorization = new System.Net.Http.Headers.AuthenticationHeaderValue("Basic", creds);
var response = await client.GetAsync("http://service.corp.local/OrderService.svc/GetOrder?id=5");
```

#### Python (`requests`)
```python
import requests
from requests.auth import HTTPBasicAuth

response = requests.get(
    "http://service.corp.local/OrderService.svc/GetOrder?id=5",
    auth=HTTPBasicAuth("CORP\\svc-python", "Secret123")
)
```

---

## 📊 Auditing & Logging (Event Log & SIEM Integration)

All authentication attempts (successes, security failures, malformed headers, and exceptions) are routed through `IBasicAuthLogger`. The default implementation (`TraceSourceBasicAuthLogger`) writes to the `"WCFBasicAuth"` diagnostic trace source using standard .NET infrastructure.

To capture logs in the **Windows Event Log** or a **Trace File**, simply add trace listeners to `web.config` or `machine.config` without installing any third-party logging packages:
```xml
<system.diagnostics>
  <sources>
    <source name="WCFBasicAuth" switchValue="All">
      <listeners>
        <!-- Standard Windows Event Log Listener -->
        <add name="EventLogListener" type="System.Diagnostics.EventLogTraceListener" initializeData="WCFBasicAuth" />
        
        <!-- Standard XML Rolling File Listener -->
        <add name="FileListener" type="System.Diagnostics.XmlWriterTraceListener" initializeData="C:\logs\WCFBasicAuth.svclog" />
      </listeners>
    </source>
  </sources>
</system.diagnostics>
```

> [!TIP]
> Because the logging interface (`IBasicAuthLogger`) is completely pluggable, you can also inject custom logger implementations for **NLog**, **log4net**, **Serilog**, **Application Insights**, or **Splunk** if desired!

---

## 🧪 Running the Test Suite

The library includes an automated xUnit test suite covering unit tests, credential parsing, and AD fallback logic:
```powershell
dotnet test
```

---

## 📄 License
This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
