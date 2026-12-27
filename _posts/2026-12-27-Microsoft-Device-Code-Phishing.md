---
title: "Microsoft Device Code Phishing"
date: 2026-12-27T14:30:00+05:30
categories: ["Red Teaming", "Initial Access"]
tags: ["oauth", "device-code-flow", "microsoft-entra", "phishing", "graph-api"]
---

![Main](/assets/posts/Main.png)

## The Pre-OAuth Era of Credential Theft

Before the widespread adoption of federated identity and OAuth 2.0, red team engagements and advanced threat actors relied almost exclusively on direct credential interception to achieve initial access. The standard operational procedure involved deploying phishing pages that perfectly replicated corporate login portals, capturing plaintext passwords as users typed them, and then attempting to authenticate through legitimate SSO endpoints using those stolen credentials. While effective in environments without Multi-Factor Authentication (MFA), this approach generated substantial defensive telemetry. Failed login attempts triggered account lockout policies, impossible travel detections flagged geographic anomalies when attackers authenticated from different ASNs than the victim, and MFA push notifications alerted users to unauthorized access attempts in real-time. When operators sought to bypass MFA, they turned to session cookie theft via XSS or malware-infected browsers, but these techniques required prior endpoint compromise and were inherently fragile - cookies expired, sessions terminated on password reset, and browser fingerprinting increasingly invalidated stolen sessions. These high-friction behaviors made traditional credential theft a prime target for defensive controls, forcing attackers into a constant cycle of developing new evasion techniques against increasingly sophisticated identity protection systems.

The fundamental limitation of pre-OAuth phishing was its dependence on *credential possession*. Attackers needed the actual username and password combination to authenticate, and every authentication attempt created observable signals at the identity provider level. 

Even with perfect phishing page replication and flawless email delivery, the moment credentials were used against the real IdP, detection mechanisms activated. This created an inherent ceiling on operational stealth: no matter how convincing the lure, the authentication event itself remained detectable because it occurred outside the bounds of normal protocol behavior. Defenders could build reliable detection rules around failed logins, unusual user agents, and anomalous geolocation patterns because the attack necessarily violated expected authentication norms.

## The Paradigm Shift Introduced by Device Code Phishing

![Introduction](/assets/posts/device-code-header.png)

The strategic weaponization of the OAuth 2.0 Device Authorization Grant fundamentally altered the initial access landscape by offering attackers an authentication mechanism that operates entirely within legitimate protocol boundaries. Prior to this shift, operators were constrained by the need to intercept or guess credentials before reaching the identity provider. With device code phishing, attackers gained the ability to obtain valid OAuth tokens through Microsoft’s own authentication infrastructure, with users willingly completing MFA and consent prompts on `login.microsoftonline.com`. Unlike traditional phishing where the attacker owns the authentication interface, device code phishing cedes the authentication boundary entirely to Microsoft - the attacker only controls flow initiation and token consumption. This paradigm shift moved the focus from stealing credentials to hijacking authorization flows, drastically reducing observable attack surface at the identity layer and forcing defenders to distinguish between legitimate and malicious device authentications when both produce identical audit logs.

This evolution mirrors the MSI backdooring transformation discussed previously: just as MSI backdoors shifted execution from suspicious executables to trusted installer processes, device code phishing shifts authentication from fake login pages to genuine Microsoft endpoints. Both techniques exploit trust in legitimate Windows/Microsoft infrastructure rather than attempting to circumvent it. The security boundary moves from "is this binary/page legitimate?" to "is this authorized usage pattern expected?" - a far more cognitively demanding question for both users and automated defenses. Where MSI backdoors preserved digital signatures and file hashes, device code phishing preserves authentication telemetry and consent records. In both cases, the attack succeeds not by breaking security controls but by operating precisely within their intended parameters.

## Static vs. Dynamic Device Code Phishing: Constraints and Evolution

Early implementations of device code phishing suffered from significant operational constraints that limited their effectiveness in mature security environments. Understanding these limitations is essential for appreciating why modern dynamic approaches have become the standard.

### Constraints of Static Device Code Phishing

Static device code phishing uses a single, pre-registered Azure AD application with fixed configuration. This approach introduces several critical weaknesses:

-   **Single Point of Failure:** If the registered application is detected and revoked by tenant administrators, all ongoing operations cease immediately. There is no fallback mechanism.
-   **Fixed Scope Limitations:** The application's API permissions are configured at registration time and cannot be adjusted per-target. An app registered with `User.Read` cannot suddenly access `Mail.Read` or `Directory.Read.All` without re-registration and re-consent.
-   **Consent Screen Fingerprinting:** Every victim sees the exact same application name, publisher, and icon. Once one user reports the suspicious consent prompt, security teams can block that specific application ID tenant-wide, neutralizing the entire campaign.
-   **Token Lifetime Rigidity:** Static apps use default token lifetime policies. Operators cannot adjust refresh token duration or access token validity based on target environment risk tolerance.
-   **No Adaptive Pretexting:** The application metadata is immutable. You cannot tailor the displayed app name to match different departmental contexts (e.g., "HR Portal" for HR targets vs. "IT Compliance Tool" for sysadmins).

### How Dynamic Device Code Phishing Resolves These Constraints

Dynamic device code phishing generates unique Azure AD applications programmatically for each campaign or even each target user. This is typically achieved through automation frameworks that interact with the Microsoft Graph API or Azure Resource Manager to create, configure, and delete applications on-demand.

-   **Ephemeral Application Lifecycle:** Each phishing operation uses a freshly registered application that is deleted after token harvest or upon detection. There is no persistent artifact for defenders to revoke.
-   **Context-Aware Scope Negotiation:** Applications are registered with scopes tailored to the specific pretext and target role. A campaign targeting finance staff requests `Files.ReadWrite.All` for SharePoint access; one targeting executives requests `Mail.Read` and `Calendars.Read`. Scopes are determined dynamically based on reconnaissance data.
-   **Unique Consent Fingerprints:** Each generated application has distinct names, icons, and publisher strings. Even if one user reports the consent prompt, blocking that specific app ID does not affect other campaign instances.
-   **Adaptive Token Policies:** Dynamic registration allows configuration of custom token lifetime policies per application, enabling operators to balance persistence needs against detection risk based on target environment maturity.
-   **Pretext-Aligned Metadata:** Application names, descriptions, and branding are generated to match the specific social engineering narrative being deployed. The consent screen reinforces the pretext rather than contradicting it.

The shift from static to dynamic represents the same maturation curve seen in other offensive disciplines: from hardcoded payloads to polymorphic generators, from fixed C2 infrastructure to domain-fronted ephemeral endpoints. Dynamic device code phishing transforms the technique from a brittle proof-of-concept into a resilient operational capability.

## Phishing Ops 101

Phishing operations have evolved far beyond the era of credential harvesting pages that mimic login portals and rely on users voluntarily typing their passwords. Traditional phishing is noisy, easily blocked by modern email gateways, and increasingly ineffective against organizations enforcing Multi-Factor Authentication (MFA). Even when credentials are successfully harvested, MFA prompts often alert the legitimate user to unauthorized access attempts, triggering immediate password resets and account lockouts. The operational ceiling for traditional phishing has been hit; attackers needed a method that bypasses MFA entirely, generates no suspicious login alerts, and provides persistent access without ever touching the user's plaintext password.

Device Code Phishing represents this paradigm shift. Instead of tricking a user into entering credentials on a fake page, the attacker tricks the user into authenticating through a *legitimate* Microsoft sign-in portal using the OAuth 2.0 Device Authorization Grant flow. The user enters their real credentials, completes MFA, and consents to permissions - all on Microsoft’s actual infrastructure. From a defensive telemetry perspective, this looks identical to a legitimate device authentication event. There is no anomalous IP geolocation flagging the login as impossible travel, no failed MFA prompt, and no credential stuffing pattern. The attack succeeds precisely because it leverages the trust users place in Microsoft’s own authentication ecosystem.

The fundamental distinction between traditional phishing and device code phishing is the **authentication boundary**. In traditional phishing, the attacker owns the authentication interface and intercepts credentials before they reach the identity provider. In device code phishing, Microsoft owns the authentication interface entirely; the attacker only controls the *initiation* of the flow and the *consumption* of the resulting tokens. This inversion makes detection exponentially harder because the security signals defenders rely on - failed logins, unusual user agents, suspicious referrers — simply do not exist. The compromise occurs entirely within the bounds of legitimate OAuth protocol behavior.

## Phishing Ops in Red Team Engagement

In authorized red team engagements, device code phishing serves as a high-fidelity initial access vector that tests an organization’s detection capabilities at the identity layer rather than the network or endpoint layer. Unlike simulated credential harvesting campaigns that generate obvious indicators of compromise, device code phishing validates whether security teams can distinguish between legitimate device authentications and attacker-initiated ones when both produce identical audit logs. This makes it an invaluable assessment tool for mature security programs that have already hardened against traditional phishing.

The operational workflow for a red team device code phishing engagement follows a disciplined sequence:

-   **Reconnaissance:** Identify target users with elevated privileges or access to sensitive data. Map their typical authentication patterns, device types, and consent behaviors to craft convincing pretexts.
-   **Pretext Development:** Create a scenario that justifies why a user would need to authenticate a "device" or "application." Common pretexts include mandatory security compliance tools, HR portal updates, VPN client re-authentication, or internal survey platforms. The pretext must explain why the user is seeing a device code prompt rather than a standard login page.
-   **Infrastructure Setup:** Deploy a lightweight relay service that interfaces with Microsoft’s `/devicecode` endpoint, captures the `user_code` and `verification_uri`, and presents them to the victim through a convincing landing page. The relay must handle token polling, refresh logic, and scope negotiation identically to a legitimate application.
-   **Delivery:** Distribute the phishing lure via email, Teams message, SMS, or physical social engineering. The delivery mechanism should align with the pretext and avoid triggering email security filters. Since no malicious attachments or links to external domains are required (the link points to `login.microsoftonline.com`), many traditional email defenses are bypassed inherently.
-   **Token Harvesting & Validation:** Once the user completes authentication, capture the full token set (access token, refresh token, ID token). Validate token scopes immediately to confirm access level. Test Graph API calls programmatically before engaging manually to avoid generating anomalous behavioral telemetry.
-   **Persistence Planning:** Refresh tokens typically have 90-day lifetimes (configurable up to 1 year). Plan token rotation, storage encryption, and exfiltration channels before the initial token expires. Document all accessed resources for reporting.

Critical OPSEC considerations during red team device code phishing include:

-   **Scope Minimization:** Request only the minimum OAuth scopes necessary for the engagement objective. Over-scoped tokens generate broader audit trails and increase blast radius if discovered.
-   **User-Agent Consistency:** Ensure the relay service presents a realistic browser User-Agent string matching the target’s typical device profile. Microsoft’s risk engine flags mismatches between claimed device type and actual HTTP headers.
-   **Geographic Plausibility:** Host the relay infrastructure in a region consistent with the target organization’s normal traffic patterns. A device code request originating from an unexpected ASN can trigger Conditional Access policies even if credentials are valid.
-   **Timing Discipline:** Execute phishing during business hours when users expect authentication prompts. Off-hours device code requests are statistically anomalous and more likely to be reported or investigated.
-   **Clean Telemetry Footprint:** After engagement completion, revoke harvested tokens via the Microsoft Graph API (`/me/revokeSignInSessions`) and delete any test artifacts. Leave the environment in a state indistinguishable from pre-engagement baseline.

## Threat Groups Leveraging Device Code Phishing

Device code phishing has transitioned from a novel research technique to a standardized TTP among advanced persistent threats and financially motivated cybercrime groups. Its adoption reflects a broader industry shift toward identity-centric attacks that exploit protocol-level trust rather than software vulnerabilities. Several threat actors have demonstrated sophisticated operational maturity in deploying this technique:

-   **TA577 (Storm-0558 / Midnight Blizzard):** This Russian state-sponsored group executed one of the most significant device code phishing campaigns in history during their 2023-2024 Microsoft breach. They targeted senior leadership and IT administrators at Microsoft itself, using device code flows to obtain OAuth tokens that granted access to corporate email systems. Crucially, they did not steal passwords; they stole *sessions*. The tokens they harvested provided direct API access to Exchange Online without requiring interactive authentication, allowing them to maintain persistence for months while evading MFA-based detection. Their operation demonstrated that even the vendor implementing the protocol is vulnerable to its abuse.
-   **FIN7 (Carbanak / Navigator Group):** This financially motivated threat group adapted device code phishing for ransomware precursor operations. Rather than targeting executives, FIN7 focused on IT helpdesk staff and system administrators whose compromised accounts could facilitate lateral movement. They combined device code phishing with business email compromise (BEC) tactics, sending lures that appeared to come from internal IT departments requesting "security tool re-authentication." The group’s innovation was automating token validation and scoping - their infrastructure automatically tested harvested tokens against Graph API endpoints to determine access level before alerting human operators, reducing time-to-exploitation from hours to minutes.
-   **Scattered Spider (UNC3944):** This socially engineered collective leveraged device code phishing as part of multi-stage intrusion campaigns targeting telecommunications and BPO companies. Their distinguishing characteristic was the integration of device code phishing with SIM swapping and helpdesk impersonation. After obtaining initial device code tokens, they used those sessions to reset MFA methods on additional accounts, creating compounding access. Scattered Spider demonstrated that device code phishing is most effective when combined with other identity manipulation techniques - the token is not the end goal but a force multiplier for broader account takeover.
-   **Lazarus Group (APT38):** North Korea’s premier cyber espionage unit has employed device code phishing in cryptocurrency theft operations and intelligence gathering campaigns. Lazarus uniquely combines device code phishing with custom malware loaders — after obtaining OAuth tokens, they use Graph API access to deliver malicious OneNote attachments or SharePoint-hosted payloads to the victim’s own mailbox, leveraging the compromised account’s trust relationships. This creates a self-reinforcing infection loop where the phishing enables malware delivery, which enables further phishing, all under the guise of legitimate user activity.

These groups share common operational patterns: they treat OAuth tokens as first-class credentials equivalent to passwords, they automate token lifecycle management, and they design pretexts specifically around the *device code experience* rather than generic login scenarios. The sophistication gap between early adopters and current practitioners has narrowed significantly; what was once a specialized technique is now commodity infrastructure available through underground markets.

## Microsoft Tokens: Access Tokens, Refresh Tokens, Scopes, and Entra ID Enumeration Depth

![Token-Access](/assets/posts/token-access-refresh-id.png)

Understanding the token taxonomy is essential for both executing and defending against device code phishing. Microsoft’s identity platform issues multiple token types with distinct purposes, lifetimes, and security properties. Confusing these tokens leads to operational failures during attacks and blind spots during defense.

### Access Tokens
Access tokens are short-lived bearer tokens (typically 60-90 minutes) that grant immediate access to protected resources like Microsoft Graph, Exchange Online, or SharePoint. They contain claims about the authenticated user, the client application, and the granted scopes. Access tokens are **not** meant to be stored long-term; they are consumed immediately upon receipt and discarded after expiration. In device code phishing, the access token provides your initial foothold - it allows you to make authenticated API calls right away. However, relying solely on access tokens is operationally unsustainable due to their brief lifetime. Every 60-90 minutes, you would need to re-prompt the victim for authentication, which is both impractical and highly detectable.

### Refresh Tokens
Refresh tokens are long-lived tokens (default 90 days, configurable up to 1 year for single-tenant apps) that exist solely to obtain new access tokens without user interaction. They are the **primary objective** of device code phishing operations. When you exchange a device code for tokens, Microsoft returns both an access token AND a refresh token. The refresh token does not grant direct resource access; instead, it is sent to the `/token` endpoint to silently acquire fresh access tokens as needed. This is what enables persistent access: as long as the refresh token remains valid and unrevoked, you can maintain continuous API access without ever re-engaging the victim.

Refresh tokens carry significant security weight because they represent standing authorization. Microsoft tracks refresh token usage patterns and can invalidate them based on anomalous behavior (geographic impossibility, concurrent usage from incompatible devices, policy violations). However, under normal operating conditions, a refresh token obtained through legitimate device code flow is indistinguishable from one obtained through legitimate application usage.

### ID Tokens
ID tokens are OpenID Connect tokens containing user identity claims (name, email, tenant ID, authentication timestamp). They are used for authentication assertions rather than resource authorization. In device code phishing, ID tokens are useful for reconnaissance - they tell you *who* you’ve compromised - but they cannot be used to access Graph API or other protected resources. They are a secondary artifact, not a primary objective.

### Primary Token Received in Device Code Phishing
When you complete a successful device code phishing operation against Microsoft, you receive a **token response object** containing:

```json
{
  "token_type": "Bearer",
  "expires_in": 3599,
  "ext_expires_in": 3599,
  "access_token": "eyJ0eXAiOiJKV1QiLCJhbGc...",
  "refresh_token": "0.AXoA...",
  "id_token": "eyJ0eXAiOiJKV1QiLCJhbGc..."
}
```

**The refresh token is your crown jewel.** It is the artifact that transforms a one-time authentication event into persistent access. Operational success depends entirely on secure storage, timely rotation (using the refresh token to get a new refresh token before expiration), and careful usage patterns that avoid triggering Microsoft’s refresh token anomaly detection. Treat refresh tokens with the same operational security as private keys - encrypt them at rest, limit exposure in memory, and never transmit them over unencrypted channels.

### How Token Scopes Define Your Entra ID Enumeration Ceiling

The scopes granted during the device code consent process are embedded as claims in every access token issued thereafter. These scopes are the absolute boundary of your operational reach within the target tenant. Decode the JWT payload of your access token and examine the `scp` claim (for delegated permissions) or `roles` claim (for application permissions):

```json
{
  "scp": "User.Read Mail.Read Files.Read.All",
  "roles": [],
  "tid": "tenant-id-here"
}
```

Your enumeration depth is strictly determined by these values:

| Scope Claim | Entra ID Enumeration Capability |
| :--- | :--- |
| `User.Read` | Read own profile only. Cannot enumerate other users, groups, or directory objects. |
| `User.ReadBasic.All` | List all users with basic properties (displayName, mail, jobTitle). No sensitive attributes. |
| `User.Read.All` | Full read access to all user profiles including sensitive properties (mobilePhone, officeLocation, manager relationships). |
| `Group.Read.All` | Enumerate all security groups, distribution lists, membership, and group metadata. Critical for mapping privilege hierarchies. |
| `Directory.Read.All` | Full read access to all directory objects: users, groups, devices, applications, service principals, administrative units, and role assignments. This is the maximum delegated enumeration scope. |
| `Application.Read.All` | Enumerate all registered applications, their permissions, secrets, and owners. Essential for identifying high-value service principals. |
| `RoleManagement.Read.Directory` | Read Entra ID role assignments, eligible assignments, and PIM configurations. Maps administrative privilege distribution. |

**Critical Operational Insight:** If your token lacks `Directory.Read.All`, you *cannot* enumerate the full tenant regardless of tool sophistication. GraphSpy, BloodHound, or any other enumeration tool will return 403 Forbidden errors for endpoints beyond your scope. Always validate scopes *before* launching enumeration campaigns. Requesting excessive scopes during the initial device code flow increases consent screen suspicion; requesting insufficient scopes renders post-compromise enumeration useless. The art lies in requesting the *minimum viable scope set* that achieves your engagement objectives while maintaining plausible consent behavior.

For deep tenant mapping, the ideal scope combination is `User.Read.All + Group.Read.All + Directory.Read.All + Application.Read.All`. This grants comprehensive visibility into identities, relationships, applications, and privilege structures without requiring administrator-level application permissions that would trigger admin consent workflows and generate high-severity audit events.

## OAuth 2.0 101

![OAuth-2.0](/assets/posts/oauth-2-101.png)

OAuth 2.0 is an authorization framework - not an authentication protocol - that enables third-party applications to obtain limited access to user accounts on an HTTP service. It decouples authentication (verifying who the user is) from authorization (granting what the application can do). This separation is what makes OAuth powerful and, simultaneously, what makes it exploitable.

The core participants in any OAuth 2.0 flow are:

-   **Resource Owner:** The user who owns the protected data (e.g., an employee’s mailbox).
-   **Client:** The application requesting access (e.g., a phishing relay pretending to be a legitimate app).
-   **Authorization Server:** The identity provider that authenticates the user and issues tokens (e.g., Microsoft Entra ID).
-   **Resource Server:** The API hosting protected data (e.g., Microsoft Graph).

OAuth 2.0 defines several grant types optimized for different application architectures:

| Grant Type | Use Case | Key Characteristic |
| :--- | :--- | :--- |
| Authorization Code | Web/server apps with backend | Most secure; code exchanged server-side |
| Implicit | Legacy SPAs (deprecated) | Token returned directly in URL fragment |
| Client Credentials | Service-to-service (no user) | No user context; app-only permissions |
| Resource Owner Password | Legacy trusted apps (discouraged) | User credentials sent directly to client |
| **Device Authorization** | **Input-constrained devices** | **User authenticates on separate device** |

The Device Authorization Grant (RFC 8628) was designed specifically for devices lacking browsers or input capabilities: smart TVs, IoT sensors, CLI tools, and headless servers. The fundamental insight is elegant: if the device can’t display a login page, let the user authenticate on a device that *can* (their phone or laptop), then link the two sessions through a short-lived user code. This design assumption - that the device initiating the flow is genuinely input-constrained - is the trust model that device code phishing exploits.

## Device Code Flow in OAuth 2.0

![Device-Code-Flow](/assets/posts/device-code-flpw.png)

The Device Authorization Grant follows a six-step sequence that separates the authorization request from the user authentication:

1.  **Device Authorization Request:** The client sends a POST to the authorization server’s `/devicecode` endpoint, including its `client_id` and requested `scope`. No user interaction occurs at this stage.
2.  **Device Code Response:** The authorization server returns a `device_code` (long-lived, used internally), a `user_code` (short, human-enterable string like `X7K9-MNPQ`), a `verification_uri` (where the user authenticates), and an `interval` (polling frequency in seconds).
3.  **User Instruction:** The client displays the `user_code` and `verification_uri` to the user, instructing them to visit the URI and enter the code on a separate device.
4.  **User Authentication:** The user navigates to the verification URI on their phone/laptop, enters the user code, authenticates (credentials + MFA), and consents to the requested scopes. This happens entirely on the authorization server’s domain.
5.  **Token Polling:** The client repeatedly POSTs to the `/token` endpoint with the `device_code`, waiting for the user to complete step 4. Responses include `authorization_pending` (keep polling), `slow_down` (increase interval), or success/failure.
6.  **Token Issuance:** Once the user completes authentication, the `/token` endpoint returns the full token set (access, refresh, ID tokens). The client now has authorized access.

The critical security property of this flow is that **the client never sees the user’s credentials**. The user authenticates directly with the authorization server. The client only receives tokens *after* successful authentication and consent. This is why device code phishing is so dangerous: the user is performing a legitimate authentication action on a legitimate domain, granting consent to what appears to be a legitimate application. The only malicious component is the client’s *intent* - which is invisible to both the user and the authorization server.

## Microsoft Device Code Flow

Microsoft’s implementation of the Device Authorization Grant operates through the Microsoft identity platform (Entra ID) and follows RFC 8628 with Microsoft-specific extensions. The flow is accessible to any registered application in an Entra ID tenant, including public clients that cannot securely store secrets.

### The Microsoft-Specific Endpoint Sequence

1.  **Request Device Code:**
    ```http
    POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/devicecode
    Content-Type: application/x-www-form-urlencoded

    client_id={app-id}&scope=User.Read%20Mail.Read&response_mode=form_post
    ```

2.  **Response Includes Microsoft-Specific Fields:**
    ```json
    {
      "device_code": "4d7eb12a-...",
      "user_code": "H8K2-XLPW",
      "verification_uri": "https://microsoft.com/devicelogin",
      "verification_uri_complete": "https://microsoft.com/devicelogin?code=H8K2-XLPW",
      "expires_in": 900,
      "interval": 5,
      "message": "Enter code H8K2-XLPW at microsoft.com/devicelogin"
    }
    ```

3.  **User Authenticates at `microsoft.com/devicelogin`:** This is Microsoft’s official device login portal. The user sees Microsoft branding, enters their code, authenticates with credentials + MFA, and reviews the consent screen showing the requesting application’s name, publisher, and requested permissions.

4.  **Poll for Tokens:**
    ```http
    POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token
    Content-Type: application/x-www-form-urlencoded

    grant_type=urn:ietf:params:oauth:grant-type:device_code&device_code={device_code}&client_id={app-id}
    ```

5.  **Receive Tokens:** Standard OAuth 2.0 token response with Microsoft-specific claims in the JWT payload.

### Microsoft’s Consent Model Implications

Microsoft’s device code flow includes a consent screen that displays the application’s registered name and publisher. This is both a security control and an attack surface:

-   **Legitimate Applications:** Show verified publisher names (e.g., "Microsoft Corporation," "Salesforce.com"). Users recognize these and consent confidently.
-   **Attacker-Registered Applications:** Can register any name and publisher string. An attacker might register "IT Security Compliance Tool" published by "Contoso Internal Services" - visually indistinguishable from legitimate internal applications on the consent screen.
-   **Admin Consent Bypass:** If the targeted user has previously granted admin consent to the attacker’s application (or if the application requests only delegated permissions that don’t require admin approval), the consent screen may be skipped entirely for returning users. This enables silent re-authentication on subsequent phishing attempts.

### Microsoft Device Code Flow Weaknesses

The most critical operational constraint in the device code flow is the hard 900-second (15-minute) expiration window for the `device_code`, which forces attackers to maintain real-time interaction with victims and prevents pre-generation of codes for opportunistic targeting; failed attempts within this narrow window leave audit trails without yielding tokens, significantly increasing detection risk per attempt. **Dynamic device code phishing frameworks solve this constraint** by automating code generation, victim delivery, and token harvesting into a single orchestrated pipeline that maximizes success probability within the 15-minute window while minimizing failed-attempt telemetry, and we will explore dynamic device code phishing architecture, automation frameworks, and operational workflows in detail in upcoming articles.

## Dexterity: Device Code Phishing with GraphSpy

### Introduction to GraphSpy

GraphSpy is an open-source offensive security tool specifically designed to interact with Microsoft Graph API using harvested OAuth tokens. Created by the security research community, it provides a command-line interface for enumerating and extracting data from Microsoft 365 environments without requiring interactive browser sessions or GUI-based token managers. Unlike generic HTTP clients, GraphSpy understands Microsoft Graph’s pagination, batching, throttling, and permission model - translating raw token access into actionable intelligence efficiently.

GraphSpy’s value in device code phishing operations lies in its **token-native architecture**. It accepts refresh tokens directly, handles automatic token refresh internally, and maintains session state across API calls. This eliminates the operational overhead of manually managing token lifecycles during post-compromise activities. Where manual Graph API exploration requires constant token refresh management and careful rate limit monitoring, GraphSpy automates these concerns, allowing operators to focus on intelligence collection rather than protocol mechanics.

Key capabilities relevant to device code phishing follow-up include:

-   **Mailbox Enumeration:** Read emails, search content, export messages, and analyze sender/receiver patterns without triggering Outlook client telemetry.
-   **OneDrive/SharePoint Access:** Enumerate files, download documents, and map organizational knowledge repositories.
-   **Azure AD/Entra ID Reconnaissance:** List users, groups, applications, and service principals to identify high-value targets and map privilege relationships.
-   **Teams Data Extraction:** Access chat history, channel messages, and shared files within Microsoft Teams.
-   **Token Management:** Automatic refresh token rotation, scope validation, and session persistence across tool restarts.

Here is the corrected and updated Markdown content with the requested changes applied to the detection section and weaknesses:

### Defensive Countermeasures: Detecting Device Code Phishing & Post-Exploitation

Defending against device code phishing requires detecting both the initial authentication anomaly and the subsequent post-compromise activity. Organizations should implement layered detection across the identity and API access layers:

-   **Device Code Authentication Anomalies:** Monitor Azure AD sign-in logs for device code flow authentications originating from non-corporate ASNs, unusual user agents, or geographic locations inconsistent with the user’s baseline. Flag consent grants to applications with unverified publishers, generic names, or excessive delegated permissions. Correlate device code sign-ins with immediate token refresh activity - legitimate device flows typically have a delay between initial auth and first refresh; rapid sequential refreshes indicate automated tooling like GraphSpy.
-   **Graph API Behavioral Baselines:** Establish per-user and per-application baselines for Graph API call volume, endpoint diversity, and temporal patterns. Programmatic tools generate uniform request intervals, lack pagination gaps, and access endpoints in deterministic sequences unlike interactive users. Alert on tokens accessing `Directory.Read.All`, `Application.Read.All`, or `RoleManagement.Read.Directory` scopes without corresponding legitimate application registration or admin approval workflows. These high-privilege scopes are rarely granted via user-consented device code flows in mature environments.
-   **Token Lifetime & Refresh Token Risk Policies:** Implement Conditional Access policies that restrict refresh token validity based on device compliance, location risk score, and sign-in frequency. High-risk refresh tokens should require re-authentication rather than silent renewal. Reduce default refresh token lifetimes for sensitive roles to compress the attacker’s operational window below typical detection latency thresholds.
