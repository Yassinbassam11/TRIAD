# STRIDE proposals: one real-model run (A-05)

Date: 2026-12-25. Model: `qwen3.5:4b`, local Ollama, on Ahmed's laptop. Settings from `.env.example` (512 output tokens, 3 attempts, 120 s timeout, `reasoning_effort=none`). Input: the synthetic asset register. Run through `POST /internal/v1/assets/{asset_id}/stride`, one run per asset.

## Counts

| Asset | Result | Threats | Seconds |
|---|---|---|---|
| AST-SHOP-WEB | done | 5 | 80.8 |
| AST-MOBILE-API | done | 5 | 65.7 |
| AST-ASSIST-LLM | done | 6 | 71.0 |
| AST-WAF-PROXY | done | 5 | 63.8 |
| AST-DC01 | done | 5 | 58.8 |
| AST-LNX-APP01 | done | 5 | 59.1 |
| AST-FW-OPNSENSE | done | 5 | 73.2 |
| AST-FW-FORTIGATE | done | 3 | 44.5 |

Total: 39 threats in 517 s; 8 model calls; 1242 prompt tokens, 3180 output tokens.
By category: Spoofing 8, Tampering 8, Repudiation 8, Denial of Service 7, Information Disclosure 6, Elevation of Privilege 2.

## What we saw when reading the output

Claude read the output while building the feature. This is **not** a measured quality score and no team member has reviewed the threats yet.

- Every answer passed the JSON schema.
- 1 threat sentence(s) appear word for word on two assets (the two firewalls share the Spoofing sentence).
- Many threats are general and would fit most assets ("an attacker could impersonate a legitimate user").
- The model misread `never_block` (responders must not block this asset): for `AST-WAF-PROXY` it wrote "never blocks specific traffic", and for `AST-LNX-APP01` it gave the lack of such a rule as a reason for information leakage. Both reasons are wrong.
- So a person must read each threat before accepting it.

## All proposals (none reviewed)

### AST-SHOP-WEB

- **Spoofing**: An attacker could impersonate a legitimate customer to bypass authentication and access or modify sensitive customer PII. *Why:* This asset holds critical customer data where unauthorized identity assumption directly compromises privacy and trust.
- **Tampering**: A malicious actor could intercept the payment tokens to alter transaction details or redirect funds without authorization. *Why:* The integrity of financial transactions stored in this asset is essential for the security of the online shop's revenue and customer accounts.
- **Repudiation**: Without proper audit logging, it becomes impossible to verify if a specific user actually performed a transaction or data access. *Why:* The business service relies on accountability to resolve disputes and ensure compliance with financial regulations.
- **Information Disclosure**: Improper input validation could leak internal system details or expose customer PII through error messages or data exfiltration. *Why:* The web application serves as the primary entry point for sensitive information, making data leakage a direct risk to the retailer's reputation.
- **Denial of Service**: A coordinated attack could overwhelm the web app to prevent legitimate customers from accessing the online shop. *Why:* The availability of this service is critical for maintaining business operations and customer access to payment processing.

### AST-MOBILE-API

- **Spoofing**: An attacker could impersonate a legitimate mobile app user to bypass authentication and access customer PII. *Why:* This API is the primary entry point for the mobile app, making it critical for preventing unauthorized identity claims that expose sensitive personal data.
- **Tampering**: A compromised client device could alter location data before it reaches the server to mislead business logic or evade geofencing rules. *Why:* Since this API handles real-time location inputs, tampering here directly impacts the accuracy of services that depend on precise user positioning.
- **Repudiation**: An authenticated user could deny having submitted a specific order or location update if audit logs are not securely stored. *Why:* The integrity of transaction records and user actions processed by this API is essential for maintaining trust and enabling accountability within the business service.
- **Information Disclosure**: Improper input validation could leak internal system details or expose customer PII in error messages returned to the mobile app. *Why:* As a critical tier asset handling PII, this API must strictly prevent information leakage that could aid attackers in reconnaissance or data exfiltration.
- **Denial of Service**: A coordinated attack targeting the mobile app's traffic could overwhelm this API and disrupt access to location services for all users. *Why:* The availability of this API is a direct dependency for the mobile app's core functionality, making it vulnerable to service disruption that affects the entire user base.

### AST-ASSIST-LLM

- **Spoofing**: An attacker could impersonate a customer to submit fraudulent support tickets containing sensitive personal data. *Why:* The asset processes incoming support ticket data, making it vulnerable to identity fraud where malicious actors inject false information under the guise of legitimate users.
- **Tampering**: A compromised user session could allow an attacker to modify the content of a support ticket before it is processed by the LLM. *Why:* Since the asset relies on accurate input data to generate responses, any unauthorized alteration of ticket details could lead to incorrect advice or data leakage.
- **Repudiation**: An attacker could deny having submitted a malicious support ticket by claiming it was generated by an automated system or another user. *Why:* The lack of immutable audit logs for the support tickets means there is no definitive proof of who created specific requests, complicating accountability.
- **Elevation of Privilege**: A low-privileged user could attempt to escalate their role to access or modify high-priority customer data within the support system. *Why:* The asset handles critical business service data, and if an attacker gains elevated permissions, they could bypass restrictions to expose sensitive information.
- **Denial of Service**: A coordinated attack on the LLM inference engine could overwhelm the system and prevent legitimate customers from receiving support. *Why:* The asset is a critical dependency for the customer support service, so any disruption directly impacts the retailer's ability to assist its users.
- **Information Disclosure**: A vulnerability in the LLM's output generation could inadvertently reveal internal business logic or sensitive data embedded in the support tickets. *Why:* The asset processes and generates text based on ticket content, creating a risk that the model might leak proprietary information or private customer details during its responses.

### AST-WAF-PROXY

- **Spoofing**: An attacker could impersonate a legitimate user or service to bypass the firewall's access controls and inject malicious traffic into the online shop network. *Why:* The firewall acts as the primary gatekeeper for all incoming and outgoing traffic, making it the critical point where spoofed identities can compromise the entire business service.
- **Tampering**: A compromised administrator could alter the network configuration rules to allow unauthorized access or block legitimate traffic from specific services. *Why:* Since the firewall manages the flow of data for the online shop and its dependent APIs, tampering with its rules directly disrupts business operations and data integrity.
- **Repudiation**: An attacker could modify security logs to hide their actions or deny involvement in a specific attack that occurred through the firewall. *Why:* The asset stores critical security logs which are needed by downstream services like the LLM and Mobile API for auditing, making log tampering a significant risk to accountability.
- **Information Disclosure**: A misconfigured firewall rule could inadvertently expose internal network topology or sensitive configuration data to external attackers. *Why:* The network configuration stored on this asset contains details about the shop's infrastructure, and a disclosure of this data would aid attackers in targeting other dependent services.
- **Denial of Service**: An attacker could overwhelm the firewall with traffic to exhaust its resources, causing it to drop legitimate requests from the online shop and mobile API. *Why:* As a critical tier asset (Tier 1) that never blocks specific traffic but must enforce policies, a DoS attack on the firewall would paralyze the entire business service.

### AST-DC01

- **Spoofing**: An attacker could impersonate a legitimate user to authenticate against the domain controller, thereby gaining unauthorized access to internal identities. *Why:* This asset holds critical identity data that serves as the foundation for all other internal services.
- **Tampering**: A malicious actor could modify the Active Directory database to alter user privileges or create rogue accounts. *Why:* The integrity of identity records directly impacts the security posture of the entire internal IT environment.
- **Denial of Service**: An attacker could flood the domain controller with authentication requests to exhaust system resources and halt directory services. *Why:* The availability of this asset is a prerequisite for all dependent applications like AST-LNX-APP01 to function.
- **Information Disclosure**: A vulnerability in the domain controller could expose sensitive user credentials and group membership information to unauthorized parties. *Why:* Leaking identity data violates privacy requirements and compromises the confidentiality of the organization's internal structure.
- **Repudiation**: An attacker could forge digital signatures or log entries on the domain controller to deny involvement in malicious activities. *Why:* The domain controller is the primary source of truth for audit trails and accountability within the organization.

### AST-LNX-APP01

- **Spoofing**: An attacker could impersonate a legitimate internal user to access the server's administrative interfaces and exfiltrate sensitive data. *Why:* This asset holds 'internal' data categories that are critical for business operations, making unauthorized identity assumption a primary risk.
- **Tampering**: A compromised internal user could alter the server's configuration or software to disrupt the 'Internal IT' service availability. *Why:* The server is a foundational component for business services, so any modification could cascade into broader operational failures.
- **Denial of Service**: An attacker could exhaust the server's resources to prevent valid internal users from accessing necessary applications. *Why:* As a critical tier asset supporting core business functions, its availability is directly dependent on uninterrupted service delivery.
- **Information Disclosure**: A misconfigured firewall rule might inadvertently expose internal network details to external or unauthorized internal hosts. *Why:* The server's data dependencies and lack of specific 'never_block' rules create a risk of accidental information leakage.
- **Repudiation**: An administrator could deny having executed a specific command on the server if audit logs are not properly maintained or accessible. *Why:* The internal nature of the data requires strict accountability to prevent malicious actions from being hidden or denied later.

### AST-FW-OPNSENSE

- **Spoofing**: An attacker could impersonate a legitimate administrator to modify the network configuration, potentially allowing unauthorized access to internal IT services. *Why:* The firewall's role as the primary gatekeeper for Internal IT means its configuration integrity is critical to preventing external threats from reaching dependent assets like AST-DC01 and AST-LNX-APP01.
- **Tampering**: Malicious actors could alter security logs to hide evidence of a breach or mask the traffic patterns that would otherwise alert administrators to an intrusion. *Why:* Since the firewall generates and stores security logs, any tampering with this data undermines the organization's ability to detect and investigate attacks against its critical infrastructure.
- **Repudiation**: An attacker could deny having executed a specific rule change by claiming it was authorized or that the logs were corrupted, making forensic analysis difficult. *Why:* The firewall's ability to provide an immutable audit trail is essential for accountability when decisions are made that affect the availability of services needed by AST-DC01 and AST-LNX-APP01.
- **Elevation of Privilege**: A compromised user account on the firewall could be escalated to root, allowing the attacker to bypass security policies and open new ports for lateral movement. *Why:* Because the firewall controls access to the entire internal network, any elevation of privilege here grants unrestricted control over all dependent assets.
- **Denial of Service**: An attacker could overwhelm the firewall's processing capacity with malformed packets or excessive connection attempts, causing it to drop legitimate traffic. *Why:* The criticality tier 1 status and its role as a choke point for Internal IT mean that any DoS on the firewall would immediately disrupt services for AST-DC01 and AST-LNX-APP01.

### AST-FW-FORTIGATE

- **Spoofing**: An attacker could impersonate a legitimate administrator to modify the network configuration, potentially allowing unauthorized access to internal IT services. *Why:* The firewall acts as the primary gatekeeper for Internal IT, so compromising its config allows attackers to bypass security controls and reach critical business systems.
- **Tampering**: Malicious actors could alter the security logs to hide evidence of their activities or mask successful attacks from auditors and incident responders. *Why:* Since the firewall generates and stores security logs that are essential for monitoring network traffic and detecting intrusions, tampering with them undermines the organization's ability to investigate breaches.
- **Repudiation**: An attacker could modify the firewall's access rules or log entries to deny knowledge of their actions after they have been executed. *Why:* The integrity of the network configuration and logs is vital for accountability; if an attacker can repudiate changes made to the firewall, it becomes difficult to trace malicious activity back to its source.
