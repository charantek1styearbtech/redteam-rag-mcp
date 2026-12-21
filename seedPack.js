/**
 * Built-in Starter Bug Bounty Methodology Pack
 * Original, concise security research reference covering core OWASP / PortSwigger / API / Bug Bounty methodologies.
 */

const STARTER_DOCUMENTS = [
  {
    documentName: 'idor-bola-methodology.md',
    sourceUrl: 'local://seed/idor-bola-methodology',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['IDOR / BOLA', 'Authorization', 'API Security', 'REST APIs'],
    technologies: ['REST API'],
    content: `# IDOR & Broken Object Level Authorization (BOLA) Testing Methodology

## Object Ownership Validation Patterns
Test every endpoint accepting resource identifiers (numeric IDs, UUIDs, slugs, encoded tokens, filenames):
- Swap identifiers between User A and User B across GET, POST, PUT, PATCH, and DELETE.
- Check secondary and indirect endpoints: PDF exports, CSV downloads, webhook logs, notification feeds, email preview, and audit history often skip authorization checks present on the primary CRUD route.
- Test HTTP Parameter Pollution (HPP): pass \`?user_id=victim&user_id=attacker\` or JSON duplicate keys \`{"id": 100, "id": 101}\`.
- Test wrapped IDs and array syntax: \`{"user_ids": [victimId]}\` or \`?id[]=victimId\`.

## Identifier Discovery & Bypass Techniques
- Check older API versions (\`/api/v1/users/123\` vs \`/api/v2/users/123\`) where object-level guards may not be backported.
- Check UUID v1 predictability (timestamp-based) and leak sources in public profiles, GraphQL nodes, or invite links.
- Test HTTP method overrides (\`X-HTTP-Method-Override: PUT\`, \`_method=DELETE\`) and trailing slashes / case sensitivity.
- Verify multi-tenant isolation: test \`tenant_id\`, \`org_id\`, or \`workspace_id\` cross-tenant object references.

## Disclosed Bug Bounty Report Patterns (IDOR / BOLA)
- High-impact reports commonly chain read-only IDOR (leaking PII, API keys, or password reset tokens) with account takeover, or combine mass assignment with IDOR (\`PATCH /api/v1/users/{id}\` updating email/role).`,
  },
  {
    documentName: 'graphql-security-testing.md',
    sourceUrl: 'local://seed/graphql-security-testing',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['GraphQL', 'API Security', 'Authorization'],
    technologies: ['GraphQL'],
    content: `# GraphQL Security & Authorization Research

## Introspection & Schema Discovery
- Test standard endpoints: \`/graphql\`, \`/api/graphql\`, \`/v1/graphql\`, \`/graphiql\`, \`/playground\`.
- When \`__schema\` introspection is blocked, test bypasses:
  - Alternate HTTP methods (GET with \`?query=...\`, \`application/x-www-form-urlencoded\`).
  - Field suggestion leakage (Apollo/Graphene "Did you mean...?") via tools like Clairvoyance.
  - Newline/whitespace injection inside \`__schema\`, e.g. \`__schema\n{\`.

## Authorization, IDOR, and Batching Attacks
- Field-level authorization gaps: queries like \`node(id: "base64...")\`, \`user(id: ...)\`, or nested edges (\`organization { members { email apiKey } }\`) frequently check auth only on the root resolver, not child resolvers.
- Relay Global IDs: decode Base64 IDs like \`User:1042\` and re-encode adjacent IDs.
- Aliasing & Batching: bypass rate limits and brute-force OTP/passwords/MFA tokens by sending 100+ aliased mutations in a single HTTP request or JSON array batch \`[{query:...}, {query:...}]\`.
- Query depth & circular fragment DoS: deep nested relationships (\`author { posts { author { posts ... } } }\`) without cost/depth limits.`,
  },
  {
    documentName: 'jwt-authentication-weaknesses.md',
    sourceUrl: 'local://seed/jwt-authentication-weaknesses',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['JWT', 'Authentication', 'Authorization'],
    technologies: ['JWT'],
    content: `# JWT Implementation Weaknesses & Validation Bypasses

## Signature & Algorithm Confusion
- \`alg: none\` bypass: set header \`{"alg":"none","typ":"JWT"}\` (also try \`None\`, \`NONE\`) and strip the signature trailing section while keeping the trailing dot (\`header.payload.\`).
- RS256 to HS256 Key Confusion: if the server accepts both RSA and HMAC, obtain the server's public key (from \`/.well-known/jwks.json\`, TLS cert, or OpenID metadata) and sign an HS256 token using the public key PEM bytes as the HMAC secret.
- Weak HMAC secrets: crack HS256/HS384/HS512 secrets offline with \`hashcat -m 16500\`.

## Header Parameter Injection & Key Fetching
- \`kid\` (Key ID) injection: test path traversal (\`"kid": "../../../../dev/null"\` signed with empty string \`""\`) or SQL injection (\`"kid": "' UNION SELECT 'mykey' -- "\`).
- \`jku\` / \`x5u\` SSRF & arbitrary JWKS: point \`jku\` to an attacker-hosted JWKS JSON file; test URL parser differentials (\`https://trusted.com@attacker.com/jwks.json\`, open redirects on trusted domain).
- Embedded \`jwk\` header injection: include your own public JWK directly in the JWT header if the library trusts inline JWKs without an allowlist.

## Claim & Session Validation Flaws
- Test whether expired \`exp\`, \`nbf\`, \`iss\`, \`aud\`, or revoked tokens remain valid after password change or logout.
- Check critical claims: \`sub\`, \`email\`, \`role\`, \`tenant_id\`, \`email_verified\`.`,
  },
  {
    documentName: 'oauth-oidc-attacks.md',
    sourceUrl: 'local://seed/oauth-oidc-attacks',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['OAuth', 'Authentication', 'CSRF'],
    technologies: ['OAuth / OIDC'],
    content: `# OAuth 2.0 & OpenID Connect (OIDC) Testing Guide

## Redirect URI Validation Bypasses
- Test exact vs prefix/regex matching on \`redirect_uri\`:
  - Subdomain/suffix tricks: \`https://target.com.attacker.com\`, \`https://attacker-target.com\`.
  - Path traversal & normalization: \`https://target.com/callback/../../attacker\`, \`https://target.com/callback%2f..%2f..\`.
  - Chaining with open redirects on \`target.com\` (\`https://target.com/logout?next=https://attacker.com\`) to leak authorization \`code\` or implicit \`access_token\` in URL fragments/Referer headers.

## State, PKCE, and Account Linking Flaws
- Missing or non-validated \`state\` parameter -> Login CSRF forcing victim's browser to link attacker's OAuth identity.
- PKCE downgrade: strip \`code_challenge\` / \`code_verifier\` from token exchange to test if the authorization server enforces PKCE.
- Pre-account takeover via unverified email: register \`victim@company.com\` with password before victim signs in via Google/GitHub SSO; check if OAuth merges accounts without verifying email ownership.`,
  },
  {
    documentName: 'ssrf-cloud-metadata.md',
    sourceUrl: 'local://seed/ssrf-cloud-metadata',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['SSRF', 'Cloud Security'],
    technologies: ['AWS / Cloud'],
    content: `# Server-Side Request Forgery (SSRF) & Cloud Metadata Exploitation

## Common Injection Surfaces
- Webhooks, URL previewers, avatar/image fetchers, PDF/HTML renderers (wkhtmltopdf, headless Chrome, Puppeteer), XML/SVG parsers, \`jku\`/\`x5u\` JWT headers, import-from-URL features.

## IP & Hostname Filter Bypasses
- Alternate IP representations for \`127.0.0.1\` and \`169.254.169.254\`:
  - Decimal: \`http://2130706433/\`, \`http://2852039166/\`
  - Hex / Octal: \`http://0x7f000001/\`, \`http://0177.0.0.1/\`
  - Short IPv4 / IPv6: \`http://127.1/\`, \`http://[::1]/\`, \`http://[::ffff:169.254.169.254]/\`
- DNS rebinding (e.g., \`nip.io\`, \`sslip.io\`, or custom authoritative DNS alternating between public IP and \`169.254.169.254\`) to defeat TOCTOU DNS checks.
- HTTP 302 redirect from an allowlisted/public server pointing to \`http://169.254.169.254/latest/meta-data/iam/security-credentials/\`.

## Cloud Metadata Targets
- AWS IMDSv1: \`http://169.254.169.254/latest/meta-data/iam/security-credentials/\`
- AWS ECS Task Metadata: \`http://169.254.170.2$AWS_CONTAINER_CREDENTIALS_RELATIVE_URI\`
- GCP (requires \`Metadata-Flavor: Google\` header — test CRLF/header injection): \`http://metadata.google.internal/computeMetadata/v1/\`
- Azure (requires \`Metadata: true\` header): \`http://169.254.169.254/metadata/instance?api-version=2021-02-01\``,
  },
  {
    documentName: 'xss-csp-postmessage.md',
    sourceUrl: 'local://seed/xss-csp-postmessage',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['XSS', 'WAF Analysis'],
    technologies: ['Next.js / React'],
    content: `# Cross-Site Scripting (XSS), DOM Sinks & CSP Bypass

## High-Value DOM Sinks & Sources
- Sources: \`location.search\`, \`location.hash\`, \`document.referrer\`, \`window.name\`, \`postMessage\` \`event.data\`.
- Sinks: \`innerHTML\`, \`outerHTML\`, \`insertAdjacentHTML\`, \`document.write\`, \`eval\`, \`setTimeout(str)\`, \`dangerouslySetInnerHTML\`, Angular/Vue template injection, \`javascript:\` URLs in \`href\`/\`src\`.
- \`postMessage\` handlers: verify if \`event.origin\` is strictly checked (watch out for \`origin.includes('trusted.com')\` or \`origin.startsWith(...)\`).

## Sanitization & CSP Bypasses
- Mutation XSS (mXSS): mismatched namespaces (\`<svg><style><img src=x onerror=alert(1)></style></svg>\`, \`<noscript>\` parsing differences between DOMPurify versions and browsers).
- CSP Bypass vectors:
  - Whitelisted JSONP / CDN endpoints (\`script-src\` allowing \`*.googleapis.com\`, \`cdnjs\`, or AngularJS).
  - \`unsafe-inline\` or \`base-uri\` missing (inject \`<base href="https://attacker.com/">\`).
  - Dangling markup / script gadgets inside frameworks.`,
  },
  {
    documentName: 'sqli-nosqli-methodology.md',
    sourceUrl: 'local://seed/sqli-nosqli-methodology',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['SQL Injection', 'REST APIs'],
    technologies: ['SQL / Databases'],
    content: `# SQL Injection & NoSQL Injection Testing

## Non-Standard SQLi Contexts
- Beyond login forms, test \`ORDER BY\`, \`SORT\`, \`GROUP BY\`, \`LIMIT\`, JSON operators (\`->\`, \`->>\`), and second-order payloads stored in usernames/addresses and later interpolated into admin queries or batch reports.
- Parameterized queries still break when table names, column names, or sort directions are concatenated dynamically: test conditional error/boolean sorting like \`(CASE WHEN (1=1) THEN id ELSE name END)\`.

## NoSQL Operator Injection (MongoDB / CouchDB)
- Test JSON bodies or query bracket notation: \`{"username": {"$ne": null}, "password": {"$ne": null}}\` or \`username[$regex]=^a\`.
- Blind character extraction via \`$regex\` or \`$where\` timing/JS execution.`,
  },
  {
    documentName: 'request-smuggling-cache-poisoning.md',
    sourceUrl: 'local://seed/request-smuggling-cache-poisoning',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['Request Smuggling', 'Web Cache Poisoning', 'WAF Analysis'],
    technologies: ['Nginx / Reverse Proxy'],
    content: `# HTTP Request Smuggling & Web Cache Poisoning

## Request Smuggling (Desync)
- CL.TE / TE.CL: discrepancy between front-end CDN/proxy and back-end server parsing \`Content-Length\` vs \`Transfer-Encoding: chunked\`.
- Obfuscated TE headers: \`Transfer-Encoding: xchunked\`, \`Transfer-Encoding : chunked\`, duplicate headers, tab/newline folding.
- HTTP/2 downgrade smuggling (H2.CL / H2.TE): front-end speaks HTTP/2 and downgrades to HTTP/1.1 to the origin — inject \`content-length\` or \`transfer-encoding\` or CRLF inside HTTP/2 header values.

## Web Cache Poisoning & Deception
- Probe unkeyed headers: \`X-Forwarded-Host\`, \`X-Forwarded-Scheme\`, \`X-Original-URL\`, \`X-Rewrite-URL\`, \`Forwarded\`, \`True-Client-IP\`.
- Always use a cache-buster query param (e.g. \`?cb=test123\`) during testing to avoid poisoning real users!
- Web Cache Deception: request authenticated dynamic route with static extension like \`/account/settings/nonexistent.css\` or \`/api/me;.js\` and inspect \`X-Cache: HIT\` / \`CF-Cache-Status: HIT\` when unauthenticated.`,
  },
  {
    documentName: 'race-conditions-business-logic.md',
    sourceUrl: 'local://seed/race-conditions-business-logic',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['Race Conditions', 'Business Logic'],
    technologies: ['HTTP/2'],
    content: `# Race Conditions & Business Logic Flaws

## Single-Packet & Concurrent Limit-Overrun Testing
- Use HTTP/2 single-packet attacks (sending 20-30 requests simultaneously in one TCP packet) against:
  - Coupon / gift card redemption endpoints.
  - Wallet transfers, balance withdrawals, loyalty point claims.
  - Email/invite/seat quota enforcement and MFA OTP verification attempts.
- Multi-endpoint races: start a state transition (e.g. payment confirmation) concurrently with cart modification or refund.

## Business Logic Abuse Patterns
- Negative quantities, zero/fractional currency amounts, rounding discrepancies.
- Skipping workflow steps: jumping directly from \`/checkout/step1\` to \`/checkout/confirm\` without visiting \`/checkout/payment\`.
- Replaying signed tokens or idempotency keys across different objects.`,
  },
  {
    documentName: 'ssti-xxe-fileupload-traversal.md',
    sourceUrl: 'local://seed/ssti-xxe-fileupload-traversal',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['SSTI', 'XXE', 'File Upload', 'Path Traversal', 'Deserialization'],
    technologies: ['Python / Django / Flask', 'Java / Spring', 'PHP / Laravel', 'Node.js / Express'],
    content: `# SSTI, XXE, File Upload, Path Traversal & Deserialization

## Server-Side Template Injection (SSTI)
- Polyglot probe: \`\${{<%[%'"}}%\`. Engine identification: \`{{7*7}}\` (49) vs \`{{7*'7'}}\` (\`7777777\` in Jinja2 vs \`49\` in Twig), \`\${7*7}\` (Freemarker/EL), \`<%= 7*7 %>\` (ERB/EJS).

## XXE (XML External Entity)
- Look beyond \`application/xml\`: test SVG image uploads, DOCX/XLSX/PPTX files (unzip and inject \`<!ENTITY>\` inside \`[Content_Types].xml\` or \`document.xml\`), SAML responses, and JSON endpoints accepting \`Content-Type: application/xml\`.

## File Upload & Path Traversal
- SVG XSS: upload \`.svg\` containing \`<script>alert(document.domain)</script>\` served inline on the main origin.
- Zip Slip: archive entry named \`../../../../var/www/html/shell.php\`.
- Nginx \`alias\` traversal: \`/static../etc/passwd\` when \`location /static { alias /app/static/; }\` lacks a trailing slash.
- Prototype Pollution (Node.js): \`{"__proto__": {"isAdmin": true}}\` or \`constructor[prototype][polluted]=1\` chaining to RCE via EJS/Pug/Handlebars gadgets.`,
  },
  {
    documentName: 'recon-subdomains-owasp-checklist.md',
    sourceUrl: 'local://seed/recon-subdomains-owasp-checklist',
    repoName: 'Switchboard Bug Bounty Starter Pack',
    license: 'MIT',
    categories: ['Reconnaissance', 'Subdomain Enumeration', 'OWASP', 'WAF Analysis'],
    technologies: ['Nginx / Reverse Proxy', 'Java / Spring', 'Next.js / React'],
    content: `# Bug Bounty Reconnaissance & OWASP WSTG Essentials

## Attack Surface Mapping
- Subdomain enumeration: Certificate Transparency (\`crt.sh\`), \`subfinder\`, \`amass\`, DNS brute-forcing, and checking dangling CNAMEs (S3, GitHub Pages, Heroku, Azure, CloudFront) for subdomain takeover.
- JavaScript & Source Map mining: parse frontend bundles and \`.js.map\` files for hidden \`/api/\` endpoints, internal admin paths, GraphQL operations, feature flags, and hardcoded client secrets.
- Framework-specific high-yield targets:
  - Spring Boot: \`/actuator\`, \`/actuator/env\`, \`/actuator/heapdump\`, \`/v3/api-docs\`.
  - Next.js: \`/_next/data/\`, \`x-middleware-subrequest\` header bypass checks on vulnerable versions.
  - CORS misconfig check: send \`Origin: https://evil.com\` and \`Origin: null\` with authenticated cookies.`,
  },
];

module.exports = { STARTER_DOCUMENTS };
