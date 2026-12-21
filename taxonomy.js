/**
 * Bug Bounty Knowledge Taxonomy & Query Understanding Classifier
 * Detects vulnerability categories, technology stack, protocols, components,
 * and evaluates whether a request should trigger Bug Bounty RAG enrichment.
 */

const KNOWLEDGE_CATEGORIES = [
  'Reconnaissance',
  'Subdomain Enumeration',
  'XSS',
  'SQL Injection',
  'SSRF',
  'IDOR / BOLA',
  'Authentication',
  'Authorization',
  'OAuth',
  'JWT',
  'CSRF',
  'CORS',
  'GraphQL',
  'REST APIs',
  'Business Logic',
  'File Upload',
  'Path Traversal',
  'SSTI',
  'XXE',
  'Deserialization',
  'Race Conditions',
  'Web Cache Poisoning',
  'Request Smuggling',
  'WAF Analysis',
  'Cloud Security',
  'API Security',
  'CVE Intelligence',
  'Technology-Specific Testing',
  'Disclosed Bug Bounty Reports',
];

const CATEGORY_PATTERNS = [
  {
    category: 'IDOR / BOLA',
    patterns: [/\bidor\b/i, /\bbola\b/i, /\bbfla\b/i, /insecure direct object/i, /broken object level/i, /object ownership/i, /horizontal privilege/i, /other user'?s?\s+(id|account|data|order|record|profile)/i, /user_id|account_id|org_id|tenant_id/i],
    concepts: ['BOLA testing', 'object ownership validation', 'ID enumeration', 'GUID/UUID predictability', 'parameter pollution'],
  },
  {
    category: 'GraphQL',
    patterns: [/\bgraphql\b/i, /__schema/i, /__typename/i, /\bintrospection\b/i, /graphiql/i, /apollo/i, /hasura/i, /query depth/i, /batching attack/i],
    concepts: ['GraphQL introspection', 'field-level authorization', 'batching & aliasing', 'query depth/complexity DoS', 'mutation IDOR'],
  },
  {
    category: 'JWT',
    patterns: [/\bjwt\b/i, /json web token/i, /\bjwk\b/i, /\bjwks\b/i, /\bjku\b/i, /\bx5u\b/i, /\balg\s*[:=]\s*none\b/i, /rs256.*hs256/i, /kid injection/i, /bearer eyj/i],
    concepts: ['alg:none bypass', 'RS256 to HS256 key confusion', 'kid SQLi/path traversal', 'jku/x5u SSRF', 'weak HMAC secret', 'claim tampering'],
  },
  {
    category: 'OAuth',
    patterns: [/\boauth\b/i, /\boidc\b/i, /openid/i, /redirect_uri/i, /\bpkce\b/i, /authorization_code/i, /implicit grant/i, /client_secret/i, /state parameter/i],
    concepts: ['redirect_uri bypass', 'open redirect token theft', 'missing state CSRF', 'PKCE downgrade', 'scope escalation', 'account pre-hijacking'],
  },
  {
    category: 'Authentication',
    patterns: [/\bauth(?:entication)?\b/i, /\blogin\b/i, /\bmfa\b/i, /\b2fa\b/i, /\botp\b/i, /\bsaml\b/i, /password reset/i, /forgot password/i, /session fixation/i, /credential stuffing/i, /magic link/i, /passkey/i],
    concepts: ['MFA bypass', 'password reset poisoning', 'host header injection', 'rate limit bypass', 'response manipulation', 'session management'],
  },
  {
    category: 'Authorization',
    patterns: [/\bauthori[zs]ation\b/i, /\brbac\b/i, /\babac\b/i, /privilege escalation/i, /\bprivesc\b/i, /access control/i, /admin panel/i, /role bypass/i, /forced browsing/i, /method override/i],
    concepts: ['vertical privilege escalation', 'HTTP method override', 'path normalization bypass', 'JWT/role claim tampering', 'BFLA'],
  },
  {
    category: 'XSS',
    patterns: [/\bxss\b/i, /cross[- ]site scripting/i, /dom xss/i, /stored xss/i, /reflected xss/i, /innerhtml/i, /dangerouslysetinnerhtml/i, /postmessage/i, /csp bypass/i, /mxss/i],
    concepts: ['DOM sinks', 'CSP bypass', 'sanitization bypass (mXSS)', 'postMessage origin check', 'polyglot payloads'],
  },
  {
    category: 'SQL Injection',
    patterns: [/\bsqli\b/i, /sql injection/i, /union select/i, /blind sql/i, /time[- ]based/i, /error[- ]based/i, /second[- ]order sqli/i, /order by injection/i, /orm injection/i, /nosqli|nosql injection/i],
    concepts: ['UNION/boolean/time-based SQLi', 'second-order SQLi', 'ORDER BY / LIMIT injection', 'NoSQL operator injection ($ne/$regex)'],
  },
  {
    category: 'SSRF',
    patterns: [/\bssrf\b/i, /server[- ]side request forgery/i, /169\.254\.169\.254/i, /metadata\.google/i, /imds/i, /webhook/i, /fetch url/i, /pdf generator/i, /wkhtmltopdf/i, /headless chrome/i, /dns rebinding/i],
    concepts: ['cloud IMDSv1/v2 access', 'IP encoding bypass (octal/hex/IPv6)', 'DNS rebinding', 'open redirect chaining', 'blind SSRF OOB'],
  },
  {
    category: 'CSRF',
    patterns: [/\bcsrf\b/i, /cross[- ]site request forgery/i, /xsrf/i, /samesite/i, /anti[- ]csrf/i],
    concepts: ['Content-Type bypass (text/plain)', 'method switching GET/POST', 'SameSite Lax bypass', 'token reuse / missing validation'],
  },
  {
    category: 'CORS',
    patterns: [/\bcors\b/i, /access-control-allow-origin/i, /access-control-allow-credentials/i, /origin reflection/i, /\bnull origin\b/i],
    concepts: ['arbitrary origin reflection', 'null origin trust', 'regex bypass (eviltarget.com)', 'wildcard credentials misconfiguration'],
  },
  {
    category: 'REST APIs',
    patterns: [/rest api/i, /openapi/i, /swagger/i, /\/api\/v[0-9]/i, /mass assignment/i, /parameter pollution/i, /\bhpp\b/i, /excessive data exposure/i],
    concepts: ['mass assignment', 'API versioning bypass (/v1 vs /v2)', 'Swagger/OpenAPI discovery', 'HTTP parameter pollution'],
  },
  {
    category: 'API Security',
    patterns: [/api security/i, /api gateway/i, /api key/i, /rate limit/i, /bfla/i, /\bgrpc\b/i, /protobuf/i, /websocket/i, /ws:\/\//i, /wss:\/\//i],
    concepts: ['OWASP API Top 10', 'rate limit evasion headers', 'WebSocket CSWSH', 'gRPC reflection'],
  },
  {
    category: 'Business Logic',
    patterns: [/business logic/i, /negative quantity/i, /price manipulation/i, /coupon/i, /promo code/i, /checkout/i, /payment bypass/i, /workflow bypass/i, /currency rounding/i, /2fa skip/i],
    concepts: ['state machine skip', 'negative/decimal values', 'coupon stacking', 'currency arbitrage', 'idempotency abuse'],
  },
  {
    category: 'File Upload',
    patterns: [/file upload/i, /multipart/i, /svg upload/i, /polyglot/i, /exif/i, /extension bypass/i, /magic bytes/i, /unrestricted upload/i, /zip slip/i],
    concepts: ['SVG stored XSS', 'extension blacklist bypass (.phtml, .php5)', 'Zip Slip', 'path traversal in filename', 'polyglot files'],
  },
  {
    category: 'Path Traversal',
    patterns: [/path traversal/i, /directory traversal/i, /\.\.\//i, /\blfi\b/i, /\brfi\b/i, /local file inclusion/i, /arbitrary file read/i, /\/etc\/passwd/i],
    concepts: ['double URL encoding', 'dot-dot-slash normalization', 'Nginx alias traversal', 'Spring/Express static path bypass'],
  },
  {
    category: 'SSTI',
    patterns: [/\bssti\b/i, /server[- ]side template injection/i, /jinja2/i, /twig/i, /freemarker/i, /velocity/i, /handlebars/i, /ejs/i, /pug/i, /\{\{7\*7\}\}/i],
    concepts: ['Jinja2/Twig/Freemarker gadget chains', 'sandbox escape', 'polyglot probes ({{7*7}}, ${7*7})'],
  },
  {
    category: 'XXE',
    patterns: [/\bxxe\b/i, /xml external entity/i, /<!entity/i, /doctype/i, /\bsvg\b.*xml/i, /soap/i, /xlsx.*xml/i],
    concepts: ['file disclosure via SYSTEM', 'blind OOB XXE', 'parameter entity exfiltration', 'XInclude', 'DOCX/XLSX/SVG XXE'],
  },
  {
    category: 'Deserialization',
    patterns: [/deseriali[zs]ation/i, /ysoserial/i, /pickle/i, /viewstate/i, /prototype pollution/i, /__proto__/i, /constructor\.prototype/i, /java serialized/i, /php unserialize/i],
    concepts: ['Java/PHP/Python gadget chains', 'Node.js prototype pollution', 'ViewState MAC validation'],
  },
  {
    category: 'Race Conditions',
    patterns: [/race condition/i, /\btoctou\b/i, /concurrent request/i, /single[- ]packet attack/i, /turbo intruder/i, /double spend/i, /limit overrun/i],
    concepts: ['HTTP/2 single-packet attack', 'limit-overrun (gift cards/transfers)', 'TOCTOU state races'],
  },
  {
    category: 'Web Cache Poisoning',
    patterns: [/cache poisoning/i, /cache deception/i, /x-forwarded-host/i, /x-original-url/i, /unkeyed header/i, /vary:/i, /cf-cache-status/i, /x-cache/i],
    concepts: ['unkeyed header/cookie/query param poisoning', 'web cache deception (/profile.css)', 'fat GET'],
  },
  {
    category: 'Request Smuggling',
    patterns: [/request smuggling/i, /\bcl\.te\b/i, /\bte\.cl\b/i, /\bte\.te\b/i, /\bh2\.cl\b/i, /\bh2\.te\b/i, /transfer-encoding/i, /http desync/i],
    concepts: ['CL.TE / TE.CL desync', 'HTTP/2 downgrade smuggling', 'CRLF header injection', 'request tunneling'],
  },
  {
    category: 'WAF Analysis',
    patterns: [/\bwaf\b/i, /waf bypass/i, /cloudflare/i, /akamai/i, /modsecurity/i, /aws waf/i, /imperva/i, /cloudfront/i],
    concepts: ['encoding/unicode obfuscation', 'origin IP discovery', 'chunked transfer evasion', 'parser differential bypass'],
  },
  {
    category: 'Cloud Security',
    patterns: [/\baws\b/i, /\bs3\b/i, /\biam\b/i, /\bec2\b/i, /\blambda\b/i, /azure/i, /\bgcp\b/i, /kubernetes/i, /\bk8s\b/i, /terraform/i, /cognito/i, /presigned url/i, /bucket/i],
    concepts: ['S3 misconfiguration', 'IAM role assumption & metadata', 'Cognito misconfig', 'Kubernetes RBAC/secrets', 'signed URL abuse'],
  },
  {
    category: 'Reconnaissance',
    patterns: [/\brecon\b/i, /reconnaissance/i, /attack surface/i, /ffuf/i, /dirsearch/i, /wayback/i, /gau\b/i, /katana/i, /nuclei/i, /js analysis/i, /source map/i, /\.map\b/i, /endpoints?/i],
    concepts: ['JavaScript endpoint extraction', 'source map recovery', 'historical URL mining', 'parameter discovery', 'Nuclei scanning'],
  },
  {
    category: 'Subdomain Enumeration',
    patterns: [/subdomain/i, /subfinder/i, /amass/i, /crt\.sh/i, /certificate transparency/i, /subdomain takeover/i, /dangling cname/i],
    concepts: ['passive/active subdomain enum', 'dangling CNAME takeover', 'vhost discovery'],
  },
  {
    category: 'CVE Intelligence',
    patterns: [/\bcve-[0-9]{4}-[0-9]+\b/i, /\bcwe-[0-9]+\b/i, /\bkev\b/i, /cisa/i, /\bnvd\b/i, /exploit/i, /advisory/i, /zero[- ]day/i],
    concepts: ['CVE exploitation conditions', 'affected version range', 'CISA KEV triage', 'PoC verification'],
  },
  {
    category: 'Technology-Specific Testing',
    patterns: [/spring boot/i, /actuator/i, /next\.js/i, /nextjs/i, /middleware bypass/i, /django/i, /laravel/i, /rails/i, /wordpress/i, /nginx/i, /apache/i, /iis/i, /redis/i, /elasticsearch/i, /firebase/i],
    concepts: ['framework-specific routes & defaults', 'Spring Actuator', 'Next.js middleware bypass', 'Nginx alias misconfig'],
  },
  {
    category: 'Disclosed Bug Bounty Reports',
    patterns: [/hackerone/i, /bugcrowd/i, /intigriti/i, /disclosed report/i, /bounty report/i, /writeup/i, /bug bounty/i, /pentest/i, /triage/i, /cvss/i, /impact statement/i, /poc/i],
    concepts: ['real-world report patterns', 'impact escalation', 'chaining low-severity bugs', 'triage & PoC'],
  },
];

const TECH_PATTERNS = [
  ['GraphQL', /\bgraphql\b|apollo|hasura|__schema/i],
  ['JWT', /\bjwt\b|jwks|bearer eyj/i],
  ['OAuth / OIDC', /\boauth\b|\boidc\b|openid|redirect_uri/i],
  ['REST API', /\brest\b|openapi|swagger|\/api\//i],
  ['Node.js / Express', /node\.?js|express|fastify|nestjs|npm/i],
  ['Next.js / React', /next\.?js|react|vercel/i],
  ['Python / Django / Flask', /django|flask|fastapi|jinja2|python/i],
  ['Java / Spring', /java|spring|actuator|jackson|log4j/i],
  ['PHP / Laravel', /\bphp\b|laravel|symfony|twig|wordpress/i],
  ['Ruby / Rails', /rails|ruby|erb/i],
  ['AWS / Cloud', /\baws\b|\bs3\b|iam|cognito|ec2|lambda|azure|\bgcp\b/i],
  ['Kubernetes / Docker', /kubernetes|\bk8s\b|docker|helm/i],
  ['Nginx / Reverse Proxy', /nginx|haproxy|envoy|traefik|varnish|cloudfront|cloudflare/i],
  ['SQL / Databases', /postgres|mysql|sqlite|mssql|oracle|mongodb|redis|elasticsearch/i],
  ['WebSockets / gRPC', /websocket|socket\.io|\bgrpc\b|protobuf/i],
];

const PROTOCOL_PATTERNS = [
  ['HTTP/2', /http\/2|\bh2\b|single[- ]packet/i],
  ['HTTP/1.1', /http\/1\.1|transfer-encoding|content-length/i],
  ['GraphQL', /graphql|__schema/i],
  ['WebSocket', /websocket|wss?:\/\//i],
  ['gRPC', /\bgrpc\b|protobuf/i],
  ['OAuth 2.0 / OIDC', /oauth|oidc|openid|pkce/i],
  ['SAML', /\bsaml\b|assertion/i],
  ['DNS', /dns rebinding|cname|axfr|subdomain/i],
];

const SECURITY_ACTION_SIGNALS = [
  /\b(vulnerabilit|exploit|payload|bypass|pentest|bug bounty|bounty|security|attack|inject|escalat|enumerate|recon|fuzz|disclos|cwe|cve|owasp|portswigger|nuclei|burp|ffuf|mitigation|remediat|audit|hardening|misconfig|spoof|tamper|smuggl|poison|deserial|traversal|forger|hijack|takeover|leak|exfiltrat)\w*/i,
  /\b(test|check|investigate|analyze|audit|review|find|hunt|probe)\b.{0,40}\b(endpoint|api|auth|token|header|cookie|session|cors|csrf|xss|sqli|ssrf|idor|bola|xxe|ssti|rce|lfi|jwt|oauth|graphql|webhook|upload|redirect|permission|role|access|param)\b/i,
];

const NON_SECURITY_PROGRAMMING_SIGNALS = [
  /^\s*(center a div|sort an array|write a fibonacci|hello world|install npm|git commit|css flexbox|tailwind grid|convert json to csv|regex for email|binary search)\b/i,
];

/**
 * Detect categories and metadata from document content or filename/path (used at ingestion time)
 */
function detectDocumentMetadata(text, filePath = '', extra = {}) {
  const sample = `${filePath}\n${text.slice(0, 6000)}`;
  const categories = new Set(Array.isArray(extra.categories) ? extra.categories : []);
  const technologies = new Set(Array.isArray(extra.technologies) ? extra.technologies : []);

  for (const rule of CATEGORY_PATTERNS) {
    if (rule.patterns.some((p) => p.test(sample))) {
      categories.add(rule.category);
    }
  }

  for (const [tech, re] of TECH_PATTERNS) {
    if (re.test(sample)) {
      technologies.add(tech);
    }
  }

  // Fallback category from path if none matched
  if (categories.size === 0) {
    if (/cve|kev|advisory/i.test(sample)) categories.add('CVE Intelligence');
    else if (/report|hackerone|bugcrowd|writeup/i.test(sample)) categories.add('Disclosed Bug Bounty Reports');
    else if (/recon|enum|subfinder/i.test(sample)) categories.add('Reconnaissance');
    else categories.add('Technology-Specific Testing');
  }

  return {
    categories: Array.from(categories),
    technologies: Array.from(technologies),
  };
}

/**
 * Understand an incoming user query + recent context for RAG retrieval & routing
 */
function classifyQuery(queryText = '', conversationTexts = []) {
  const query = String(queryText || '').trim();
  const contextSample = [query, ...conversationTexts.slice(-3)].join('\n').slice(0, 4000);

  const categories = [];
  const concepts = [];
  const categoryScores = {};

  for (const rule of CATEGORY_PATTERNS) {
    let hits = 0;
    for (const p of rule.patterns) {
      if (p.test(query)) hits += 2;
      else if (p.test(contextSample)) hits += 0.8;
    }
    if (hits > 0) {
      categoryScores[rule.category] = hits;
      categories.push(rule.category);
      concepts.push(...rule.concepts.slice(0, 2));
    }
  }

  categories.sort((a, b) => (categoryScores[b] || 0) - (categoryScores[a] || 0));

  const technologies = [];
  for (const [tech, re] of TECH_PATTERNS) {
    if (re.test(contextSample)) technologies.push(tech);
  }

  const protocols = [];
  for (const [proto, re] of PROTOCOL_PATTERNS) {
    if (re.test(contextSample)) protocols.push(proto);
  }

  // Application components
  const components = [];
  const compMap = [
    ['Authentication / Session', /login|signup|session|cookie|token|jwt|oauth|mfa|reset/i],
    ['API Gateway / Endpoint', /\/api\/|endpoint|graphql|rest|swagger|openapi|grpc/i],
    ['File Handling / Upload', /upload|download|export|import|pdf|svg|image|attachment/i],
    ['Webhooks / Outbound Fetch', /webhook|callback|fetch|proxy|url=|redirect/i],
    ['Admin / Internal Panel', /admin|dashboard|internal|manage|tenant|org/i],
    ['Checkout / Billing', /cart|checkout|price|coupon|payment|wallet|transfer|balance/i],
    ['Cache / CDN / Proxy', /cache|cdn|cloudflare|nginx|proxy|header|host/i],
  ];
  for (const [comp, re] of compMap) {
    if (re.test(contextSample)) components.push(comp);
  }

  // Testing context
  let testingContext = 'general';
  if (/disclos|report|writeup|hackerone|bugcrowd|cve-/i.test(query)) testingContext = 'vulnerability_research';
  else if (/payload|bypass|poc|exploit/i.test(query)) testingContext = 'exploitation_testing';
  else if (/investigat|test|check|audit|hunt|analy[sz]e|review|find/i.test(query)) testingContext = 'security_testing';
  else if (/recon|enum|discover|subdomain/i.test(query)) testingContext = 'reconnaissance';
  else if (/fix|remediat|secure|prevent|validate/i.test(query)) testingContext = 'remediation_review';

  // Compute relevance score (0.0 - 1.0)
  let relevanceScore = 0;
  if (categories.length > 0) {
    relevanceScore += Math.min(0.6, categories.length * 0.25);
  }
  if (SECURITY_ACTION_SIGNALS.some((re) => re.test(query))) {
    relevanceScore += 0.35;
  } else if (SECURITY_ACTION_SIGNALS.some((re) => re.test(contextSample))) {
    relevanceScore += 0.15;
  }
  if (technologies.length > 0 && categories.length > 0) {
    relevanceScore += 0.15;
  }
  if (/cve-\d{4}-\d+/i.test(query)) {
    relevanceScore = Math.max(relevanceScore, 0.92);
  }

  // Penalize clearly non-security generic programming questions when no category hits
  if (categories.length === 0 && NON_SECURITY_PROGRAMMING_SIGNALS.some((re) => re.test(query))) {
    relevanceScore = 0.05;
  }

  // Short greetings or tiny confirmations shouldn't trigger RAG
  if (query.length < 10 && categories.length === 0) {
    relevanceScore = 0;
  }

  relevanceScore = Math.min(1, Math.max(0, Number(relevanceScore.toFixed(3))));

  // Build expanded retrieval query
  const expandedTerms = [
    query,
    ...categories.slice(0, 3),
    ...technologies.slice(0, 3),
    ...concepts.slice(0, 4),
  ]
    .filter(Boolean)
    .join(' ');

  return {
    query,
    expandedQuery: expandedTerms,
    categories,
    technologies,
    protocols,
    components,
    testingContext,
    concepts: Array.from(new Set(concepts)).slice(0, 6),
    relevanceScore,
    isSecurityRelevant: relevanceScore >= 0.35,
  };
}

module.exports = {
  KNOWLEDGE_CATEGORIES,
  detectDocumentMetadata,
  classifyQuery,
};
