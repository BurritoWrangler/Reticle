# Reticle

A Firefox extension for operator-controlled web application penetration testing. Reticle automates vulnerability discovery while you browse, enforces strict scope boundaries, filters false positives, and generates professional reports with proof-of-concept snippets.

Built for pentesters who want an in-browser testing workbench that stays out of the way until you need it.

---

## Features

### Core Architecture
- **Operator control** — nothing runs until you arm the extension and define scope
- **Strict scope enforcement** — domain, path, and regex rules; everything out-of-scope is ignored
- **Auto-scan on browse** — tests parameters, fingerprints technologies, and checks configurations automatically as you navigate in-scope pages
- **False positive filtering** — confidence scoring (0-100), confirmation with secondary payloads, suppression rules for known noise
- **One-click reporting** — generates professional HTML reports with only confirmed, actionable findings

### Vulnerability Detection (Automatic)

| Category | Checks |
|----------|--------|
| **Injection** | XSS (reflected + DOM-based), SQL injection (error + blind time + blind boolean), OS command injection, SSTI, CRLF/header injection, LDAP injection, NoSQL injection, XXE, HTML injection, URL path injection |
| **Authentication** | Default credentials, session fixation, session token entropy, account enumeration, weak password policy, logout verification |
| **Authorization** | IDOR (broken object-level auth), HTTP method tampering |
| **Client-Side** | Vulnerable JS libraries (Retire.js-style), CSP analysis, missing SRI, clickjacking, source map exposure, sensitive data in URLs, dangerous JS sinks |
| **Configuration** | CORS misconfiguration (9 bypass techniques), missing security headers, cookie flags, transport security, error handling info disclosure |
| **Infrastructure** | Directory/file enumeration, technology fingerprinting with CVE lookup, subdomain discovery + takeover detection, API schema/GraphQL discovery |

### Manual Testing Tools

| Tool | Description |
|------|-------------|
| **HTTP Logger** | Full request/response history with filtering and HAR export |
| **Repeater** | Modify and resend any captured request, compare responses |
| **Intruder** | Parameterized fuzzing with sniper/battering ram/pitchfork modes and 8 built-in wordlists |
| **Spider** | Scope-constrained crawler with form/parameter discovery |
| **Blind SQLi** | Time-based and boolean-based detection with statistical confirmation |
| **SSRF Tester** | Internal URL injection with filter bypass techniques |
| **Rate Limit Tester** | Burst testing + bypass header detection |
| **Business Logic Fuzzer** | Value mutation + workflow step skipping |
| **JWT Analyzer** | Decode, none-algorithm testing, HMAC brute-force |
| **WebSocket Inspector** | Frame capture, replay, and fuzz payload generation |
| **HTTP Smuggling** | CL.TE and TE.CL desync detection |
| **OAST Integration** | Interactsh-compatible blind testing with callback polling |

### Reporting & Workflow
- **HTML report generation** — executive summary, CVSS-aligned severity, remediation guidance, proof-of-concept curl commands
- **CSV/JSON export** — with full evidence and description fields
- **Engagement profiles** — save/load complete configurations per client
- **Keyboard shortcuts** — Alt+Shift combos for common operations

---

## Installation

### Development (Temporary Add-on)

```bash
# Clone the repository
git clone https://github.com/YOUR_USERNAME/Reticle.git
cd Reticle

# Load in Firefox
# 1. Open Firefox and navigate to: about:debugging
# 2. Click "This Firefox" in the left panel
# 3. Click "Load Temporary Add-on..."
# 4. Select the manifest.json file from this directory
# 5. The Reticle icon (scope reticle) appears in your toolbar
```

### Permanent Installation (Signed)
Package and sign via [Mozilla's Add-on Developer Hub](https://addons.mozilla.org/developers/) for permanent installation.

---

## Usage

### Quick Start

1. **Arm** — Click the toolbar icon, toggle the master ARM switch
2. **Scope** — Add your target domain (click "+ Add Current Domain" or manually add rules)
3. **Enable Auto-Scan** — Actions tab → toggle "Scan as you browse"
4. **Browse** — Navigate the target application normally. Reticle tests in the background.
5. **Review** — Check the Findings tab for discovered issues
6. **Report** — Actions tab → "Generate Report (Filtered)" downloads an HTML report

### Keyboard Shortcuts

| Shortcut | Action |
|----------|--------|
| `Alt+Shift+A` | Arm/Disarm |
| `Alt+Shift+S` | Add current domain to scope |
| `Alt+Shift+F` | Full scan on current URL |
| `Alt+Shift+T` | Open Tools Panel |
| `Alt+Shift+R` | Re-analyze current page |
| `Alt+Shift+E` | Export findings as JSON |
| `Alt+Shift+X` | Abort running scan |
| `Alt+Shift+D` | Open findings detail view |
| `Alt+Shift+P` | Toggle passive analysis |

### Scope Rules

| Type | Example | Description |
|------|---------|-------------|
| Domain | `example.com` | Exact domain match |
| Domain (wildcard) | `*.example.com` | All subdomains |
| Path | `https://example.com/app/` | Only URLs under this path |
| Regex | `https?://.*\.example\.(com|org)` | Custom pattern |

Rules can be **include** (whitelist) or **exclude** (blacklist). Exclude rules take precedence.

---

## Project Structure

```
Reticle/
├── manifest.json              # Firefox WebExtension manifest (Manifest V2)
├── background.js              # Central coordinator + message routing (164 handlers)
├── content/
│   ├── content.js             # Page analysis (forms, links, comments, DOM XSS check)
│   └── websocket-hook.js      # WebSocket frame interception
├── lib/                       # 45 modules
│   ├── scope.js               # Scope enforcement engine
│   ├── passive.js             # Passive header/content analysis
│   ├── active.js              # Active scan orchestration
│   ├── findings.js            # Finding storage, dedup, export
│   ├── auto-scan.js           # Automatic testing on browse
│   ├── false-positive.js      # Confidence scoring + FP suppression
│   ├── logger.js              # HTTP request/response logger
│   ├── repeater.js            # Request modification + resend
│   ├── spider.js              # Scope-constrained crawler
│   ├── intruder.js            # Parameterized fuzzer
│   ├── session.js             # Session token entropy analysis
│   ├── auth.js                # Login form testing
│   ├── auth-checks.js         # Password policy, enumeration, fixation
│   ├── timing.js              # Time-based blind SQLi
│   ├── injection-cmd.js       # OS command injection
│   ├── injection-ldap.js      # LDAP injection
│   ├── injection-xxe.js       # XML external entity
│   ├── injection-ssti.js      # Server-side template injection
│   ├── injection-crlf.js      # CRLF / header injection
│   ├── injection-nosql.js     # NoSQL injection
│   ├── injection-html.js      # HTML + URL path injection
│   ├── dom-xss.js             # DOM-based XSS runtime detection
│   ├── ssrf.js                # Server-side request forgery
│   ├── open-redirect.js       # Unvalidated redirects
│   ├── cors-deep.js           # Advanced CORS testing
│   ├── smuggling.js           # HTTP request smuggling
│   ├── idor.js                # Broken object-level auth
│   ├── rate-limit.js          # Rate limiting measurement
│   ├── business-logic.js      # Workflow/logic flaw fuzzing
│   ├── deserialization.js     # Insecure deserialization
│   ├── input-checks.js        # File upload, method tampering, HPP
│   ├── infra-checks.js        # Error handling, TLS, well-known paths
│   ├── client-checks.js       # CSP, SRI, clickjacking, source maps
│   ├── retire-js.js           # JS library vulnerability scanning
│   ├── js-analysis.js         # Secrets, endpoints, dangerous sinks
│   ├── fingerprint.js         # Technology identification + CVE lookup
│   ├── subdomain.js           # Subdomain discovery + takeover
│   ├── api-schema.js          # REST/GraphQL/OpenAPI discovery
│   ├── jwt.js                 # JWT analysis + none alg + brute-force
│   ├── websocket.js           # WebSocket inspector
│   ├── diff.js                # Response diff + anomaly detection
│   ├── profiles.js            # Engagement profile management
│   ├── report.js              # HTML report generator
│   ├── oast.js                # Out-of-band testing (Interactsh)
│   ├── shortcuts.js           # Keyboard shortcut handling
│   └── ...
├── popup/                     # Browser action popup UI
│   ├── popup.html
│   ├── popup.css
│   └── popup.js
├── panel/                     # Full-page tool panels
│   ├── tools.html + tools.css + tools.js
│   ├── findings.html + findings.js
│   └── ...
├── options/                   # Settings page
│   ├── options.html
│   └── options.js
└── icons/
    └── icon-48.svg            # Scope reticle icon
```

---

## Severity Alignment

Finding severities follow NIST NVD CVSS scoring and CWE classifications:

| Severity | CVSS Range | Examples |
|----------|-----------|----------|
| Critical | 9.0 – 10.0 | RCE, SQLi confirmed, prototype pollution → RCE, XXE file read |
| High | 7.0 – 8.9 | Blind SQLi confirmed, command injection, session fixation, SSRF to metadata |
| Medium | 4.0 – 6.9 | Reflected XSS, CORS with creds, missing CSP, weak password policy, IDOR |
| Low | 0.1 – 3.9 | Source map exposure, outdated library (no CVE), info-only headers |
| Info | 0.0 | Directory listing, version disclosure, security.txt presence |

---

## False Positive Handling

- Every finding receives a **confidence score** (0-100) based on detection method specificity
- Critical/High findings require **confirmation with a secondary payload** before being stored
- **Suppression rules** filter known noise: analytics cookies, CDN headers, static resources
- **Report filter** applies an additional quality gate — only report-worthy findings reach the customer deliverable
- Operators can mark findings as "False Positive" to exclude them from future reports

---

## Legal Disclaimer

**This tool is intended for authorized penetration testing and security research only.**

Unauthorized access to computer systems is illegal. Always obtain proper written authorization before testing any system you do not own. The scope enforcement system exists to prevent accidental testing of unauthorized targets — always verify your scope configuration before arming the extension.

The authors assume no liability for misuse.

---

## License

MIT

---

## Contributing

Pull requests welcome. Please ensure:
- New modules follow the IIFE pattern (`const ModuleName = (() => { ... })();`)
- Findings use NIST/CWE-aligned severity levels
- Active tests include confirmation logic to reduce false positives
- No tool fingerprints are sent to targets (use neutral test markers)
