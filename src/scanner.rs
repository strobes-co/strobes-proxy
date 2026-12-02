//! Passive scanner: inspects every proxied exchange for common issues without
//! sending any extra traffic. Findings are de-duplicated per host (or per
//! host and path for path-level issues).

use std::sync::OnceLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::state::{header, path_of, ReqMsg, RespMsg};

#[derive(Clone, Serialize, Deserialize)]
pub struct Issue {
    pub id: u64,
    pub ts: u64,
    pub key: String,
    pub name: String,
    pub severity: String,
    pub confidence: String,
    pub origin: String,
    pub path: String,
    pub url: String,
    pub flow_id: Option<u64>,
    pub detail: String,
    /// Strings to highlight in the request/response.
    pub evidence: Vec<String>,
    #[serde(default)]
    pub false_positive: bool,
    #[serde(default)]
    pub note: String,
    /// For custom issues (extensions, custom checks) without a built-in definition.
    #[serde(default)]
    pub background: String,
    #[serde(default)]
    pub remediation: String,
}

impl Issue {
    pub fn summary(&self) -> Value {
        let mut v = serde_json::to_value(self).unwrap_or(Value::Null);
        if let Some(d) = definition(&self.key) {
            v["background"] = json!(d.background);
            v["remediation"] = json!(d.remediation);
            v["references"] = json!(d.references);
            v["cwe"] = json!(d.cwe);
        } else {
            v["references"] = json!([]);
            v["cwe"] = json!("");
        }
        v
    }
}

pub struct Def {
    pub key: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    pub confidence: &'static str,
    /// true: one issue per host; false: per host and path.
    pub host_level: bool,
    pub background: &'static str,
    pub remediation: &'static str,
    pub references: &'static [&'static str],
    pub cwe: &'static str,
}

pub const DEFS: &[Def] = &[
    Def { key: "sqli", name: "SQL injection", severity: "High", confidence: "Firm", host_level: false,
        background: "Input placed in this parameter changes the structure of a SQL query: a quote character caused a database error, or boolean conditions changed the response. An attacker can read or modify the database.",
        remediation: "Use parameterised queries (prepared statements) for every database call; never build SQL from strings.",
        references: &["https://portswigger.net/web-security/sql-injection", "https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html"], cwe: "CWE-89" },
    Def { key: "xss_reflected", name: "Cross-site scripting (reflected)", severity: "High", confidence: "Firm", host_level: false,
        background: "A value submitted in this parameter is copied into the HTML response without encoding, so an attacker can inject markup and script that runs in a victim's browser.",
        remediation: "HTML-encode data for the context it is written into, validate input, and use a Content-Security-Policy as defence in depth.",
        references: &["https://portswigger.net/web-security/cross-site-scripting/reflected", "https://cheatsheetseries.owasp.org/cheatsheets/Cross_Site_Scripting_Prevention_Cheat_Sheet.html"], cwe: "CWE-79" },
    Def { key: "path_traversal", name: "File path traversal", severity: "High", confidence: "Firm", host_level: false,
        background: "A path supplied in this parameter can escape the intended directory: the response contains the contents of a system file.",
        remediation: "Don't pass user input to file APIs. If unavoidable, map input to an allow-list and canonicalise paths before checking them.",
        references: &["https://portswigger.net/web-security/file-path-traversal"], cwe: "CWE-22" },
    Def { key: "ssti", name: "Server-side template injection", severity: "High", confidence: "Firm", host_level: false,
        background: "A template expression submitted in this parameter was evaluated by the server, which often leads to remote code execution.",
        remediation: "Never build templates from user input; pass input to templates as data, and use a sandboxed template engine.",
        references: &["https://portswigger.net/web-security/server-side-template-injection"], cwe: "CWE-1336" },
    Def { key: "cmd_injection", name: "OS command injection", severity: "High", confidence: "Firm", host_level: false,
        background: "A shell command appended to this parameter delayed the response by the expected time, so input reaches an operating-system command.",
        remediation: "Avoid shelling out with user input; use library calls, or pass arguments as an array without a shell and validate them strictly.",
        references: &["https://portswigger.net/web-security/os-command-injection"], cwe: "CWE-78" },
    Def { key: "oob_interaction", name: "Out-of-band interaction", severity: "High", confidence: "Certain", host_level: false,
        background: "A payload placed in this parameter made the server (or something it talks to) contact the out-of-band server. This usually means server-side request forgery, or blind injection into a component that fetches URLs or resolves names.",
        remediation: "Don't fetch user-supplied URLs; if required, use an allow-list of destinations and block internal addresses.",
        references: &["https://portswigger.net/web-security/ssrf"], cwe: "CWE-918" },
    Def { key: "crlf_injection", name: "HTTP response header injection", severity: "Medium", confidence: "Firm", host_level: false,
        background: "CR/LF characters submitted in this parameter end up in a response header, letting an attacker add headers (such as Set-Cookie) or split the response.",
        remediation: "Strip or reject CR and LF in any value written to a header.",
        references: &["https://owasp.org/www-community/vulnerabilities/CRLF_Injection"], cwe: "CWE-113" },
    Def { key: "open_redirect", name: "Open redirection", severity: "Low", confidence: "Firm", host_level: false,
        background: "This parameter controls the target of a redirect, so a link on the trusted site can send users to an attacker's site (useful for phishing and OAuth token theft).",
        remediation: "Redirect only to relative paths or to an allow-list of destinations.",
        references: &["https://portswigger.net/kb/issues/00500100_open-redirection-reflected"], cwe: "CWE-601" },
    Def { key: "cleartext_password", name: "Cleartext submission of password", severity: "High", confidence: "Certain", host_level: false,
        background: "A password is submitted, or a password field is served, over plain HTTP. Anyone on the network path can read it.",
        remediation: "Serve every page that contains a login form, and its submission target, over HTTPS only. Redirect HTTP to HTTPS and enable HSTS.",
        references: &["https://owasp.org/www-community/vulnerabilities/Insecure_Transport"], cwe: "CWE-319" },
    Def { key: "sql_error", name: "SQL error message", severity: "Medium", confidence: "Firm", host_level: false,
        background: "The response contains a database error message. This often means user input reaches a SQL query unsafely, and it discloses details of the database.",
        remediation: "Use parameterised queries everywhere, and return generic error pages instead of database errors.",
        references: &["https://owasp.org/www-community/attacks/SQL_Injection"], cwe: "CWE-209" },
    Def { key: "cors_arbitrary_origin", name: "Cross-origin resource sharing: arbitrary origin trusted", severity: "Medium", confidence: "Firm", host_level: false,
        background: "The response reflects the request's Origin header in Access-Control-Allow-Origin. Combined with Access-Control-Allow-Credentials, any website can read authenticated responses.",
        remediation: "Only allow an explicit list of trusted origins, and never reflect the Origin header unchecked.",
        references: &["https://portswigger.net/web-security/cors"], cwe: "CWE-942" },
    Def { key: "cookie_no_secure", name: "TLS cookie without secure flag set", severity: "Low", confidence: "Certain", host_level: true,
        background: "A cookie set over HTTPS lacks the Secure flag, so the browser will also send it over plain HTTP where it can be intercepted.",
        remediation: "Set the Secure flag on every cookie served over HTTPS.",
        references: &["https://developer.mozilla.org/docs/Web/HTTP/Cookies#restrict_access_to_cookies"], cwe: "CWE-614" },
    Def { key: "cookie_no_httponly", name: "Cookie without HttpOnly flag set", severity: "Low", confidence: "Firm", host_level: true,
        background: "A cookie that looks like a session token lacks the HttpOnly flag, so script injected through XSS can read it.",
        remediation: "Set HttpOnly on session cookies and any cookie that scripts don't need to read.",
        references: &["https://owasp.org/www-community/HttpOnly"], cwe: "CWE-1004" },
    Def { key: "hsts_missing", name: "Strict transport security not enforced", severity: "Low", confidence: "Certain", host_level: true,
        background: "The HTTPS site doesn't send Strict-Transport-Security, so a network attacker can downgrade users to HTTP (SSL stripping).",
        remediation: "Send Strict-Transport-Security: max-age=31536000; includeSubDomains on every HTTPS response.",
        references: &["https://developer.mozilla.org/docs/Web/HTTP/Headers/Strict-Transport-Security"], cwe: "CWE-523" },
    Def { key: "sensitive_in_url", name: "Sensitive information in URL", severity: "Low", confidence: "Firm", host_level: false,
        background: "A parameter that looks like a password, token or key is sent in the URL. URLs end up in logs, browser history and Referer headers.",
        remediation: "Send secrets in the request body or headers, never in the query string.",
        references: &["https://owasp.org/www-community/vulnerabilities/Information_exposure_through_query_strings_in_url"], cwe: "CWE-598" },
    Def { key: "mixed_content", name: "Mixed content", severity: "Low", confidence: "Firm", host_level: false,
        background: "An HTTPS page loads scripts, stylesheets or frames over plain HTTP, which a network attacker can replace.",
        remediation: "Load every subresource over HTTPS.",
        references: &["https://developer.mozilla.org/docs/Web/Security/Mixed_content"], cwe: "CWE-311" },
    Def { key: "clickjacking", name: "Frameable response (potential clickjacking)", severity: "Information", confidence: "Firm", host_level: true,
        background: "HTML is served without X-Frame-Options or a CSP frame-ancestors directive, so other sites can frame it and trick users into clicking.",
        remediation: "Send Content-Security-Policy: frame-ancestors 'self' (or X-Frame-Options: DENY).",
        references: &["https://owasp.org/www-community/attacks/Clickjacking"], cwe: "CWE-1021" },
    Def { key: "csp_missing", name: "Content security policy not set", severity: "Information", confidence: "Certain", host_level: true,
        background: "HTML is served without a Content-Security-Policy, which would limit the damage of any XSS.",
        remediation: "Define a restrictive Content-Security-Policy.",
        references: &["https://developer.mozilla.org/docs/Web/HTTP/CSP"], cwe: "CWE-693" },
    Def { key: "nosniff_missing", name: "Content type sniffing not disabled", severity: "Information", confidence: "Certain", host_level: true,
        background: "Responses lack X-Content-Type-Options: nosniff, so browsers may interpret content as a different type than declared.",
        remediation: "Send X-Content-Type-Options: nosniff on every response.",
        references: &["https://developer.mozilla.org/docs/Web/HTTP/Headers/X-Content-Type-Options"], cwe: "CWE-693" },
    Def { key: "cookie_no_samesite", name: "Cookie without SameSite attribute", severity: "Information", confidence: "Certain", host_level: true,
        background: "A cookie is set without SameSite. Browsers default to Lax, but explicit values make cross-site request behaviour predictable.",
        remediation: "Set SameSite=Lax or Strict on session cookies.",
        references: &["https://developer.mozilla.org/docs/Web/HTTP/Headers/Set-Cookie#samesitesamesite-value"], cwe: "CWE-1275" },
    Def { key: "version_disclosure", name: "Software version disclosed", severity: "Information", confidence: "Certain", host_level: true,
        background: "Response headers reveal server software and its version, which helps attackers find known vulnerabilities.",
        remediation: "Remove version numbers from Server, X-Powered-By and similar headers.",
        references: &["https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/01-Information_Gathering/02-Fingerprint_Web_Server"], cwe: "CWE-200" },
    Def { key: "error_message", name: "Detailed error message", severity: "Information", confidence: "Firm", host_level: false,
        background: "The response contains a stack trace or framework error, disclosing internal details such as file paths and library versions.",
        remediation: "Show generic error pages in production and log details server-side.",
        references: &["https://owasp.org/www-community/Improper_Error_Handling"], cwe: "CWE-209" },
    Def { key: "private_ip", name: "Private IP addresses disclosed", severity: "Information", confidence: "Certain", host_level: false,
        background: "The response contains internal IP addresses, revealing details of the internal network.",
        remediation: "Remove internal addresses from responses.",
        references: &[], cwe: "CWE-200" },
    Def { key: "email_disclosure", name: "Email addresses disclosed", severity: "Information", confidence: "Certain", host_level: false,
        background: "The response contains email addresses, which can be harvested for phishing or username guessing.",
        remediation: "Check that published addresses are intentional.",
        references: &[], cwe: "CWE-200" },
    Def { key: "directory_listing", name: "Directory listing", severity: "Information", confidence: "Firm", host_level: false,
        background: "The server lists directory contents, which may reveal files that weren't meant to be found.",
        remediation: "Disable directory listings on the web server.",
        references: &["https://cwe.mitre.org/data/definitions/548.html"], cwe: "CWE-548" },
    Def { key: "input_reflected", name: "Input returned in response (reflected)", severity: "Information", confidence: "Certain", host_level: false,
        background: "A request parameter's value appears unencoded in the response. This alone isn't a vulnerability, but it is where reflected XSS is found.",
        remediation: "Check how the value is encoded in its context; HTML-encode output and validate input.",
        references: &["https://portswigger.net/web-security/cross-site-scripting/reflected"], cwe: "CWE-79" },
    Def { key: "jwt_seen", name: "JSON Web Token observed", severity: "Information", confidence: "Certain", host_level: true,
        background: "Requests carry a JWT. Check its algorithm, signature verification, expiry and claims.",
        remediation: "Verify signatures server-side with a fixed algorithm and keep tokens short-lived.",
        references: &["https://portswigger.net/web-security/jwt"], cwe: "CWE-347" },
];

pub fn definition(key: &str) -> Option<&'static Def> {
    DEFS.iter().find(|d| d.key == key)
}

pub struct Found {
    pub key: &'static str,
    pub detail: String,
    pub evidence: Vec<String>,
}

fn re(cell: &'static OnceLock<Regex>, pat: &str) -> &'static Regex {
    cell.get_or_init(|| Regex::new(pat).unwrap())
}

const SESSIONISH: &[&str] = &["sess", "sid", "token", "auth", "jwt", "login", "user", "csrf"];

/// Run every passive check on one exchange.
pub fn passive(req: &ReqMsg, resp: &RespMsg) -> Vec<Found> {
    let mut out = Vec::new();
    let https = req.url.starts_with("https://");
    let ct = header(&resp.headers, "content-type").unwrap_or("").to_ascii_lowercase();
    let html = ct.contains("html");
    let cap = resp.body.len().min(1 << 20);
    let body = String::from_utf8_lossy(&resp.body[..cap]);
    let req_body = String::from_utf8_lossy(&req.body);
    let has = |name: &str| header(&resp.headers, name).is_some();

    // ---- transport ----
    static PWFIELD: OnceLock<Regex> = OnceLock::new();
    if !https {
        let pw_field = html && re(&PWFIELD, r#"(?i)<input[^>]+type\s*=\s*["']?password"#).is_match(&body);
        static PWPARAM: OnceLock<Regex> = OnceLock::new();
        let pw_param = re(&PWPARAM, r"(?i)(^|[&?])(password|passwd|pwd|pass)=[^&]+").find(&req_body).map(|m| m.as_str().to_string());
        if pw_field || pw_param.is_some() {
            out.push(Found {
                key: "cleartext_password",
                detail: if pw_param.is_some() { "A password parameter was submitted over HTTP.".into() } else { "A page containing a password field was served over HTTP.".into() },
                evidence: pw_param.into_iter().chain(pw_field.then(|| "type=\"password\"".to_string())).collect(),
            });
        }
    }
    if https && html && !has("strict-transport-security") {
        out.push(Found { key: "hsts_missing", detail: "No Strict-Transport-Security header.".into(), evidence: vec![] });
    }

    // ---- cookies ----
    for (k, v) in &resp.headers {
        if !k.eq_ignore_ascii_case("set-cookie") {
            continue;
        }
        let name = v.split('=').next().unwrap_or("").trim().to_string();
        let attrs: Vec<String> = v.split(';').skip(1).map(|a| a.trim().to_ascii_lowercase()).collect();
        let flag = |f: &str| attrs.iter().any(|a| a == f || a.starts_with(&format!("{f}=")));
        let lname = name.to_ascii_lowercase();
        if https && !flag("secure") {
            out.push(Found { key: "cookie_no_secure", detail: format!("Cookie {name} is set without the Secure flag."), evidence: vec![v.clone()] });
        }
        if !flag("httponly") && SESSIONISH.iter().any(|s| lname.contains(s)) {
            out.push(Found { key: "cookie_no_httponly", detail: format!("Cookie {name} looks like a session token and is set without HttpOnly."), evidence: vec![v.clone()] });
        }
        if !flag("samesite") {
            out.push(Found { key: "cookie_no_samesite", detail: format!("Cookie {name} is set without SameSite."), evidence: vec![v.clone()] });
        }
    }

    // ---- headers ----
    if html && resp.status == 200 {
        let csp = header(&resp.headers, "content-security-policy").unwrap_or("");
        if !has("x-frame-options") && !csp.to_ascii_lowercase().contains("frame-ancestors") {
            out.push(Found { key: "clickjacking", detail: "HTML response without X-Frame-Options or CSP frame-ancestors.".into(), evidence: vec![] });
        }
        if csp.is_empty() {
            out.push(Found { key: "csp_missing", detail: "HTML response without Content-Security-Policy.".into(), evidence: vec![] });
        }
    }
    if !ct.is_empty() && !has("x-content-type-options") && resp.status == 200 {
        out.push(Found { key: "nosniff_missing", detail: "Response without X-Content-Type-Options: nosniff.".into(), evidence: vec![] });
    }
    static VER: OnceLock<Regex> = OnceLock::new();
    for h in ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"] {
        if let Some(v) = header(&resp.headers, h) {
            if re(&VER, r"\d+\.\d+").is_match(v) {
                out.push(Found { key: "version_disclosure", detail: format!("{h}: {v}"), evidence: vec![v.to_string()] });
            }
        }
    }
    if let Some(acao) = header(&resp.headers, "access-control-allow-origin") {
        let creds = header(&resp.headers, "access-control-allow-credentials").is_some_and(|v| v.eq_ignore_ascii_case("true"));
        if let Some(origin) = header(&req.headers, "origin") {
            if creds && acao == origin && !origin.is_empty() && crate::state::origin_of(&req.url) != origin {
                out.push(Found {
                    key: "cors_arbitrary_origin",
                    detail: format!("The request Origin {origin} is reflected with Access-Control-Allow-Credentials: true."),
                    evidence: vec![format!("Access-Control-Allow-Origin: {acao}")],
                });
            }
        }
    }

    // ---- URL ----
    if let Ok(u) = reqwest::Url::parse(&req.url) {
        static SENS: OnceLock<Regex> = OnceLock::new();
        let sens = re(&SENS, r"(?i)^(password|passwd|pwd|pass|secret|token|access_token|refresh_token|api_?key|apikey|auth|session|sessionid|jwt|client_secret)$");
        for (k, v) in u.query_pairs() {
            if sens.is_match(&k) && !v.is_empty() {
                out.push(Found { key: "sensitive_in_url", detail: format!("Parameter {k} is sent in the URL."), evidence: vec![format!("{k}=")] });
            }
            if v.len() >= 4 && !matches!(v.as_ref(), "true" | "false" | "null") && v.chars().any(|c| c.is_ascii_alphabetic()) && body.contains(v.as_ref()) {
                out.push(Found { key: "input_reflected", detail: format!("The value of parameter {k} appears in the response."), evidence: vec![v.to_string()] });
            }
        }
    }
    static JWT: OnceLock<Regex> = OnceLock::new();
    let jwt = re(&JWT, r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*");
    let req_text = format!("{}\n{}", req.url, req.headers.iter().map(|(k, v)| format!("{k}: {v}")).collect::<Vec<_>>().join("\n"));
    if let Some(m) = jwt.find(&req_text) {
        out.push(Found { key: "jwt_seen", detail: "A JWT is sent with requests to this host.".into(), evidence: vec![m.as_str().chars().take(60).collect()] });
    }

    // ---- body ----
    if https && html {
        static MIXED: OnceLock<Regex> = OnceLock::new();
        if let Some(m) = re(&MIXED, r#"(?i)<(?:script|iframe|link|object|embed)\b[^>]*(?:src|href)\s*=\s*["']http://[^"']+"#).find(&body) {
            out.push(Found { key: "mixed_content", detail: "The page loads a resource over HTTP.".into(), evidence: vec![m.as_str().chars().take(150).collect()] });
        }
    }
    static SQL: OnceLock<Regex> = OnceLock::new();
    if let Some(m) = re(&SQL, r"(?i)(you have an error in your sql syntax|warning: mysql_|mysqli?_fetch|unclosed quotation mark after the character string|quoted string not properly terminated|ORA-\d{5}|PG::SyntaxError|pg_query\(\)|SQLITE_ERROR|sqlite3\.OperationalError|SQLSTATE\[|Microsoft OLE DB Provider for|ODBC SQL Server Driver|syntax error at or near)").find(&body) {
        out.push(Found { key: "sql_error", detail: "Database error text found in the response.".into(), evidence: vec![m.as_str().to_string()] });
    }
    static TRACE: OnceLock<Regex> = OnceLock::new();
    if let Some(m) = re(&TRACE, r"(Traceback \(most recent call last\)|Exception in thread|at [a-z]+\.[a-zA-Z0-9_.]+\([A-Za-z0-9_]+\.java:\d+\)|System\.[A-Za-z]+Exception|Fatal error:.{0,200} on line \d+|Stack trace:|Whitelabel Error Page|DEBUG = True|Server Error in '/' Application)").find(&body) {
        out.push(Found { key: "error_message", detail: "Stack trace or framework error text found.".into(), evidence: vec![m.as_str().chars().take(120).collect()] });
    }
    if html || ct.contains("json") || ct.contains("text") || ct.contains("javascript") || ct.contains("xml") {
        static IP: OnceLock<Regex> = OnceLock::new();
        let ips: Vec<String> = re(&IP, r"\b(?:10\.(?:\d{1,3}\.){2}\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})\b")
            .find_iter(&body).map(|m| m.as_str().to_string()).take(5).collect();
        if !ips.is_empty() {
            out.push(Found { key: "private_ip", detail: format!("Found: {}", ips.join(", ")), evidence: ips });
        }
        static EMAIL: OnceLock<Regex> = OnceLock::new();
        let mut emails: Vec<String> = re(&EMAIL, r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b")
            .find_iter(&body).map(|m| m.as_str().to_string())
            .filter(|e| !e.ends_with(".png") && !e.ends_with(".jpg") && !e.contains("@2x") && !e.contains("example."))
            .collect();
        emails.sort();
        emails.dedup();
        emails.truncate(10);
        if !emails.is_empty() {
            out.push(Found { key: "email_disclosure", detail: format!("Found: {}", emails.join(", ")), evidence: emails });
        }
    }
    if html && (body.contains("<title>Index of /") || body.contains("<h1>Index of /") || body.contains("[To Parent Directory]")) {
        out.push(Found { key: "directory_listing", detail: format!("{} looks like a directory listing.", path_of(&req.url)), evidence: vec!["Index of /".into()] });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    fn req(url: &str) -> ReqMsg {
        ReqMsg { method: "GET".into(), url: url.into(), headers: vec![("Origin".into(), "https://evil.test".into())], body: Bytes::new() }
    }

    #[test]
    fn finds_common_issues() {
        let resp = RespMsg {
            status: 200,
            headers: vec![
                ("Content-Type".into(), "text/html".into()),
                ("Set-Cookie".into(), "sessionid=abc; Path=/".into()),
                ("Server".into(), "nginx/1.18.0".into()),
                ("Access-Control-Allow-Origin".into(), "https://evil.test".into()),
                ("Access-Control-Allow-Credentials".into(), "true".into()),
            ],
            body: Bytes::from("<html>You have an error in your SQL syntax; hello admin@corp.io 10.0.0.5 searchterm</html>"),
        };
        let keys: Vec<&str> = passive(&req("https://a.test/x?q=searchterm&token=abc"), &resp).iter().map(|f| f.key).collect();
        for k in ["hsts_missing", "cookie_no_secure", "cookie_no_httponly", "cookie_no_samesite", "version_disclosure",
                  "cors_arbitrary_origin", "sql_error", "private_ip", "email_disclosure", "input_reflected", "sensitive_in_url", "clickjacking", "csp_missing"] {
            assert!(keys.contains(&k), "missing {k}: {keys:?}");
        }
    }
}
