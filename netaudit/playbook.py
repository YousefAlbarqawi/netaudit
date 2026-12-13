"""The learner's view of every finding.

Checks only say *what* was seen in the capture. This file adds, for each check id,
plain-language context so a newcomer understands the finding:

- plain:  one sentence anyone can understand
- impact: the kind of harm this weakness is associated with
- why:    a short note on why attackers care about this class of weakness
- verify: a harmless, read-only way to confirm the finding yourself
- docs:   reputable places to read about the vulnerability class

Lookup order in `entry_for`: (check id, key) -> check id -> category -> generic,
so a missing entry never crashes; it just falls back to a less specific text.
In `verify`, "{url}" is replaced with the finding's first example URL.

Everything here is educational and defensive. `verify` steps are read-only
checks (inspect a header, look at DevTools) on systems you are allowed to test.
"""

SAFE_NOTE = "Only run these checks against systems you own or are explicitly authorized to test."

# --- reputable reference links reused across entries ---
PS = "https://portswigger.net/web-security"
OWASP_CHEAT = "https://cheatsheetseries.owasp.org/cheatsheets"
MDN_HEADERS = "https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers"

XSS = ("PortSwigger: Cross-site scripting", f"{PS}/cross-site-scripting")
CSRF = ("PortSwigger: CSRF", f"{PS}/csrf")
CORS_DOC = ("PortSwigger: CORS misconfiguration", f"{PS}/cors")
CLICKJACK = ("PortSwigger: Clickjacking", f"{PS}/clickjacking")
JWT_DOC = ("PortSwigger: JWT attacks", f"{PS}/jwt")
SQLI = ("PortSwigger: SQL injection", f"{PS}/sql-injection")
SSRF_DOC = ("PortSwigger: SSRF", f"{PS}/ssrf")
TRAVERSAL = ("PortSwigger: Path traversal", f"{PS}/file-path-traversal")
CMDI = ("PortSwigger: OS command injection", f"{PS}/os-command-injection")
SSTI = ("PortSwigger: Server-side template injection", f"{PS}/server-side-template-injection")
REDIRECT = ("PortSwigger: Open redirection", f"{PS}/dom-based/open-redirection")
DOM_DOC = ("PortSwigger: DOM-based vulnerabilities", f"{PS}/dom-based")
PROTO = ("PortSwigger: Prototype pollution", f"{PS}/prototype-pollution")
ACCESS = ("PortSwigger: Access control & IDOR", f"{PS}/access-control/idor")
INFO = ("PortSwigger: Information disclosure", f"{PS}/information-disclosure")
UPLOAD = ("PortSwigger: File upload vulnerabilities", f"{PS}/file-upload")
XXE = ("PortSwigger: XXE injection", f"{PS}/xxe")
DESER = ("PortSwigger: Insecure deserialization", f"{PS}/deserialization")
GRAPHQL = ("PortSwigger: GraphQL API vulnerabilities", f"{PS}/graphql")
WS_DOC = ("PortSwigger: WebSockets security", f"{PS}/websockets")
AUTH_DOC = ("PortSwigger: Authentication", f"{PS}/authentication")
MITM = ("OWASP: Manipulator-in-the-middle", "https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack")
TLS = ("OWASP: Transport Layer Security cheat sheet", f"{OWASP_CHEAT}/Transport_Layer_Security_Cheat_Sheet.html")
HSTS_DOC = ("MDN: Strict-Transport-Security", f"{MDN_HEADERS}/Strict-Transport-Security")
CSP_DOC = ("MDN: Content-Security-Policy", f"{MDN_HEADERS}/Content-Security-Policy")
COOKIES_DOC = ("MDN: Set-Cookie", f"{MDN_HEADERS}/Set-Cookie")
SESSION = ("OWASP: Session management cheat sheet", f"{OWASP_CHEAT}/Session_Management_Cheat_Sheet.html")
SECHEAD = ("OWASP: HTTP headers cheat sheet", f"{OWASP_CHEAT}/HTTP_Headers_Cheat_Sheet.html")
SRI = ("MDN: Subresource Integrity", "https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity")
COMPONENTS = ("OWASP Top 10: Vulnerable and outdated components", "https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/")
TAKEOVER = ("OWASP WSTG: Test for subdomain takeover", "https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover")
STORAGE = ("OWASP: HTML5 security cheat sheet", f"{OWASP_CHEAT}/HTML5_Security_Cheat_Sheet.html")


def E(plain, impact, why, verify, docs):
    return {"plain": plain, "impact": impact, "why": why, "verify": verify, "docs": docs}


PLAYBOOK = {
    # ---------------- headers ----------------
    ("headers.missing", "content-security-policy"): E(
        "The site gives the browser no allow-list for scripts, so if a script ever gets injected, nothing stops it from running.",
        "turns a small scripting bug into full account takeover",
        "A Content-Security-Policy is the main safety net against cross-site scripting. Without it, any injected script runs with no restriction and can read data or act as the user.",
        ["Run: curl -sI {url} | grep -i content-security-policy",
         "No output means there is no CSP on this page."],
        [CSP_DOC, XSS]),
    ("headers.missing", "x-frame-options"): E(
        "Other websites can load this page inside an invisible frame and overlay it on their own buttons.",
        "clickjacking: users act without realizing it",
        "Framing protection stops a hostile page from layering an invisible copy of this site over decoy content, so a logged-in user's clicks land on the real site.",
        ["Save <iframe src=\"{url}\" width=800 height=600></iframe> to a local .html file and open it.",
         "If the page appears inside the frame, framing is not blocked."],
        [CLICKJACK, ("MDN: X-Frame-Options", f"{MDN_HEADERS}/X-Frame-Options")]),
    ("headers.missing", "strict-transport-security"): E(
        "The browser isn't told to always use the secure https version, so the very first visit can happen over plain http.",
        "network attackers can read or alter traffic",
        "HSTS forces https for future visits. Without it, someone on the same network can keep a victim on unencrypted http and watch logins and cookies go by.",
        ["Run: curl -sI {url} | grep -i strict-transport-security",
         "No output means HSTS is missing."],
        [HSTS_DOC, MITM]),
    ("headers.missing", "x-content-type-options"): E(
        "Browsers are allowed to guess a file's type, so a file that is really a script might be run as one.",
        "content sniffing can lead to script execution",
        "The nosniff setting stops the browser from second-guessing the declared type. Without it, an uploaded or user-controlled file can be interpreted as active code.",
        ["Run: curl -sI {url} | grep -i x-content-type-options",
         "It should say: nosniff"],
        [("MDN: X-Content-Type-Options", f"{MDN_HEADERS}/X-Content-Type-Options"), XSS]),
    ("headers.missing", "referrer-policy"): E(
        "When a user clicks a link to another site, the full address they came from is sent along, which can include secret tokens.",
        "tokens and private ids leak to third parties",
        "URLs sometimes carry session tokens or reset codes. A Referrer-Policy limits how much of that address is shared with other sites.",
        ["DevTools → Network → click a request going to another domain → inspect its Referer request header."],
        [("MDN: Referrer-Policy", f"{MDN_HEADERS}/Referrer-Policy")]),
    "headers.missing": E(
        "A security header that tells the browser to block a common class of attack is not being sent.",
        "makes other weaknesses easier to exploit",
        "Security headers are cheap defenses the browser enforces for free. A missing one removes a layer of protection around some other bug.",
        ["Run: curl -sI {url}", "Compare the headers present against the OWASP list below."],
        [SECHEAD]),
    "headers.csp_weak": E(
        "There is a script policy, but it has loopholes (such as 'unsafe-inline' or broad wildcards) that let injected scripts through.",
        "the CSP can be bypassed, so XSS still works",
        "A policy with 'unsafe-inline', 'unsafe-eval', or an over-broad host list often provides little real protection against injected scripts.",
        ["Paste the policy from `curl -sI {url}` into https://csp-evaluator.withgoogle.com to see its weak points."],
        [CSP_DOC, ("PortSwigger: Bypassing CSP", f"{PS}/cross-site-scripting/content-security-policy")]),
    "headers.csp_report_only": E(
        "The script policy is in report-only mode, so it logs problems but blocks nothing.",
        "XSS is not actually prevented",
        "Report-only is meant for testing a policy before enforcing it. On a live site it provides monitoring but no protection.",
        ["Run: curl -sI {url} | grep -i content-security-policy-report-only"],
        [CSP_DOC, XSS]),
    "headers.csp_meta_only": E(
        "The script policy is set in the HTML instead of the response headers, so some of its protections don't apply.",
        "only partial protection",
        "A CSP delivered via a <meta> tag cannot use frame-ancestors or reporting, and can be bypassed by content injected before it.",
        ["View the page source of {url} and search for http-equiv=\"Content-Security-Policy\"."],
        [CSP_DOC]),
    "headers.hsts_weak": E(
        "The 'always use https' rule is switched off or set too short, so the browser soon forgets it.",
        "connection can be downgraded to http",
        "A max-age of 0 or a very small value means the browser stops enforcing https quickly, reopening the first-visit downgrade window.",
        ["Run: curl -sI {url} | grep -i strict-transport-security",
         "max-age=0, or a small number, means protection is effectively off."],
        [HSTS_DOC, MITM]),
    "headers.xfo_invalid": E(
        "The anti-framing header has a value browsers don't recognize, so it does nothing.",
        "page can still be framed (clickjacking)",
        "Typos or unsupported values (like ALLOW-FROM in modern browsers) mean the header is ignored and framing protection is lost.",
        ["Save <iframe src=\"{url}\"></iframe> to a local .html file and open it to see if it frames."],
        [CLICKJACK]),
    "headers.referrer_unsafe": E(
        "The site tells the browser to send full addresses to other sites, even downgrading from https to http.",
        "URLs with tokens leak off-site",
        "An unsafe referrer policy shares the complete URL (including anything secret in it) with third parties and over insecure links.",
        ["DevTools → Network → inspect the Referer header of requests to other domains."],
        [("MDN: Referrer-Policy", f"{MDN_HEADERS}/Referrer-Policy")]),
    "headers.cache_sensitive": E(
        "Private pages may be stored by browsers or shared caches, so someone else could see them later.",
        "another user or proxy may read cached private data",
        "Without 'Cache-Control: no-store' on sensitive responses, copies can linger in a shared computer's browser or a CDN and be retrieved afterward.",
        ["Run: curl -sI {url} | grep -i cache-control"],
        [("PortSwigger: Web cache deception", f"{PS}/web-cache-deception")]),
    "headers.json_as_html": E(
        "Data (JSON) is served with an HTML content type, so the browser may render and run code inside it.",
        "scripting through API responses",
        "If an API that echoes user input is labelled text/html, opening it directly can execute injected markup as a page.",
        ["Run: curl -sI {url} | grep -i content-type"],
        [XSS]),
}


PLAYBOOK.update({
    # ---------------- cookies ----------------
    "cookies.no_httponly": E(
        "A cookie (possibly the one that keeps you logged in) can be read by JavaScript running on the page.",
        "session theft via any scripting bug",
        "HttpOnly hides a cookie from scripts. Without it, a single cross-site scripting bug can read the session cookie, which is why it is a classic escalation step.",
        ["Open {url} and log in.", "DevTools → Console → type: document.cookie",
         "If the session cookie appears, a script on the page could read it too."],
        [XSS, COOKIES_DOC, SESSION]),
    "cookies.no_secure": E(
        "The browser will also send this cookie over insecure http, where it travels in clear text.",
        "session exposed on untrusted networks",
        "Without the Secure flag the cookie is attached to plain-http requests, so anyone sharing the network path can capture it.",
        ["DevTools → Application → Cookies → check that the 'Secure' column is ticked for this cookie."],
        [COOKIES_DOC, MITM]),
    "cookies.samesite_none": E(
        "This cookie is sent even when a completely different website triggers the request.",
        "cross-site request forgery (CSRF)",
        "SameSite=None means the browser includes the cookie on cross-site requests, which is exactly the condition CSRF relies on.",
        ["DevTools → Application → Cookies → the SameSite column shows None for this cookie."],
        [CSRF, COOKIES_DOC]),
    "cookies.samesite_missing_session": E(
        "The login cookie has no SameSite rule set, so its cross-site behavior depends on the browser.",
        "CSRF on some browsers/requests",
        "A session cookie with no explicit SameSite can still be sent cross-site in some cases, weakening CSRF defenses.",
        ["DevTools → Application → Cookies → the SameSite column is empty for the session cookie."],
        [CSRF, COOKIES_DOC]),
    "cookies.long_lived_session": E(
        "The login cookie stays valid for a very long time.",
        "a stolen session keeps working for a long time",
        "Short-lived sessions limit the damage of a leaked cookie. A long lifetime means a captured session stays useful far longer.",
        ["DevTools → Application → Cookies → look at the Expires/Max-Age value."],
        [SESSION]),
    "cookies.broad_domain": E(
        "The cookie is shared across every subdomain, so a weaker subdomain can read or overwrite it.",
        "one weak subdomain can affect the main site's session",
        "A dot-prefixed Domain shares the cookie widely; a vulnerable or takeover-able subdomain then becomes a path to the shared cookie.",
        ["DevTools → Application → Cookies → the Domain value starts with a dot."],
        [COOKIES_DOC, TAKEOVER]),
    "cookies.prefix_misuse": E(
        "A cookie uses a __Secure-/__Host- name prefix but doesn't meet the rules those prefixes require.",
        "weakens the guarantees the prefix implies",
        "Those name prefixes only mean something if the matching flags are set; otherwise they give a false sense of safety.",
        ["DevTools → Application → Cookies → compare the name prefix with its Secure/Path/Domain flags."],
        [COOKIES_DOC]),
    "cookies.sensitive_value": E(
        "The cookie appears to hold something like a role or 'admin' flag that a user could edit.",
        "privilege escalation if the server trusts it",
        "Authorization decisions should not depend on client-held values. If a role sits in an editable cookie, tampering may raise privileges.",
        ["DevTools → Application → Cookies → read the value of the cookie named in the evidence."],
        [ACCESS]),
    "cookies.readable_data": E(
        "A cookie contains readable or packed data instead of an opaque random id.",
        "tampering, or worse if the server unpacks it",
        "Data-bearing cookies invite tampering, and serialized objects in cookies are linked to insecure-deserialization issues.",
        ["Copy the cookie value and decode it (base64/URL) in Burp Decoder or an offline decoder."],
        [DESER, SESSION]),
    "cookies.set_over_http": E(
        "The site sets cookies over an unencrypted http connection.",
        "cookies can be observed or planted on the network",
        "Set-Cookie over http is visible to the network and can also allow an attacker to plant a known session (session fixation).",
        ["Run: curl -sI http://<host>/ and look for Set-Cookie in the response."],
        [SESSION, MITM]),
    "cookies.third_party_tracking": E(
        "Cookies from other companies are set while browsing this site.",
        "user tracking across sites",
        "Third-party cookies are mainly a privacy concern: they let other parties follow users between sites.",
        ["DevTools → Application → Cookies → note cookies whose domain is not this site."],
        [COOKIES_DOC]),
    "cookies.too_many": E(
        "The site sets an unusually large number of cookies.",
        "larger attack and privacy surface",
        "Many cookies often means several trackers or legacy state; each is one more thing to review and protect.",
        ["DevTools → Application → Cookies → count the entries for this site."],
        [COOKIES_DOC]),
    "cookies.session_in_url": E(
        "A session identifier appears in the web address itself.",
        "session leak through logs, history and shared links",
        "Anything in the URL ends up in browser history, server logs and Referer headers, so a session id placed there is easily leaked.",
        ["Look at {url}: the session id is visible in the address."],
        [SESSION, INFO]),
})


PLAYBOOK.update({
    # ---------------- jwt ----------------
    "jwt.alg_none": E(
        "A login token accepts 'alg: none', meaning it carries no real signature.",
        "forged identity, including admin",
        "If the server honours the 'none' algorithm, the signature check is effectively skipped and token contents can't be trusted.",
        ["Paste the token from the evidence into https://jwt.io and read the header's alg field."],
        [JWT_DOC]),
    "jwt.weak_alg": E(
        "The login token is signed with a weak or easily-attacked algorithm.",
        "token forgery",
        "Weak HMAC secrets can be brute-forced offline, and some algorithm mixes allow confusion attacks; both let an attacker mint valid-looking tokens.",
        ["Paste the token into https://jwt.io and read the alg field."],
        [JWT_DOC]),
    "jwt.no_exp": E("The login token has no expiry.", "stolen tokens never stop working",
                    "Tokens without an exp claim stay valid forever, so a leak can't be aged out.",
                    ["Decode the token at https://jwt.io and check for an exp claim."], [JWT_DOC]),
    "jwt.long_exp": E("The login token stays valid for a very long time.", "stolen tokens stay useful for long",
                      "A long lifetime widens the window in which a leaked token still works.",
                      ["Decode the token at https://jwt.io and read exp."], [JWT_DOC]),
    "jwt.expired_accepted": E("The server accepted a token that had already expired.", "old tokens keep working",
                              "If expiry isn't enforced server-side, the exp claim is cosmetic and old tokens remain valid.",
                              ["Replay an old request with its expired token in Burp Repeater and see if it still works."], [JWT_DOC]),
    "jwt.sensitive_claims": E("The login token carries private data that anyone can decode.", "information disclosure",
                              "A JWT is only base64, not encrypted, so any sensitive claim inside is readable by whoever holds the token.",
                              ["Paste the token into https://jwt.io and read the payload."], [JWT_DOC, INFO]),
    "jwt.in_storage": E("The login token is kept in browser storage, which scripts can read.",
                        "token theft via any scripting bug",
                        "Tokens in localStorage/sessionStorage are reachable by JavaScript, so one XSS can read them.",
                        ["DevTools → Application → Local/Session Storage → look for the token."], [JWT_DOC, STORAGE]),
    "jwt.in_url": E("The login token appears in the web address.", "token leak via logs and Referer",
                    "A token in the URL ends up in history, logs and Referer headers.",
                    ["Look at {url} and spot the token in the address."], [JWT_DOC, INFO]),
    "jwt.kid_jku": E("The token header points to a key location the server fetches to verify it.",
                     "signature bypass via attacker-controlled keys",
                     "kid/jku/x5u headers that aren't tightly validated can be pointed at attacker-controlled keys, letting forged tokens verify.",
                     ["Decode the token at https://jwt.io and inspect the kid/jku/x5u header fields."], [JWT_DOC]),

    # ---------------- https ----------------
    "https.plain_http": E(
        "Part or all of the site is served over unencrypted http.",
        "traffic can be read or changed in transit",
        "Plain http has no encryption, so anyone on the network path can read or tamper with pages, forms and cookies.",
        ["Open {url} and check that it loads over http:// with no automatic upgrade to https."],
        [TLS, MITM]),
    "https.no_http_to_https": E(
        "Visiting the http version is not redirected to https.",
        "users can stay on an insecure connection",
        "Without a redirect, a direct http visit stays unencrypted even though a secure version exists.",
        ["Run: curl -sI http://<host>/ and check for a 301/302 to https."],
        [TLS, HSTS_DOC]),
    "https.https_to_http_redirect": E(
        "A secure page redirects back down to insecure http.",
        "forces users onto an insecure connection",
        "A downgrade redirect undoes https and hands traffic to the network in clear text.",
        ["Follow the redirects of {url} in DevTools → Network and watch for an http:// hop."],
        [TLS, MITM]),
    "https.mixed_content": E(
        "A secure page pulls in scripts or data over insecure http.",
        "the insecure part can be swapped out on the network",
        "Mixed content means the weakest resource sets the security of the page; a network attacker can replace the http-loaded script.",
        ["DevTools → Console on {url} → look for mixed-content warnings."],
        [("MDN: Mixed content", "https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content"), MITM]),
    "https.form_to_http": E(
        "A form sends its data to an insecure http address.",
        "submitted data (maybe passwords) sent in clear text",
        "Even on an https page, a form targeting http transmits whatever is typed without encryption.",
        ["View source of {url} and read the form's action attribute."],
        [TLS, MITM]),
    "https.ws_plain": E(
        "A WebSocket uses the insecure ws:// scheme.",
        "real-time traffic exposed on the network",
        "ws:// is the unencrypted WebSocket transport, readable by anyone on the path.",
        ["DevTools → Network → WS → check whether the URL starts with ws:// or wss://."],
        [WS_DOC, MITM]),
    "https.old_tls": E(
        "The server allows outdated TLS versions.",
        "weaker encryption that may be attackable",
        "Old TLS (1.0/1.1) and legacy ciphers have known weaknesses and are deprecated.",
        ["Test the host with https://www.ssllabs.com/ssltest/ and read the protocol support."],
        [TLS]),
    "https.cert_dates": E(
        "The TLS certificate is expired or not yet valid.",
        "trust warnings, and users trained to ignore them",
        "Bad certificate dates break trust and condition users to click through warnings, which helps interception.",
        ["Click the padlock on {url} → view the certificate's validity dates."],
        [TLS]),
    "https.self_signed": E(
        "The certificate is self-signed or not from a trusted authority.",
        "cannot distinguish the real server from an impostor",
        "Untrusted certificates mean the connection's identity isn't verified, so a man-in-the-middle is harder to detect.",
        ["Click the padlock on {url} → check who issued the certificate."],
        [TLS, MITM]),
    "https.nav_error_cert": E(
        "The browser reported a certificate error while loading the site.",
        "interception or misconfiguration",
        "Certificate navigation errors can indicate interception or a broken TLS setup worth investigating.",
        ["Open {url} and read the browser's certificate error details."],
        [TLS]),
    "https.hsts_preload_missing": E(
        "The site isn't on the HSTS preload list, so the very first visit isn't protected.",
        "first-visit downgrade window remains",
        "Preloading closes the gap before the browser has seen HSTS even once.",
        ["Check the domain at https://hstspreload.org/"],
        [HSTS_DOC]),
    "https.unusual_hosts": E(
        "The capture contacted hosts that look unusual for this site.",
        "possible third-party or unexpected data flow",
        "Unexpected hosts are worth reviewing: they may be trackers, misconfigurations, or data going somewhere surprising.",
        ["DevTools → Network → group by domain and review unfamiliar hosts."],
        [INFO]),

    # ---------------- cors ----------------
    "cors.reflected_origin": E(
        "The server echoes back whatever site asks, effectively trusting any origin.",
        "other sites can read this site's private responses",
        "Reflecting the request Origin with credentials allowed lets a malicious page make authenticated requests and read the replies.",
        ["Run: curl -sI -H 'Origin: https://example.org' {url} | grep -i access-control-allow-origin",
         "If it echoes example.org, the origin is reflected."],
        [CORS_DOC]),
    "cors.wildcard_credentials": E(
        "The sharing rules combine a wildcard with credentials, a disallowed and risky mix.",
        "cross-origin access to authenticated data",
        "Allowing any origin together with credentials is the core of a CORS misconfiguration that exposes private data.",
        ["Run: curl -sI -H 'Origin: https://example.org' {url} | grep -i access-control-"],
        [CORS_DOC]),
    "cors.null_origin": E(
        "The server trusts the special 'null' origin.",
        "sandboxed pages and some attacks can read responses",
        "A 'null' origin is easy to produce (sandboxed iframes, local files), so trusting it is broadly exploitable.",
        ["Run: curl -sI -H 'Origin: null' {url} | grep -i access-control-allow-origin"],
        [CORS_DOC]),
    "cors.wildcard_sensitive": E(
        "A sensitive endpoint uses a wildcard sharing rule.",
        "any site can read this data",
        "Access-Control-Allow-Origin: * on sensitive data lets any website read it (when no credentials are required).",
        ["Run: curl -sI {url} | grep -i access-control-allow-origin"],
        [CORS_DOC, INFO]),
    "cors.http_origin_trusted": E(
        "An insecure http origin is trusted for cross-origin access.",
        "network attacker can leverage the trusted http origin",
        "Trusting an http origin means anyone able to control that insecure origin's traffic can abuse the trust relationship.",
        ["Run: curl -sI -H 'Origin: http://<trusted-host>' {url} | grep -i access-control-allow-origin"],
        [CORS_DOC, MITM]),
    "cors.broad_methods_headers": E(
        "The sharing rules permit a very broad set of methods or headers.",
        "wider cross-origin attack surface",
        "Overly broad Allow-Methods/Allow-Headers make cross-origin abuse easier if combined with a permissive origin.",
        ["Run: curl -sI -X OPTIONS -H 'Origin: https://example.org' {url} | grep -i access-control-"],
        [CORS_DOC]),
    "cors.vary_missing": E(
        "Responses vary by Origin but don't say so, which can confuse caches.",
        "cache may serve one origin's response to another",
        "Missing 'Vary: Origin' can let a cache hand a permissive response to the wrong origin.",
        ["Run: curl -sI {url} | grep -i vary"],
        [CORS_DOC]),
    "cors.expose_sensitive": E(
        "The server exposes sensitive response headers to other origins.",
        "leaks header data cross-origin",
        "Access-Control-Expose-Headers can reveal headers (like tokens) to scripts on other origins.",
        ["Run: curl -sI {url} | grep -i access-control-expose-headers"],
        [CORS_DOC, INFO]),
})


PLAYBOOK.update({
    # ---------------- redirects ----------------
    "redirects.open_redirect_param": E(
        "A link parameter controls where the site sends you next, and it isn't restricted.",
        "convincing phishing and sometimes token theft",
        "Open redirects let an attacker craft a link on the real domain that bounces victims to a site they control, which aids phishing and OAuth token theft.",
        ["Note the redirect parameter in {url}; on an authorized target, try pointing it at another allowed path and watch where it lands."],
        [REDIRECT]),
    "redirects.open_redirect_observed": E(
        "The capture saw the site redirect to a location taken from the request.",
        "phishing / token theft",
        "An observed user-controlled redirect confirms the open-redirect pattern.",
        ["DevTools → Network → inspect the Location header of the redirect response."],
        [REDIRECT]),
    "redirects.long_chain": E(
        "A request goes through a long chain of redirects.",
        "hides where data finally lands; may leak referers",
        "Long redirect chains can obscure the real destination and pass data through several hosts.",
        ["DevTools → Network → follow the hops for {url}."],
        [INFO]),
    "redirects.token_in_redirect": E(
        "A redirect carries a token in its URL.",
        "token leak through the redirect",
        "Tokens placed in redirect URLs can leak via Referer and logs on the way through.",
        ["DevTools → Network → read the Location header of the redirect for {url}."],
        [INFO, REDIRECT]),

    # ---------------- secrets ----------------
    "secrets.in_body": E("Something that looks like a key or secret appears in a page body.",
                         "leaked credential", "Secrets in responses can be read by anyone who loads the page and may grant access elsewhere.",
                         ["Open {url} and search the source for the value shown in the evidence."], [INFO]),
    "secrets.in_storage": E("A secret is stored in the browser, where scripts can read it.",
                            "credential theft via scripting", "Secrets in local/session storage are reachable by any script on the origin.",
                            ["DevTools → Application → Storage → look for the value."], [INFO, STORAGE]),
    "secrets.in_url": E("A secret appears in a web address.", "leak via logs/history/Referer",
                        "URLs are logged and shared, so secrets in them tend to leak.",
                        ["Look at {url} and spot the secret in the address."], [INFO]),
    "secrets.in_request_headers": E("A secret is sent in a request header that may be exposed.",
                                    "credential exposure", "Secrets in custom headers can leak through proxies, logs or cross-origin exposure.",
                                    ["DevTools → Network → inspect the request headers for {url}."], [INFO]),
    "secrets.basic_auth_http": E("HTTP Basic credentials are sent over insecure http.",
                                 "credentials readable on the network", "Basic auth only base64-encodes the password, so over http it is effectively clear text.",
                                 ["DevTools → Network → inspect the Authorization header over http."], [INFO, MITM]),
    "secrets.in_post_data": E("A secret appears in posted form/body data in the capture.",
                              "credential exposure", "Secrets in request bodies can be logged or exposed if the transport or endpoint is weak.",
                              ["DevTools → Network → inspect the request payload for the relevant request."], [INFO]),
    "secrets.in_websocket": E("A secret appears in WebSocket traffic.", "credential exposure",
                              "Secrets sent over WebSockets can leak if the channel or endpoint is insufficiently protected.",
                              ["DevTools → Network → WS → inspect the messages."], [INFO, WS_DOC]),
    "secrets.in_console": E("A secret was printed to the browser console.", "credential exposure",
                            "Console logging of secrets exposes them to anyone with the page open or to logging tools.",
                            ["DevTools → Console on {url} → look for the logged value."], [INFO]),
    "secrets.in_referer": E("A secret is carried in a Referer header to another site.", "credential leak off-site",
                            "Secrets in the originating URL get forwarded to third parties via Referer.",
                            ["DevTools → Network → inspect the Referer sent to other domains."], [INFO]),

    # ---------------- leaks ----------------
    "leaks.version_header": E("Response headers reveal exact software versions.",
                              "helps attackers find matching exploits", "Precise version strings let an attacker look up known vulnerabilities for that exact build.",
                              ["Run: curl -sI {url} and read Server/X-Powered-By."], [INFO, COMPONENTS]),
    "leaks.debug_header": E("A debug header is enabled in responses.", "exposes internal details",
                            "Debug headers often reveal stack, routing or framework internals useful for targeting.",
                            ["Run: curl -sI {url} and look for debug-style headers."], [INFO]),
    "leaks.internal_ip": E("An internal IP address is exposed.", "reveals internal network layout",
                           "Leaked internal addresses help map the internal network behind the site.",
                           ["Search the response of {url} for the address in the evidence."], [INFO]),
    "leaks.stack_trace": E("A server stack trace is shown to visitors.", "reveals code paths and tech",
                           "Stack traces disclose file paths, frameworks and logic that help craft further attacks.",
                           ["Open {url} and read the error output."], [INFO]),
    "leaks.debug_page": E("A debug or diagnostics page is reachable.", "exposes configuration and internals",
                          "Debug consoles can reveal config and sometimes allow actions; they should not be public.",
                          ["Open {url} and confirm the debug page is accessible."], [INFO]),
    "leaks.sql_error": E("A database error message is shown.", "hints at SQL injection and schema",
                         "Database errors both reveal structure and often indicate an injection point.",
                         ["Open {url} and read the database error."], [INFO, SQLI]),
    "leaks.source_map": E("A JavaScript source map is published.", "reveals original source code",
                          "Source maps reconstruct the unminified code, exposing logic and sometimes secrets.",
                          ["Open the .map URL shown in the evidence in a browser."], [INFO]),
    "leaks.file_paths": E("Server file paths are exposed.", "reveals directory layout",
                          "Absolute paths help an attacker target traversal and file-based attacks.",
                          ["Search the response of {url} for the path in the evidence."], [INFO]),
    "leaks.html_comments": E("HTML comments contain revealing notes.", "may expose internals or TODOs",
                             "Developer comments sometimes mention endpoints, credentials or weaknesses.",
                             ["View source of {url} and read the comments."], [INFO]),
    "leaks.directory_listing": E("A directory listing is browsable.", "exposes files not meant to be public",
                                 "Open directory listings let anyone enumerate and download files.",
                                 ["Open {url} and see the file listing."], [INFO]),
    "leaks.sensitive_files": E("A sensitive file is reachable (backup, config, etc.).", "direct data or credential exposure",
                               "Files like backups or .env can contain secrets and should not be served.",
                               ["Open {url} and confirm the file is downloadable."], [INFO]),
    "leaks.error_status": E("Unusual error statuses were observed.", "signals misconfiguration",
                            "Odd error codes can reveal how the app behaves under edge cases.",
                            ["DevTools → Network → review the response status for {url}."], [INFO]),
    "leaks.verbose_api": E("An API returns more data than the page uses.", "over-exposure of data",
                           "Verbose API responses often include fields the UI hides but an attacker can read.",
                           ["DevTools → Network → inspect the JSON returned by {url}."], [INFO, ACCESS]),
    "leaks.pii": E("Personal data appears in responses.", "privacy exposure",
                   "Exposed personal data is a privacy and compliance risk and a target for abuse.",
                   ["Search the response of {url} for the data noted in the evidence."], [INFO]),
    "leaks.robots_paths": E("robots.txt lists interesting hidden paths.", "points attackers at sensitive areas",
                            "Disallowed paths in robots.txt often name admin or private areas worth reviewing.",
                            ["Open <host>/robots.txt and read the Disallow entries."], [INFO]),

    # ---------------- storage ----------------
    "storage.sensitive_keys": E("Browser storage holds sensitive-looking keys.", "theft via scripting",
                                "Sensitive values in local/session storage are readable by any script on the origin.",
                                ["DevTools → Application → Storage → inspect the keys."], [STORAGE, INFO]),
    "storage.pii": E("Personal data is kept in browser storage.", "privacy exposure via scripting",
                     "Personal data in storage is exposed to scripts and persists on the device.",
                     ["DevTools → Application → Storage → look for the data."], [STORAGE, INFO]),
    "storage.large_objects": E("Large objects are stored in the browser.", "may hide sensitive cached data",
                               "Large stored blobs sometimes contain cached responses or tokens worth reviewing.",
                               ["DevTools → Application → Storage → inspect large entries."], [STORAGE]),
    "storage.third_party_origins": E("Storage is used by third-party origins.", "cross-site tracking surface",
                                     "Third-party storage can be used for tracking or carry unexpected data.",
                                     ["DevTools → Application → Storage → note non-site origins."], [STORAGE]),

    # ---------------- console ----------------
    "console.errors": E("The page logs JavaScript errors.", "signals fragile or buggy code paths",
                        "Errors can point to broken validation or injection-prone code.",
                        ["DevTools → Console on {url} → read the errors."], [INFO]),
    "console.csp_violations": E("CSP violations are reported in the console.", "shows what the policy blocks (or misses)",
                               "Violation reports reveal where the policy is strained and may hint at injection attempts.",
                               ["DevTools → Console on {url} → read CSP violation messages."], [CSP_DOC]),
    "console.cors_errors": E("CORS errors appear in the console.", "reveals cross-origin relationships",
                             "CORS errors map which origins the app talks to and how sharing is configured.",
                             ["DevTools → Console on {url} → read CORS messages."], [CORS_DOC]),
    "console.deprecated_apis": E("Deprecated browser APIs are in use.", "aging code, future breakage",
                                 "Deprecated APIs can carry their own weaknesses and signal unmaintained code.",
                                 ["DevTools → Console on {url} → read deprecation warnings."], [INFO]),
    "console.sensitive_logging": E("Sensitive data is logged to the console.", "data exposure",
                                   "Logging secrets or personal data to the console exposes them to anyone with the page open.",
                                   ["DevTools → Console on {url} → look for the logged data."], [INFO]),

    # ---------------- websockets ----------------
    "websockets.cross_site": E("A WebSocket accepts connections from other origins.", "cross-site WebSocket hijacking",
                               "If the handshake isn't origin-checked, a malicious page can open an authenticated socket (CSWSH).",
                               ["DevTools → Network → WS → review the handshake request's Origin handling."], [WS_DOC, CSRF]),
    "websockets.auth_in_url": E("A WebSocket puts credentials in its URL.", "token leak via logs",
                               "Auth tokens in the ws URL leak through logs and history.",
                               ["DevTools → Network → WS → read the connection URL."], [WS_DOC, INFO]),
    "websockets.verbose_errors": E("WebSocket errors reveal internal details.", "information disclosure",
                                   "Verbose socket errors can expose internals useful for targeting.",
                                   ["DevTools → Network → WS → read error frames."], [WS_DOC, INFO]),
    "websockets.inventory": E("A list of the WebSocket endpoints in use.", "map of real-time surface",
                             "An inventory of sockets shows the real-time attack surface to review.",
                             ["DevTools → Network → WS → list the connections."], [WS_DOC]),
})


PLAYBOOK.update({
    # ---------------- forms ----------------
    "forms.no_csrf": E("A form that changes something has no anti-CSRF token.", "cross-site request forgery",
                       "Without a per-request token, another site can submit the form on a logged-in user's behalf.",
                       ["View source of {url} and look for a hidden csrf/token field in the form."], [CSRF]),
    "forms.csrf_in_get": E("A CSRF token is passed in a GET request.", "token leak and weaker CSRF defense",
                           "Tokens in GET URLs leak via logs/Referer and are easier to capture, undermining their purpose.",
                           ["DevTools → Network → inspect the GET request's query string."], [CSRF, INFO]),
    "forms.password_get": E("A password field is submitted via GET.", "password ends up in logs and history",
                            "GET puts the password in the URL, where it is logged and cached.",
                            ["View source of {url}: the login form's method is GET."], [AUTH_DOC, INFO]),
    "forms.password_http": E("A password form is served over insecure http.", "password readable on the network",
                             "A login page over http can be tampered with and its submission read in transit.",
                             ["Open the login page and confirm the address is http://."], [AUTH_DOC, MITM]),
    "forms.post_password_http": E("A password is posted to an insecure http address.", "credentials sent in clear text",
                                  "Posting a password to http sends it unencrypted regardless of the page's own scheme.",
                                  ["View source of {url} and read the form action's scheme."], [AUTH_DOC, MITM]),
    "forms.password_autocomplete": E("A sensitive field allows browser autocomplete.", "stored credentials on shared devices",
                                     "Autocomplete on sensitive fields can retain values on shared machines.",
                                     ["View source of {url} and check the field's autocomplete attribute."], [AUTH_DOC]),
    "forms.offsite_action": E("A form submits its data to another site.", "data sent to a third party",
                              "An off-site form action hands the submitted data to a different domain.",
                              ["View source of {url} and read the form action's host."], [INFO]),
    "forms.file_upload": E("The site has a file upload.", "upload handling is a common entry point",
                           "Uploads can lead to stored XSS or code execution if type and content aren't strictly checked.",
                           ["Locate the upload control on {url}; review its accepted types (authorized testing only)."], [UPLOAD]),
    "forms.hidden_sensitive": E("A hidden form field carries sensitive-looking data.", "tampering with trusted values",
                                "Hidden fields are fully editable by the user; trusting them (e.g. price, role) invites tampering.",
                                ["View source of {url} and read the hidden field value."], [ACCESS]),
    "forms.login_no_https_hsts": E("A login page lacks HSTS.", "downgrade of the login page",
                                   "A login without HSTS can be downgraded to http on an untrusted network.",
                                   ["Run: curl -sI {url} | grep -i strict-transport-security"], [AUTH_DOC, HSTS_DOC]),
    "forms.no_captcha_login": E("A login form has no anti-automation protection.", "credential stuffing / brute force",
                                "No rate-limiting or captcha makes automated password guessing easier.",
                                ["Review the login at {url} for any anti-automation control."], [AUTH_DOC]),
    "forms.method_override": E("A form uses a method-override field.", "may bypass method-based checks",
                               "Method override can turn a POST into another verb, sometimes slipping past controls keyed on the method.",
                               ["View source of {url} and look for _method or X-HTTP-Method-Override."], [INFO]),

    # ---------------- content ----------------
    "content.charset_missing": E("A page doesn't declare its character set.", "charset-based XSS tricks",
                                 "Without a declared charset, a browser may pick one that enables injection tricks.",
                                 ["Run: curl -sI {url} | grep -i content-type"], [XSS]),
    "content.meta_refresh_offsite": E("A meta refresh sends users to another site.", "redirect-based phishing",
                                      "Off-site meta refreshes can be abused to bounce users elsewhere.",
                                      ["View source of {url} and read the meta refresh target."], [REDIRECT]),
    "content.base_tag": E("A <base> tag changes where relative links point.", "can redirect resources/links",
                          "A base tag (especially if user-influenced) can repoint relative URLs to attacker resources.",
                          ["View source of {url} and read the <base href>."], [XSS]),
    "content.dangling_markup": E("Unclosed markup could capture later page content.", "data exfiltration via dangling markup",
                                 "Dangling-markup patterns can leak page content to an attacker-controlled URL.",
                                 ["View source of {url} around the evidence to see the unclosed markup."], [XSS]),
    "content.autofill_hidden": E("Hidden fields may be autofilled by the browser.", "silent capture of profile data",
                                 "Hidden autofillable fields can quietly collect data from the browser's autofill.",
                                 ["View source of {url} and inspect hidden input fields."], [INFO]),
    "content.default_pages": E("A default/install page is present.", "signals unfinished setup",
                               "Default pages suggest leftover install state that may expose more than intended.",
                               ["Open {url} to view the default page."], [INFO]),
    "content.admin_panels": E("An admin panel is reachable.", "high-value target if access is weak",
                              "Exposed admin interfaces are prime targets; their access controls deserve scrutiny.",
                              ["Open {url} and confirm the admin panel loads."], [ACCESS]),
    "content.service_worker": E("The site registers a service worker.", "powerful script worth reviewing",
                                "Service workers can intercept requests and persist; review their scope and source.",
                                ["DevTools → Application → Service Workers on {url}."], [STORAGE]),
    "content.manifest_cache": E("A legacy appcache/manifest is in use.", "stale or poisoned cached content",
                                "Deprecated appcache can serve stale content and has known abuse patterns.",
                                ["View source of {url} and look for a manifest/appcache reference."], [INFO]),

    # ---------------- thirdparty ----------------
    "thirdparty.no_sri": E("A third-party script is loaded without an integrity check.", "supply-chain script tampering",
                           "Without Subresource Integrity, if the third party (or its CDN) is compromised, altered script runs on this site.",
                           ["View source of {url} and check external <script> tags for an integrity= attribute."], [SRI, COMPONENTS]),
    "thirdparty.dangerous_cdn": E("A script loads from a risky or user-content CDN.", "untrusted code execution",
                                  "CDNs that host arbitrary user content can serve attacker-controlled scripts under a trusted-looking URL.",
                                  ["View source of {url} and review the script host."], [SRI, COMPONENTS]),
    "thirdparty.dead_domain": E("The site references a domain that looks unregistered/dead.", "domain takeover of a dependency",
                                "A referenced domain that can be registered by anyone lets an attacker serve content from it.",
                                ["Check whether the domain in the evidence resolves / is registered."], [TAKEOVER]),
    "thirdparty.bucket_takeover": E("The site points to a cloud bucket that may be claimable.", "subdomain/bucket takeover",
                                    "A missing bucket backing a live reference can sometimes be claimed and used to serve content.",
                                    ["Check the bucket URL in the evidence for a 'no such bucket' response."], [TAKEOVER]),
    "thirdparty.trackers": E("Third-party trackers are present.", "user privacy exposure",
                             "Trackers share user activity with other companies.",
                             ["DevTools → Network → note requests to known tracker domains."], [INFO]),
    "thirdparty.data_to_third_party": E("User data is sent to third parties.", "data leak to external parties",
                                        "Data flowing to third parties may include more than intended; review what is sent.",
                                        ["DevTools → Network → inspect payloads sent to external hosts."], [INFO]),
    "thirdparty.iframes": E("Third-party content is embedded in iframes.", "trust and clickjacking surface",
                            "Embedded third-party frames extend trust and can interact with the page.",
                            ["View source of {url} and list iframe sources."], [CLICKJACK]),
    "thirdparty.inventory": E("A list of third-party origins the site uses.", "map of external dependencies",
                             "Knowing every external origin is the starting point for supply-chain review.",
                             ["DevTools → Network → group by domain."], [COMPONENTS]),

    # ---------------- libraries ----------------
    "libraries.vulnerable": E("A front-end library with known vulnerabilities is in use.", "known exploits may apply",
                              "Outdated libraries with published CVEs give attackers ready-made techniques.",
                              ["Confirm the library and version in the page source, then look it up in a CVE database."], [COMPONENTS]),
    "libraries.eol": E("A library that is end-of-life is in use.", "unpatched weaknesses accumulate",
                       "End-of-life libraries receive no security fixes, so issues pile up unpatched.",
                       ["Identify the library/version in the page source and check its support status."], [COMPONENTS]),
    "libraries.inventory": E("A list of front-end libraries detected.", "dependency map for review",
                             "An inventory of libraries and versions is the basis for checking known issues.",
                             ["View source of {url} and note the library versions."], [COMPONENTS]),

    # ---------------- dom ----------------
    "dom.source_to_sink": E("User-controllable input flows into a dangerous DOM sink.", "DOM-based cross-site scripting",
                            "When data from the URL or storage reaches a sink like innerHTML, it can execute as script in the page.",
                            ["DevTools → Sources on {url}: trace the flagged source into its sink."], [DOM_DOC, XSS]),
    "dom.postmessage": E("A postMessage handler may not check the sender.", "cross-origin message abuse",
                         "Handlers that don't validate origin/data can be driven by any page that can message them.",
                         ["DevTools → Sources → inspect the message event listener on {url}."], [DOM_DOC]),
    "dom.open_redirect_js": E("JavaScript sets the location from user input.", "client-side open redirect",
                              "Assigning location from untrusted input enables redirect-based phishing.",
                              ["DevTools → Sources on {url}: find where location is assigned."], [REDIRECT, DOM_DOC]),
    "dom.prototype_pollution": E("Code merges user input in a way that can pollute object prototypes.", "prototype pollution leading to XSS/bypass",
                                 "Prototype pollution can corrupt app behavior and chain into XSS or auth bypass.",
                                 ["DevTools → Sources on {url}: review the flagged merge/assign code."], [PROTO]),
    "dom.eval_usage": E("The page uses eval or similar dynamic code execution.", "injected data may run as code",
                        "eval-like calls turn any attacker-controlled input that reaches them into executable code.",
                        ["DevTools → Sources on {url}: locate the eval/Function usage."], [DOM_DOC, XSS]),
    "dom.storage_sensitive_write": E("Scripts write sensitive data to browser storage.", "exposure via scripting",
                                     "Sensitive writes to storage leave data readable by any script on the origin.",
                                     ["DevTools → Application → Storage → observe values written on {url}."], [STORAGE]),
    "dom.target_blank": E("Links use target=_blank without rel=noopener.", "reverse tabnabbing",
                          "Without noopener, the opened page can redirect the original tab to a phishing clone.",
                          ["View source of {url} and check target=_blank links for rel=noopener."],
                          [("OWASP: Reverse tabnabbing", "https://owasp.org/www-community/attacks/Reverse_Tabnabbing")]),
    "dom.inline_handlers": E("The page uses inline event handlers.", "weakens CSP, eases XSS",
                             "Inline handlers require loosened CSP and are a common XSS sink.",
                             ["View source of {url} and look for onclick= style attributes."], [XSS, CSP_DOC]),
    "dom.client_side_auth": E("Access decisions appear to be made in the browser.", "trivial access-control bypass",
                              "Client-side auth checks can be removed by the user; real checks must be server-side.",
                              ["DevTools → Sources on {url}: review the client-side role/permission checks."], [ACCESS]),
    "dom.debug_flags": E("Debug flags are enabled in client code.", "extra internals exposed",
                         "Client debug flags can expose internals or relax checks.",
                         ["DevTools → Console/Sources on {url}: look for debug flags."], [INFO]),
    "dom.hidden_endpoints": E("Client code references endpoints not seen in use.", "hidden attack surface",
                              "Endpoints hard-coded in JS reveal routes worth reviewing for access control.",
                              ["DevTools → Sources on {url}: search the scripts for URL strings."], [ACCESS, INFO]),

    # ---------------- injection (hints for an authorized active tester) ----------------
    "injection.reflected_params": E("A parameter's value is reflected back in the response.", "possible reflected XSS",
                                    "Reflected input is a prerequisite for reflected XSS and worth testing on an authorized target.",
                                    ["Note the reflected parameter in {url}; on an authorized target, probe it with a benign marker."], [XSS]),
    "injection.sqli_params": E("A parameter looks like it feeds a database query.", "possible SQL injection",
                               "Parameters that reach SQL are candidate injection points to test safely with authorization.",
                               ["Review the parameter in {url}; test with standard safe SQLi probes on authorized targets only."], [SQLI]),
    "injection.path_traversal_params": E("A parameter looks like a file path.", "possible path traversal",
                                         "File-path parameters can sometimes be walked to read other files.",
                                         ["Review the path parameter in {url} on an authorized target."], [TRAVERSAL]),
    "injection.ssrf_params": E("A parameter takes a URL the server will fetch.", "possible server-side request forgery",
                               "URL parameters the server fetches can be pointed at internal targets (SSRF).",
                               ["Review the URL parameter in {url} on an authorized target."], [SSRF_DOC]),
    "injection.command_params": E("A parameter may reach a system command.", "possible command injection",
                                  "Parameters that flow into shell commands are candidate command-injection points.",
                                  ["Review the parameter in {url} on an authorized target."], [CMDI]),
    "injection.template_markers": E("Template-like markers appear in responses.", "possible template injection",
                                    "Reflected template syntax can indicate server-side template injection.",
                                    ["Review how the marker in the evidence is processed on an authorized target."], [SSTI]),
    "injection.jsonp": E("A JSONP endpoint is present.", "data theft / callback abuse",
                         "JSONP returns data wrapped in an attacker-named callback, which can leak data cross-origin.",
                         ["Request {url} with a callback parameter and inspect the response."], [CORS_DOC, INFO]),
    "injection.graphql": E("A GraphQL endpoint is exposed.", "introspection and query abuse",
                           "GraphQL endpoints can expose schema via introspection and allow heavy or unintended queries.",
                           ["Review {url}; check whether introspection is enabled on an authorized target."], [GRAPHQL]),
    "injection.idor_ids": E("Requests use guessable object ids.", "insecure direct object references (IDOR)",
                            "Sequential/guessable ids let a tester try accessing other users' objects.",
                            ["DevTools → Network → observe the id pattern for {url}; test access on authorized targets."], [ACCESS]),
    "injection.mass_assignment": E("An endpoint may accept more fields than intended.", "mass assignment / privilege change",
                                   "APIs that bind all input fields can let a tester set fields like role or id.",
                                   ["DevTools → Network → inspect the request body for {url}."], [ACCESS]),
    "injection.xml_endpoints": E("An endpoint consumes XML.", "possible XXE injection",
                                 "XML parsers that resolve external entities are vulnerable to XXE.",
                                 ["Review the XML endpoint {url} on an authorized target."], [XXE]),
    "injection.deserialization": E("Data that looks like a serialized object is accepted.", "possible insecure deserialization",
                                   "Accepting serialized objects can lead to tampering or code execution when unpacked.",
                                   ["Inspect the serialized value in the evidence and how it is processed."], [DESER]),

    # ---------------- surface (inventory / review items) ----------------
    "surface.summary": E("A summary of the site's observed attack surface.", "overview for planning review",
                         "A surface summary orients where to focus a review.",
                         ["Read surface.json for the full breakdown."], [INFO]),
    "surface.unvisited_routes": E("Routes referenced but never visited in the capture.", "unreviewed surface",
                                  "Referenced-but-unvisited routes are areas the capture didn't cover but exist.",
                                  ["Review the routes listed in surface.json."], [INFO]),
    "surface.state_changing_get": E("State-changing actions are reachable via GET.", "CSRF and accidental triggering",
                                    "Actions that change state over GET are easy to trigger cross-site or by prefetching.",
                                    ["DevTools → Network → confirm the action uses GET."], [CSRF]),
    "surface.auth_endpoints": E("Authentication endpoints found.", "high-value targets",
                                "Auth endpoints deserve focused review of their controls.",
                                ["Review the endpoints listed in surface.json."], [AUTH_DOC]),
    "surface.oauth": E("OAuth flows were observed.", "redirect/token handling worth review",
                       "OAuth implementations are prone to redirect and token-handling mistakes.",
                       ["Review the OAuth parameters in surface.json and the redirect handling."], [REDIRECT, AUTH_DOC]),
    "surface.unauth_api": E("API endpoints appear reachable without authentication.", "unauthenticated data access",
                            "APIs served without auth may expose data or actions to anyone.",
                            ["DevTools → Network → retry the endpoint without session cookies on an authorized target."], [ACCESS]),
    "surface.methods": E("The HTTP methods each endpoint accepts.", "review for unsafe methods",
                         "Knowing accepted methods helps spot unsafe ones (PUT/DELETE) left open.",
                         ["Run: curl -sI -X OPTIONS {url} and read the Allow header."], [INFO]),

    # ---------------- meta (about the capture itself) ----------------
    "meta.no_bodies": E("The capture didn't store response bodies.", "limits body-based checks",
                        "Without bodies, checks that need page content can't run; recapture with bodies for fuller results.",
                        ["Re-run the capture with response bodies enabled."], [INFO]),
    "meta.nav_failed": E("Some pages failed to load during capture.", "incomplete coverage",
                         "Failed navigations mean parts of the site weren't analysed.",
                         ["Review which URLs failed and recapture them."], [INFO]),
    "meta.session": E("The capture was taken while logged in.", "results reflect authenticated views",
                      "A logged-in capture exercises authenticated pages, which changes what findings mean.",
                      ["Confirm whether an authenticated session was intended for this audit."], [INFO]),
    "meta.failed_requests": E("Some requests failed during the capture.", "incomplete data",
                              "Failed requests can leave gaps in the analysis.",
                              ["Review the failed requests and recapture if needed."], [INFO]),
})


# Fallbacks so a check id with no specific entry still gets sensible text.
CATEGORY_DEFAULTS = {
    "headers": E("A security-related response header is missing or weak.",
                 "removes a browser-enforced defense",
                 "Response headers are cheap, browser-enforced defenses; a missing or weak one lowers the site's baseline protection.",
                 ["Run: curl -sI {url} and compare against the OWASP headers cheat sheet."], [SECHEAD]),
    "cookies": E("A cookie is set in a way that weakens its protection.",
                 "cookie theft or misuse", "Cookie flags decide who can read and send a cookie; weak settings expose sessions.",
                 ["DevTools → Application → Cookies → review this cookie's flags."], [COOKIES_DOC, SESSION]),
    "jwt": E("A JSON Web Token is used in a way that weakens its security.",
             "token forgery or exposure", "JWT issues usually come down to signatures, expiry or placement.",
             ["Decode the token at https://jwt.io and review its header and claims."], [JWT_DOC]),
    "https": E("The site's use of HTTPS has a weakness.",
               "traffic can be read or tampered with", "Transport weaknesses let network attackers read or change traffic.",
               ["Test the host with https://www.ssllabs.com/ssltest/."], [TLS, MITM]),
    "cors": E("Cross-origin sharing is configured too loosely.",
              "other sites may read this site's data", "Overly permissive CORS lets other origins read responses meant to be private.",
              ["Run: curl -sI -H 'Origin: https://example.org' {url} | grep -i access-control-"], [CORS_DOC]),
    "redirects": E("A redirect behaves in a risky way.", "phishing or data leak",
                   "Loose redirects aid phishing and can leak tokens.",
                   ["DevTools → Network → inspect the Location header."], [REDIRECT]),
    "secrets": E("Something that looks like a secret was found.", "credential exposure",
                 "Exposed secrets can grant access elsewhere.",
                 ["Locate the value from the evidence and confirm what it is."], [INFO]),
    "leaks": E("The site discloses internal information.", "helps an attacker target the site",
               "Disclosed internals (versions, paths, errors) make other attacks easier.",
               ["Open {url} and review what is revealed."], [INFO]),
    "storage": E("Browser storage is used in a risky way.", "exposure via scripting",
                 "Data in browser storage is readable by scripts on the origin.",
                 ["DevTools → Application → Storage → review the entries."], [STORAGE]),
    "console": E("The browser console reveals something notable.", "information disclosure or instability",
                 "Console output can expose data or signal fragile code.",
                 ["DevTools → Console on {url} → read the messages."], [INFO]),
    "websockets": E("A WebSocket is used in a risky way.", "real-time channel abuse",
                    "WebSocket issues center on origin checks and what travels over the channel.",
                    ["DevTools → Network → WS → review the connection."], [WS_DOC]),
    "forms": E("A form is configured in a way that weakens security.", "CSRF or credential exposure",
               "Form settings affect CSRF defense and how safely data is submitted.",
               ["View source of {url} and review the form."], [CSRF, AUTH_DOC]),
    "content": E("Page content has a security-relevant issue.", "varied, often injection-related",
                 "Certain markup and page settings open the door to injection or redirection.",
                 ["View source of {url} and inspect the flagged content."], [XSS]),
    "thirdparty": E("A third-party dependency introduces risk.", "supply-chain exposure",
                    "Third-party code and domains extend trust beyond the site itself.",
                    ["View source of {url} and review external resources."], [SRI, COMPONENTS]),
    "libraries": E("A front-end library may be outdated or vulnerable.", "known exploits may apply",
                   "Old libraries carry known, published weaknesses.",
                   ["Identify the library/version and check a CVE database."], [COMPONENTS]),
    "dom": E("Client-side JavaScript has a risky pattern.", "DOM-based attacks",
             "Risky DOM patterns can lead to client-side XSS, redirects or bypasses.",
             ["DevTools → Sources on {url} → review the flagged code."], [DOM_DOC]),
    "injection": E("An endpoint has characteristics worth testing for injection.", "possible injection",
                   "These are leads for an authorized active tester, not confirmed bugs.",
                   ["Review the endpoint on an authorized target with appropriate, safe probes."], [XSS, SQLI]),
    "surface": E("An item of the site's attack surface to review.", "planning information",
                 "Surface items orient where to focus further review.",
                 ["Read surface.json for details."], [INFO]),
    "meta": E("A note about the capture itself.", "affects how to read the results",
              "Meta findings describe the capture, not the site.",
              ["Review the capture settings."], [INFO]),
}

GENERIC = E("This finding points to a potential weakness in the site.",
            "varies with the weakness",
            "Review the finding in context to judge its impact.",
            ["Review the evidence and the example URLs."], [SECHEAD])


def cwe_link(cwe):
    """Build a MITRE link from a 'CWE-693' style id."""
    if not cwe:
        return None
    num = str(cwe).upper().replace("CWE-", "").strip()
    if not num.isdigit():
        return None
    return (cwe, f"https://cwe.mitre.org/data/definitions/{num}.html")


def entry_for(check_id, key=""):
    """Best playbook entry for a finding: (id,key) -> id -> category -> generic."""
    if (check_id, key) in PLAYBOOK:
        return PLAYBOOK[(check_id, key)]
    if check_id in PLAYBOOK:
        return PLAYBOOK[check_id]
    category = check_id.split(".", 1)[0]
    return CATEGORY_DEFAULTS.get(category, GENERIC)


def enrich(finding):
    """Return a copy of the finding with the learner-facing fields added."""
    entry = entry_for(finding["id"], finding.get("key", ""))
    url = finding["urls"][0] if finding.get("urls") else ""
    verify = [step.replace("{url}", url) for step in entry["verify"]]

    docs = [{"title": t, "url": u} for t, u in entry["docs"]]
    link = cwe_link(finding.get("cwe"))
    if link and all(d["url"] != link[1] for d in docs):
        docs.append({"title": link[0], "url": link[1]})

    out = dict(finding)
    out["plain"] = entry["plain"]
    out["impact"] = entry["impact"]
    out["why"] = entry["why"]
    out["verify"] = verify
    out["docs"] = docs
    return out


PLAYBOOK.update({
    "headers.xss_protection": E(
        "The legacy X-XSS-Protection header is set to a value that can itself cause problems.",
        "in old browsers the filter could be abused",
        "This header is deprecated; a misconfigured value (especially mode=block tricks) caused issues in old browsers. Modern defense is a real CSP.",
        ["Run: curl -sI {url} | grep -i x-xss-protection"],
        [("MDN: X-XSS-Protection", f"{MDN_HEADERS}/X-XSS-Protection"), CSP_DOC]),
    "headers.coop_coep_corp": E(
        "Cross-origin isolation headers (COOP/COEP/CORP) are missing or weak.",
        "cross-origin leaks (Spectre-style) and window attacks",
        "COOP/COEP/CORP isolate the page from other origins; without them, some cross-origin data-leak and window-reference attacks are possible.",
        ["Run: curl -sI {url} | grep -iE 'cross-origin-(opener|embedder|resource)-policy'"],
        [("MDN: Cross-Origin-Opener-Policy", f"{MDN_HEADERS}/Cross-Origin-Opener-Policy"), SECHEAD]),
    "headers.duplicate_conflict": E(
        "A security header is sent more than once with conflicting values.",
        "browsers may pick the weaker value",
        "Duplicate, conflicting headers are ambiguous; a browser might honour the less safe one, so the protection is unreliable.",
        ["Run: curl -sI {url} and look for the header appearing twice."],
        [SECHEAD]),
    "headers.content_type_missing": E(
        "A response doesn't declare its content type, so the browser guesses.",
        "content sniffing can run data as code",
        "A missing Content-Type forces the browser to sniff, which can cause data to be treated as an executable type.",
        ["Run: curl -sI {url} | grep -i content-type"],
        [("MDN: X-Content-Type-Options", f"{MDN_HEADERS}/X-Content-Type-Options"), XSS]),
    "headers.nosniff_on_assets": E(
        "User-controlled or asset responses are served without nosniff.",
        "an uploaded file could be run as script",
        "Serving assets without nosniff lets the browser reinterpret them; a file that is really script may execute.",
        ["Run: curl -sI {url} | grep -i x-content-type-options"],
        [("MDN: X-Content-Type-Options", f"{MDN_HEADERS}/X-Content-Type-Options"), UPLOAD]),
})
