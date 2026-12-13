# Security findings for https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

🚨 This site has 11 serious problems an attacker could likely use. Plus 63 weaker spots that help other attacks.

**How to read the risk levels:**

| | Level | What it means |
|---|---|---|
| 🔴 | **critical** (0) | An attacker could take over or extract data right now. |
| 🔴 | **high** (11) | An attacker could likely do real damage. |
| 🟡 | **medium** (43) | On its own it's limited, but it helps an attacker or weakens a defense. |
| 🔵 | **low** (20) | Minor. Worth tidying up, low risk by itself. |
| ⚪ | **info** (29) | Not a problem, just something worth knowing. |

> Only run these checks against systems you own or are explicitly authorized to test.

<sub>Run folder: `/Users/alaaghali/Documents/Development/Web security/network audit/tests/fixture-run` (capture, 1 pages) · audited 2026-12-14T02:32:50 by netaudit 0.3.0 · passive analysis — *candidate* findings need a manual check to confirm.</sub>

---

## Problems found

## headers

### 🔵 LOW · No X-Content-Type-Options

`headers.missing` · headers · confirmed · seen on 1 page

> **In plain words:** Browsers are allowed to guess a file's type, so a file that is really a script might be run as one.

**What it could lead to:** content sniffing can lead to script execution

**Why it matters:** The nosniff setting stops the browser from second-guessing the declared type. Without it, an uploaded or user-controlled file can be interpreted as active code.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ | grep -i x-content-type-options
2. It should say: nosniff

**What we saw:**

```
x-content-type-options is not in the main document's response headers
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src; CSP has no object-src

**Learn more:** [MDN: X-Content-Type-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Content-Type-Options) · [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

<details><summary>How the site owner would fix it</summary>

Send X-Content-Type-Options: nosniff.

</details>


### 🔵 LOW · No Referrer-Policy

`headers.missing` · headers · confirmed · seen on 1 page

> **In plain words:** When a user clicks a link to another site, the full address they came from is sent along, which can include secret tokens.

**What it could lead to:** tokens and private ids leak to third parties

**Why it matters:** URLs sometimes carry session tokens or reset codes. A Referrer-Policy limits how much of that address is shared with other sites.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → click a request going to another domain → inspect its Referer request header.

**What we saw:**

```
referrer-policy is not in the main document's response headers
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src; CSP has no object-src

**Learn more:** [MDN: Referrer-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Referrer-Policy) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Send Referrer-Policy: strict-origin-when-cross-origin (or stricter).

</details>


### 🟡 MEDIUM · Page can be framed (clickjacking)

`headers.missing` · headers · confirmed · seen on 1 page

> **In plain words:** Other websites can load this page inside an invisible frame and overlay it on their own buttons.

**What it could lead to:** clickjacking: users act without realizing it

**Why it matters:** Framing protection stops a hostile page from layering an invisible copy of this site over decoy content, so a logged-in user's clicks land on the real site.

**Check it yourself** *(only on sites you're allowed to test)*

1. Save <iframe src="https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/" width=800 height=600></iframe> to a local .html file and open it.
2. If the page appears inside the frame, framing is not blocked.

**What we saw:**

```
No X-Frame-Options header and no frame-ancestors in the CSP
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src; CSP has no object-src

**Learn more:** [PortSwigger: Clickjacking](https://portswigger.net/web-security/clickjacking) · [MDN: X-Frame-Options](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/X-Frame-Options) · [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)

<details><summary>How the site owner would fix it</summary>

Send X-Frame-Options: DENY or CSP frame-ancestors 'self'.

</details>


### 🟡 MEDIUM · Weak CSP: 'unsafe-inline' in script-src

`headers.csp_weak` · headers · confirmed · seen on 1 page

> **In plain words:** There is a script policy, but it has loopholes (such as 'unsafe-inline' or broad wildcards) that let injected scripts through.

**What it could lead to:** the CSP can be bypassed, so XSS still works

**Why it matters:** A policy with 'unsafe-inline', 'unsafe-eval', or an over-broad host list often provides little real protection against injected scripts.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the policy from `curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/` into https://csp-evaluator.withgoogle.com to see its weak points.

**What we saw:**

```
script-src 'self' 'unsafe-inline' *
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: * in script-src; CSP has no object-src

**Learn more:** [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) · [PortSwigger: Bypassing CSP](https://portswigger.net/web-security/cross-site-scripting/content-security-policy) · [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

<details><summary>How the site owner would fix it</summary>

Remove 'unsafe-inline' from script-src. Use nonces or hashes for inline scripts.

</details>


### 🟡 MEDIUM · Weak CSP: * in script-src

`headers.csp_weak` · headers · confirmed · seen on 1 page

> **In plain words:** There is a script policy, but it has loopholes (such as 'unsafe-inline' or broad wildcards) that let injected scripts through.

**What it could lead to:** the CSP can be bypassed, so XSS still works

**Why it matters:** A policy with 'unsafe-inline', 'unsafe-eval', or an over-broad host list often provides little real protection against injected scripts.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the policy from `curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/` into https://csp-evaluator.withgoogle.com to see its weak points.

**What we saw:**

```
script-src 'self' 'unsafe-inline' *
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; CSP has no object-src

**Learn more:** [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) · [PortSwigger: Bypassing CSP](https://portswigger.net/web-security/cross-site-scripting/content-security-policy) · [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

<details><summary>How the site owner would fix it</summary>

Remove * from script-src. Use nonces or hashes for inline scripts.

</details>


### 🔵 LOW · CSP has no object-src

`headers.csp_weak` · headers · confirmed · seen on 1 page

> **In plain words:** There is a script policy, but it has loopholes (such as 'unsafe-inline' or broad wildcards) that let injected scripts through.

**What it could lead to:** the CSP can be bypassed, so XSS still works

**Why it matters:** A policy with 'unsafe-inline', 'unsafe-eval', or an over-broad host list often provides little real protection against injected scripts.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the policy from `curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/` into https://csp-evaluator.withgoogle.com to see its weak points.

**What we saw:**

```
script-src 'self' 'unsafe-inline' *
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) · [PortSwigger: Bypassing CSP](https://portswigger.net/web-security/cross-site-scripting/content-security-policy) · [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

<details><summary>How the site owner would fix it</summary>

Add object-src 'none' (or 'self').

</details>


### 🔵 LOW · CSP has no base-uri

`headers.csp_weak` · headers · confirmed · seen on 1 page

> **In plain words:** There is a script policy, but it has loopholes (such as 'unsafe-inline' or broad wildcards) that let injected scripts through.

**What it could lead to:** the CSP can be bypassed, so XSS still works

**Why it matters:** A policy with 'unsafe-inline', 'unsafe-eval', or an over-broad host list often provides little real protection against injected scripts.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the policy from `curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/` into https://csp-evaluator.withgoogle.com to see its weak points.

**What we saw:**

```
script-src 'self' 'unsafe-inline' *
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Content-Security-Policy](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Content-Security-Policy) · [PortSwigger: Bypassing CSP](https://portswigger.net/web-security/cross-site-scripting/content-security-policy) · [CWE-693](https://cwe.mitre.org/data/definitions/693.html)

<details><summary>How the site owner would fix it</summary>

Add base-uri 'none' (or 'self').

</details>


### 🟡 MEDIUM · HSTS turned off (max-age=0)

`headers.hsts_weak` · headers · confirmed · seen on 1 page

> **In plain words:** The 'always use https' rule is switched off or set too short, so the browser soon forgets it.

**What it could lead to:** connection can be downgraded to http

**Why it matters:** A max-age of 0 or a very small value means the browser stops enforcing https quickly, reopening the first-visit downgrade window.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ | grep -i strict-transport-security
2. max-age=0, or a small number, means protection is effectively off.

**What we saw:**

```
max-age=0
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Strict-Transport-Security](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Strict-Transport-Security) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Use max-age=31536000 (one year).

</details>


### 🟡 MEDIUM · Personal response can be cached

`headers.cache_sensitive` · headers · likely · seen on 4 pages

> **In plain words:** Private pages may be stored by browsers or shared caches, so someone else could see them later.

**What it could lead to:** another user or proxy may read cached private data

**Why it matters:** Without 'Cache-Control: no-store' on sensitive responses, copies can linger in a shared computer's browser or a CDN and be retrieved afterward.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ | grep -i cache-control

**What we saw:**

```
cache-control: (none); sets a cookie
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ · https://site.test/api/users/42 · http://site.test/admin · http://site.test/r

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Web cache deception](https://portswigger.net/web-security/web-cache-deception) · [CWE-524](https://cwe.mitre.org/data/definitions/524.html)

<details><summary>How the site owner would fix it</summary>

Send Cache-Control: no-store (or private) on responses with personal data or Set-Cookie.

</details>


## cookies

### 🟡 MEDIUM · Cookie without Secure flag

`cookies.no_secure` · cookies · confirmed · seen on 1 page

> **In plain words:** The browser will also send this cookie over insecure http, where it travels in clear text.

**What it could lead to:** session exposed on untrusted networks

**Why it matters:** Without the Secure flag the cookie is attached to plain-http requests, so anyone sharing the network path can capture it.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Cookies → check that the 'Secure' column is ticked for this cookie.

**What we saw:**

```
sessionid on .site.test
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-614](https://cwe.mitre.org/data/definitions/614.html)

<details><summary>How the site owner would fix it</summary>

Set the Secure flag.

</details>


### 🟡 MEDIUM · Cookie readable by JavaScript (no HttpOnly)

`cookies.no_httponly` · cookies · likely · seen on 1 page

> **In plain words:** A cookie (possibly the one that keeps you logged in) can be read by JavaScript running on the page.

**What it could lead to:** session theft via any scripting bug

**Why it matters:** HttpOnly hides a cookie from scripts. Without it, a single cross-site scripting bug can read the session cookie, which is why it is a classic escalation step.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and log in.
2. DevTools → Console → type: document.cookie
3. If the session cookie appears, a script on the page could read it too.

**What we saw:**

```
sessionid on .site.test
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [OWASP: Session management cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [CWE-1004](https://cwe.mitre.org/data/definitions/1004.html)

<details><summary>How the site owner would fix it</summary>

Set HttpOnly unless the site's JavaScript really needs to read it.

</details>


### 🟡 MEDIUM · Cookie sent on cross-site requests (SameSite=None)

`cookies.samesite_none` · cookies · confirmed · seen on 1 page

> **In plain words:** This cookie is sent even when a completely different website triggers the request.

**What it could lead to:** cross-site request forgery (CSRF)

**Why it matters:** SameSite=None means the browser includes the cookie on cross-site requests, which is exactly the condition CSRF relies on.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Cookies → the SameSite column shows None for this cookie.

**What we saw:**

```
sessionid: SameSite=None, Secure=False
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: CSRF](https://portswigger.net/web-security/csrf) · [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

<details><summary>How the site owner would fix it</summary>

Use SameSite=Lax (or Strict) unless the cookie has to work inside other sites.

</details>


### 🔵 LOW · Session cookie shared with all subdomains

`cookies.broad_domain` · cookies · confirmed · seen on 1 page

> **In plain words:** The cookie is shared across every subdomain, so a weaker subdomain can read or overwrite it.

**What it could lead to:** one weak subdomain can affect the main site's session

**Why it matters:** A dot-prefixed Domain shares the cookie widely; a vulnerable or takeover-able subdomain then becomes a path to the shared cookie.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Cookies → the Domain value starts with a dot.

**What we saw:**

```
sessionid domain=.site.test
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Set-Cookie](https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Set-Cookie) · [OWASP WSTG: Test for subdomain takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover) · [CWE-1275](https://cwe.mitre.org/data/definitions/1275.html)

<details><summary>How the site owner would fix it</summary>

Leave out the Domain attribute so the cookie only goes to site.test.

</details>


### 🟡 MEDIUM · Cookie holds a role or permission

`cookies.sensitive_value` · cookies · likely · seen on 1 page

> **In plain words:** The cookie appears to hold something like a role or 'admin' flag that a user could edit.

**What it could lead to:** privilege escalation if the server trusts it

**Why it matters:** Authorization decisions should not depend on client-held values. If a role sits in an editable cookie, tampering may raise privileges.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Cookies → read the value of the cookie named in the evidence.

**What we saw:**

```
jwt: role":
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Access control & IDOR](https://portswigger.net/web-security/access-control/idor) · [CWE-565](https://cwe.mitre.org/data/definitions/565.html)

<details><summary>How the site owner would fix it</summary>

Keep roles on the server, tied to the session.

</details>


### 🟡 MEDIUM · Cookie holds a role or permission

`cookies.sensitive_value` · cookies · likely · seen on 1 page

> **In plain words:** The cookie appears to hold something like a role or 'admin' flag that a user could edit.

**What it could lead to:** privilege escalation if the server trusts it

**Why it matters:** Authorization decisions should not depend on client-held values. If a role sits in an editable cookie, tampering may raise privileges.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Cookies → read the value of the cookie named in the evidence.

**What we saw:**

```
prefs: role":
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Access control & IDOR](https://portswigger.net/web-security/access-control/idor) · [CWE-565](https://cwe.mitre.org/data/definitions/565.html)

<details><summary>How the site owner would fix it</summary>

Keep roles on the server, tied to the session.

</details>


### 🟡 MEDIUM · Cookie set over plain HTTP

`cookies.set_over_http` · cookies · confirmed · seen on 1 page

> **In plain words:** The site sets cookies over an unencrypted http connection.

**What it could lead to:** cookies can be observed or planted on the network

**Why it matters:** Set-Cookie over http is visible to the network and can also allow an attacker to plant a known session (session fixation).

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI http://<host>/ and look for Set-Cookie in the response.

**What we saw:**

```
set-cookie: a=… over http
```

**Where:** http://site.test/r

**Related findings:** Personal response can be cached; Cookie set over plain HTTP

**Learn more:** [OWASP: Session management cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Only set cookies over HTTPS.

</details>


### 🟡 MEDIUM · Cookie set over plain HTTP

`cookies.set_over_http` · cookies · confirmed · seen on 1 page

> **In plain words:** The site sets cookies over an unencrypted http connection.

**What it could lead to:** cookies can be observed or planted on the network

**Why it matters:** Set-Cookie over http is visible to the network and can also allow an attacker to plant a known session (session fixation).

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI http://<host>/ and look for Set-Cookie in the response.

**What we saw:**

```
set-cookie: b=… over http
```

**Where:** http://site.test/r

**Related findings:** Personal response can be cached; Cookie set over plain HTTP

**Learn more:** [OWASP: Session management cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Only set cookies over HTTPS.

</details>


## jwt

### 🔴 HIGH · JWT with alg: none (unsigned)

`jwt.alg_none` · jwt · confirmed · seen on 1 page

> **In plain words:** A login token accepts 'alg: none', meaning it carries no real signature.

**What it could lead to:** forged identity, including admin

**Why it matters:** If the server honours the 'none' algorithm, the signature check is effectively skipped and token contents can't be trusted.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the token from the evidence into https://jwt.io and read the header's alg field.

**What we saw:**

```
header {'alg': 'none'}; seen in cookie jwt, localStorage auth_token, request header authorization
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: JWT attacks](https://portswigger.net/web-security/jwt) · [CWE-347](https://cwe.mitre.org/data/definitions/347.html)

<details><summary>How the site owner would fix it</summary>

Always sign tokens and reject alg none on the server.

</details>


### 🔵 LOW · JWT never expires

`jwt.no_exp` · jwt · confirmed · seen on 1 page

> **In plain words:** The login token has no expiry.

**What it could lead to:** stolen tokens never stop working

**Why it matters:** Tokens without an exp claim stay valid forever, so a leak can't be aged out.

**Check it yourself** *(only on sites you're allowed to test)*

1. Decode the token at https://jwt.io and check for an exp claim.

**What we saw:**

```
claims ['email', 'role', 'sub']; seen in cookie jwt, localStorage auth_token, request header authorization
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: JWT attacks](https://portswigger.net/web-security/jwt) · [CWE-613](https://cwe.mitre.org/data/definitions/613.html)

<details><summary>How the site owner would fix it</summary>

Add an exp claim and keep access tokens short-lived.

</details>


### 🔵 LOW · JWT carries personal or permission data

`jwt.sensitive_claims` · jwt · confirmed · seen on 1 page

> **In plain words:** The login token carries private data that anyone can decode.

**What it could lead to:** information disclosure

**Why it matters:** A JWT is only base64, not encrypted, so any sensitive claim inside is readable by whoever holds the token.

**Check it yourself** *(only on sites you're allowed to test)*

1. Paste the token into https://jwt.io and read the payload.

**What we saw:**

```
claims ['email', 'role']; seen in cookie jwt, localStorage auth_token, request header authorization
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: JWT attacks](https://portswigger.net/web-security/jwt) · [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Put only an id in the token and look up the rest on the server.

</details>


### 🟡 MEDIUM · JWT kept in browser storage

`jwt.in_storage` · jwt · confirmed · seen on 1 page

> **In plain words:** The login token is kept in browser storage, which scripts can read.

**What it could lead to:** token theft via any scripting bug

**Why it matters:** Tokens in localStorage/sessionStorage are reachable by JavaScript, so one XSS can read them.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Local/Session Storage → look for the token.

**What we saw:**

```
localStorage auth_token: eyJhbGciOiAibm9uZSJ9…
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: JWT attacks](https://portswigger.net/web-security/jwt) · [OWASP: HTML5 security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) · [CWE-922](https://cwe.mitre.org/data/definitions/922.html)

<details><summary>How the site owner would fix it</summary>

Keep tokens in an HttpOnly, Secure, SameSite cookie.

</details>


## https

### 🟡 MEDIUM · HTTPS redirects to HTTP

`https.https_to_http_redirect` · https · confirmed · seen on 1 page

> **In plain words:** A secure page redirects back down to insecure http.

**What it could lead to:** forces users onto an insecure connection

**Why it matters:** A downgrade redirect undoes https and hands traffic to the network in clear text.

**Check it yourself** *(only on sites you're allowed to test)*

1. Follow the redirects of https://site.test/a in DevTools → Network and watch for an http:// hop.

**What we saw:**

```
https://site.test/a -> http://site.test/r
```

**Where:** https://site.test/a

**Learn more:** [OWASP: Transport Layer Security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Redirect to https:// URLs only.

</details>


### 🟡 MEDIUM · HTTPS page loads scripts or data over HTTP

`https.mixed_content` · https · confirmed · seen on 1 page

> **In plain words:** A secure page pulls in scripts or data over insecure http.

**What it could lead to:** the insecure part can be swapped out on the network

**Why it matters:** Mixed content means the weakest resource sets the security of the page; a network attacker can replace the http-loaded script.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Console on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → look for mixed-content warnings.

**What we saw:**

```
document: http://site.test/login
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Load every resource over https://.

</details>


### 🟡 MEDIUM · HTTPS page loads scripts or data over HTTP

`https.mixed_content` · https · confirmed · seen on 1 page

> **In plain words:** A secure page pulls in scripts or data over insecure http.

**What it could lead to:** the insecure part can be swapped out on the network

**Why it matters:** Mixed content means the weakest resource sets the security of the page; a network attacker can replace the http-loaded script.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Console on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → look for mixed-content warnings.

**What we saw:**

```
document: http://site.test/admin
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Load every resource over https://.

</details>


### 🟡 MEDIUM · HTTPS page loads scripts or data over HTTP

`https.mixed_content` · https · confirmed · seen on 1 page

> **In plain words:** A secure page pulls in scripts or data over insecure http.

**What it could lead to:** the insecure part can be swapped out on the network

**Why it matters:** Mixed content means the weakest resource sets the security of the page; a network attacker can replace the http-loaded script.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Console on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → look for mixed-content warnings.

**What we saw:**

```
script: http://cdn.other.com/a.js
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Load every resource over https://.

</details>


### 🟡 MEDIUM · HTTPS page loads scripts or data over HTTP

`https.mixed_content` · https · confirmed · seen on 1 page

> **In plain words:** A secure page pulls in scripts or data over insecure http.

**What it could lead to:** the insecure part can be swapped out on the network

**Why it matters:** Mixed content means the weakest resource sets the security of the page; a network attacker can replace the http-loaded script.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Console on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → look for mixed-content warnings.

**What we saw:**

```
document: http://site.test/r
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Mixed content](https://developer.mozilla.org/en-US/docs/Web/Security/Mixed_content) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Load every resource over https://.

</details>


### 🟡 MEDIUM · WebSocket without TLS (ws://)

`https.ws_plain` · https · confirmed · seen on 1 page

> **In plain words:** A WebSocket uses the insecure ws:// scheme.

**What it could lead to:** real-time traffic exposed on the network

**Why it matters:** ws:// is the unencrypted WebSocket transport, readable by anyone on the path.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → WS → check whether the URL starts with ws:// or wss://.

**What we saw:**

```
ws://site.test/socket?token=abcdefgh12345
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: WebSockets security](https://portswigger.net/web-security/websockets) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Use wss://.

</details>


### 🟡 MEDIUM · Old TLS version (TLS 1.0)

`https.old_tls` · https · confirmed · seen on 1 page

> **In plain words:** The server allows outdated TLS versions.

**What it could lead to:** weaker encryption that may be attackable

**Why it matters:** Old TLS (1.0/1.1) and legacy ciphers have known weaknesses and are deprecated.

**Check it yourself** *(only on sites you're allowed to test)*

1. Test the host with https://www.ssllabs.com/ssltest/ and read the protocol support.

**What we saw:**

```
site.test: TLS 1.0
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP: Transport Layer Security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) · [CWE-327](https://cwe.mitre.org/data/definitions/327.html)

<details><summary>How the site owner would fix it</summary>

Support only TLS 1.2 and 1.3.

</details>


### 🔴 HIGH · Expired TLS certificate

`https.cert_dates` · https · confirmed · seen on 1 page

> **In plain words:** The TLS certificate is expired or not yet valid.

**What it could lead to:** trust warnings, and users trained to ignore them

**Why it matters:** Bad certificate dates break trust and condition users to click through warnings, which helps interception.

**Check it yourself** *(only on sites you're allowed to test)*

1. Click the padlock on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → view the certificate's validity dates.

**What we saw:**

```
site.test expired 2026-12-13
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP: Transport Layer Security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) · [CWE-298](https://cwe.mitre.org/data/definitions/298.html)

<details><summary>How the site owner would fix it</summary>

Renew the certificate and automate renewal.

</details>


### 🟡 MEDIUM · Self-signed certificate

`https.self_signed` · https · likely · seen on 1 page

> **In plain words:** The certificate is self-signed or not from a trusted authority.

**What it could lead to:** cannot distinguish the real server from an impostor

**Why it matters:** Untrusted certificates mean the connection's identity isn't verified, so a man-in-the-middle is harder to detect.

**Check it yourself** *(only on sites you're allowed to test)*

1. Click the padlock on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → check who issued the certificate.

**What we saw:**

```
issuer = subject = site.test
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP: Transport Layer Security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/Transport_Layer_Security_Cheat_Sheet.html) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-295](https://cwe.mitre.org/data/definitions/295.html)

<details><summary>How the site owner would fix it</summary>

Use a certificate from a public CA (Let's Encrypt is free).

</details>


## cors

### 🔴 HIGH · CORS trusts another site with credentials

`cors.reflected_origin` · cors · likely · seen on 1 page

> **In plain words:** The server echoes back whatever site asks, effectively trusting any origin.

**What it could lead to:** other sites can read this site's private responses

**Why it matters:** Reflecting the request Origin with credentials allowed lets a malicious page make authenticated requests and read the replies.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI -H 'Origin: https://example.org' https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ | grep -i access-control-allow-origin
2. If it echoes example.org, the origin is reflected.

**What we saw:**

```
origin: https://evil.example -> access-control-allow-origin: https://evil.example, allow-credentials: True
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: CORS misconfiguration](https://portswigger.net/web-security/cors) · [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

<details><summary>How the site owner would fix it</summary>

Only allow a fixed list of trusted origins.

</details>


### 🟡 MEDIUM · CORS allows the null origin

`cors.null_origin` · cors · confirmed · seen on 1 page

> **In plain words:** The server trusts the special 'null' origin.

**What it could lead to:** sandboxed pages and some attacks can read responses

**Why it matters:** A 'null' origin is easy to produce (sandboxed iframes, local files), so trusting it is broadly exploitable.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI -H 'Origin: null' https://site.test/api/users/42 | grep -i access-control-allow-origin

**What we saw:**

```
access-control-allow-origin: null, credentials: False
```

**Where:** https://site.test/api/users/42

**Related findings:** Personal response can be cached; API response has sensitive-looking fields

**Learn more:** [PortSwigger: CORS misconfiguration](https://portswigger.net/web-security/cors) · [CWE-942](https://cwe.mitre.org/data/definitions/942.html)

<details><summary>How the site owner would fix it</summary>

Never allow null.

</details>


### 🔵 LOW · Per-origin CORS without Vary: Origin

`cors.vary_missing` · cors · confirmed · seen on 1 page

> **In plain words:** Responses vary by Origin but don't say so, which can confuse caches.

**What it could lead to:** cache may serve one origin's response to another

**Why it matters:** Missing 'Vary: Origin' can let a cache hand a permissive response to the wrong origin.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ | grep -i vary

**What we saw:**

```
access-control-allow-origin: https://evil.example; vary: (none)
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: CORS misconfiguration](https://portswigger.net/web-security/cors) · [CWE-524](https://cwe.mitre.org/data/definitions/524.html)

<details><summary>How the site owner would fix it</summary>

Send Vary: Origin when the allowed origin depends on the request.

</details>


## redirects

### 🟡 MEDIUM · URL parameter holds a redirect target

`redirects.open_redirect_param` · redirects · candidate · seen on 1 page

> **In plain words:** A link parameter controls where the site sends you next, and it isn't restricted.

**What it could lead to:** convincing phishing and sometimes token theft

**Why it matters:** Open redirects let an attacker craft a link on the real domain that bounces victims to a site they control, which aids phishing and OAuth token theft.

**Check it yourself** *(only on sites you're allowed to test)*

1. Note the redirect parameter in https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/; on an authorized target, try pointing it at another allowed path and watch where it lands.

**What we saw:**

```
next=https://evil.example/
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Open redirection](https://portswigger.net/web-security/dom-based/open-redirection) · [CWE-601](https://cwe.mitre.org/data/definitions/601.html)

<details><summary>How the site owner would fix it</summary>

Only allow relative paths or a fixed list of hosts.

</details>


## secrets

### 🔴 HIGH · AWS access key in a response

`secrets.in_body` · secrets · likely · seen on 2 pages

> **In plain words:** Something that looks like a key or secret appears in a page body.

**What it could lead to:** leaked credential

**Why it matters:** Secrets in responses can be read by anyone who loads the page and may grant access elsewhere.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and search the source for the value shown in the evidence.

**What we saw:**

```
AKIAABCDEF…
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ (+1 more)

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

<details><summary>How the site owner would fix it</summary>

Remove the secret from client-side code and responses, and rotate (replace) it since it's already exposed.

</details>


### 🟡 MEDIUM · Generic secret in localStorage (api_secret)

`secrets.in_storage` · secrets · candidate · seen on 1 page

> **In plain words:** A secret is stored in the browser, where scripts can read it.

**What it could lead to:** credential theft via scripting

**Why it matters:** Secrets in local/session storage are reachable by any script on the origin.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Storage → look for the value.

**What we saw:**

```
zz9-secret…
```

**Where:** https://site.test

**Related findings:** Sensitive value in localStorage

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [OWASP: HTML5 security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) · [CWE-798](https://cwe.mitre.org/data/definitions/798.html)

<details><summary>How the site owner would fix it</summary>

Remove the secret from client-side code and responses, and rotate (replace) it since it's already exposed.

</details>


### 🟡 MEDIUM · Secret-looking parameter 'token' in a URL

`secrets.in_url` · secrets · likely · seen on 1 page

> **In plain words:** A secret appears in a web address.

**What it could lead to:** leak via logs/history/Referer

**Why it matters:** URLs are logged and shared, so secrets in them tend to leak.

**Check it yourself** *(only on sites you're allowed to test)*

1. Look at https://site.test/img.png and spot the secret in the address.

**What we saw:**

```
token=abcdef…
```

**Where:** https://site.test/img.png

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

<details><summary>How the site owner would fix it</summary>

Send secrets in headers or the request body, never the URL.

</details>


### 🔴 HIGH · Password sent over HTTP (Basic auth)

`secrets.basic_auth_http` · secrets · confirmed · seen on 1 page

> **In plain words:** HTTP Basic credentials are sent over insecure http.

**What it could lead to:** credentials readable on the network

**Why it matters:** Basic auth only base64-encodes the password, so over http it is effectively clear text.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → inspect the Authorization header over http.

**What we saw:**

```
authorization: Basic dXNlcj…
```

**Where:** http://site.test/admin

**Related findings:** Personal response can be cached

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Only use Basic auth over HTTPS.

</details>


## leaks

### 🔵 LOW · Software version in server header

`leaks.version_header` · leaks · confirmed · seen on 1 page

> **In plain words:** Response headers reveal exact software versions.

**What it could lead to:** helps attackers find matching exploits

**Why it matters:** Precise version strings let an attacker look up known vulnerabilities for that exact build.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and read Server/X-Powered-By.

**What we saw:**

```
server: Apache/2.2.15
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Remove server or strip the version number.

</details>


### 🔵 LOW · Software version in x-powered-by header

`leaks.version_header` · leaks · confirmed · seen on 1 page

> **In plain words:** Response headers reveal exact software versions.

**What it could lead to:** helps attackers find matching exploits

**Why it matters:** Precise version strings let an attacker look up known vulnerabilities for that exact build.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and read Server/X-Powered-By.

**What we saw:**

```
x-powered-by: PHP/5.6.40
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Remove x-powered-by or strip the version number.

</details>


### 🔵 LOW · Debug/backend header x-debug-token

`leaks.debug_header` · leaks · confirmed · seen on 1 page

> **In plain words:** A debug header is enabled in responses.

**What it could lead to:** exposes internal details

**Why it matters:** Debug headers often reveal stack, routing or framework internals useful for targeting.

**Check it yourself** *(only on sites you're allowed to test)*

1. Run: curl -sI https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and look for debug-style headers.

**What we saw:**

```
x-debug-token: abc
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Strip internal headers at the proxy.

</details>


### 🟡 MEDIUM · Python stack trace in a response

`leaks.stack_trace` · leaks · likely · seen on 1 page

> **In plain words:** A server stack trace is shown to visitors.

**What it could lead to:** reveals code paths and tech

**Why it matters:** Stack traces disclose file paths, frameworks and logic that help craft further attacks.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/error?id=1' and read the error output.

**What we saw:**

```
Traceback (most recent call last):   File "/var/www/app/views.py", line 3 You have an error in your SQL syntax
```

**Where:** https://site.test/error?id=1'

**Related findings:** MySQL database error in a response; Server file path in a response

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

<details><summary>How the site owner would fix it</summary>

Show a generic error page in production and log details on the server.

</details>


### 🔵 LOW · Server file path in a JavaScript error

`leaks.stack_trace` · leaks · likely · seen on 1 page

> **In plain words:** A server stack trace is shown to visitors.

**What it could lead to:** reveals code paths and tech

**Why it matters:** Stack traces disclose file paths, frameworks and logic that help craft further attacks.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and read the error output.

**What we saw:**

```
at /home/dev/app/src/a.js:1
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

<details><summary>How the site owner would fix it</summary>

Build with production settings that strip file paths.

</details>


### 🔴 HIGH · MySQL database error in a response

`leaks.sql_error` · leaks · likely · seen on 1 page

> **In plain words:** A database error message is shown.

**What it could lead to:** hints at SQL injection and schema

**Why it matters:** Database errors both reveal structure and often indicate an injection point.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/error?id=1' and read the database error.

**What we saw:**

```
Traceback (most recent call last):   File "/var/www/app/views.py", line 3 You have an error in your SQL syntax
```

**Where:** https://site.test/error?id=1'

**Related findings:** Python stack trace in a response; Server file path in a response

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [PortSwigger: SQL injection](https://portswigger.net/web-security/sql-injection) · [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

<details><summary>How the site owner would fix it</summary>

Catch database errors, show a generic message, and use parameterized queries.

</details>


### 🔵 LOW · Server file path in a response

`leaks.file_paths` · leaks · likely · seen on 1 page

> **In plain words:** Server file paths are exposed.

**What it could lead to:** reveals directory layout

**Why it matters:** Absolute paths help an attacker target traversal and file-based attacks.

**Check it yourself** *(only on sites you're allowed to test)*

1. Search the response of https://site.test/error?id=1' for the path in the evidence.

**What we saw:**

```
Traceback (most recent call last):   File "/var/www/app/views.py", line 3 You have an error in your SQL syntax
```

**Where:** https://site.test/error?id=1'

**Related findings:** Python stack trace in a response; MySQL database error in a response

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-200](https://cwe.mitre.org/data/definitions/200.html)

<details><summary>How the site owner would fix it</summary>

Remove absolute paths from output.

</details>


### 🔴 HIGH · Sensitive file reachable (/.env)

`leaks.sensitive_files` · leaks · likely · seen on 1 page

> **In plain words:** A sensitive file is reachable (backup, config, etc.).

**What it could lead to:** direct data or credential exposure

**Why it matters:** Files like backups or .env can contain secrets and should not be served.

**Check it yourself** *(only on sites you're allowed to test)*

1. Open https://site.test/.env and confirm the file is downloadable.

**What we saw:**

```
https://site.test/.env -> 200
```

**Where:** https://site.test/.env

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-538](https://cwe.mitre.org/data/definitions/538.html)

<details><summary>How the site owner would fix it</summary>

Remove it from the web root or block it on the server.

</details>


### 🟡 MEDIUM · API response has sensitive-looking fields

`leaks.verbose_api` · leaks · likely · seen on 1 page

> **In plain words:** An API returns more data than the page uses.

**What it could lead to:** over-exposure of data

**Why it matters:** Verbose API responses often include fields the UI hides but an attacker can read.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → inspect the JSON returned by https://site.test/api/users/42.

**What we saw:**

```
fields: ['password_hash']
```

**Where:** https://site.test/api/users/42

**Related findings:** Personal response can be cached; CORS allows the null origin

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [PortSwigger: Access control & IDOR](https://portswigger.net/web-security/access-control/idor) · [CWE-213](https://cwe.mitre.org/data/definitions/213.html)

<details><summary>How the site owner would fix it</summary>

Return only the fields the page needs.

</details>


## storage

### 🟡 MEDIUM · Sensitive value in localStorage

`storage.sensitive_keys` · storage · likely · seen on 1 page

> **In plain words:** Browser storage holds sensitive-looking keys.

**What it could lead to:** theft via scripting

**Why it matters:** Sensitive values in local/session storage are readable by any script on the origin.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Storage → inspect the keys.

**What we saw:**

```
api_secret = zz9-secret…
```

**Where:** https://site.test

**Related findings:** Generic secret in localStorage (api_secret)

**Learn more:** [OWASP: HTML5 security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) · [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-922](https://cwe.mitre.org/data/definitions/922.html)

<details><summary>How the site owner would fix it</summary>

Keep session tokens in HttpOnly cookies, not localStorage/sessionStorage.

</details>


## console

### 🔵 LOW · Sensitive-looking data logged to the console

`console.sensitive_logging` · console · candidate · seen on 1 page

> **In plain words:** Sensitive data is logged to the console.

**What it could lead to:** data exposure

**Why it matters:** Logging secrets or personal data to the console exposes them to anyone with the page open.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Console on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ → look for the logged data.

**What we saw:**

```
token: abc123secret
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-532](https://cwe.mitre.org/data/definitions/532.html)

<details><summary>How the site owner would fix it</summary>

Remove console logging of user data in production builds.

</details>


## websockets

### 🟡 MEDIUM · Token in WebSocket URL

`websockets.auth_in_url` · websockets · confirmed · seen on 1 page

> **In plain words:** A WebSocket puts credentials in its URL.

**What it could lead to:** token leak via logs

**Why it matters:** Auth tokens in the ws URL leak through logs and history.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → WS → read the connection URL.

**What we saw:**

```
token=abcdef…
```

**Where:** ws://site.test/socket

**Learn more:** [PortSwigger: WebSockets security](https://portswigger.net/web-security/websockets) · [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

<details><summary>How the site owner would fix it</summary>

Authenticate with a cookie or in the first message instead.

</details>


### 🟡 MEDIUM · Python error in a WebSocket message

`websockets.verbose_errors` · websockets · likely · seen on 1 page

> **In plain words:** WebSocket errors reveal internal details.

**What it could lead to:** information disclosure

**Why it matters:** Verbose socket errors can expose internals useful for targeting.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → WS → read error frames.

**What we saw:**

```
{"type":"err","msg":"Traceback (most recent call last)"}
```

**Where:** ws://site.test/socket?token=abcdefgh12345

**Learn more:** [PortSwigger: WebSockets security](https://portswigger.net/web-security/websockets) · [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-209](https://cwe.mitre.org/data/definitions/209.html)

<details><summary>How the site owner would fix it</summary>

Send generic errors to clients.

</details>


## forms

### 🟡 MEDIUM · POST form without a CSRF token

`forms.no_csrf` · forms · candidate · seen on 1 page

> **In plain words:** A form that changes something has no anti-CSRF token.

**What it could lead to:** cross-site request forgery

**Why it matters:** Without a per-request token, another site can submit the form on a logged-in user's behalf.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and look for a hidden csrf/token field in the form.

**What we saw:**

```
<form method=post action="/transfer"> fields: ['price', 'to']
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: CSRF](https://portswigger.net/web-security/csrf) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

<details><summary>How the site owner would fix it</summary>

Add a random per-session token to the form and check it on the server.

</details>


### 🟡 MEDIUM · POST form without a CSRF token

`forms.no_csrf` · forms · candidate · seen on 1 page

> **In plain words:** A form that changes something has no anti-CSRF token.

**What it could lead to:** cross-site request forgery

**Why it matters:** Without a per-request token, another site can submit the form on a logged-in user's behalf.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and look for a hidden csrf/token field in the form.

**What we saw:**

```
<form method=post action="/upload"> fields: ['f']
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: CSRF](https://portswigger.net/web-security/csrf) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

<details><summary>How the site owner would fix it</summary>

Add a random per-session token to the form and check it on the server.

</details>


### 🔴 HIGH · Password form uses GET

`forms.password_get` · forms · confirmed · seen on 1 page

> **In plain words:** A password field is submitted via GET.

**What it could lead to:** password ends up in logs and history

**Why it matters:** GET puts the password in the URL, where it is logged and cached.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/: the login form's method is GET.

**What we saw:**

```
<form method=get action="/login"> with a password field
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Authentication](https://portswigger.net/web-security/authentication) · [PortSwigger: Information disclosure](https://portswigger.net/web-security/information-disclosure) · [CWE-598](https://cwe.mitre.org/data/definitions/598.html)

<details><summary>How the site owner would fix it</summary>

Use method=post.

</details>


### 🔴 HIGH · Password was sent over plain HTTP

`forms.post_password_http` · forms · confirmed · seen on 1 page

> **In plain words:** A password is posted to an insecure http address.

**What it could lead to:** credentials sent in clear text

**Why it matters:** Posting a password to http sends it unencrypted regardless of the page's own scheme.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of http://site.test/login and read the form action's scheme.

**What we saw:**

```
POST http://site.test/login with a password field in the body
```

**Where:** http://site.test/login

**Learn more:** [PortSwigger: Authentication](https://portswigger.net/web-security/authentication) · [OWASP: Manipulator-in-the-middle](https://owasp.org/www-community/attacks/Manipulator-in-the-middle_attack) · [CWE-319](https://cwe.mitre.org/data/definitions/319.html)

<details><summary>How the site owner would fix it</summary>

Serve login over HTTPS only.

</details>


### 🟡 MEDIUM · Hidden field 'price' the server may trust

`forms.hidden_sensitive` · forms · candidate · seen on 1 page

> **In plain words:** A hidden form field carries sensitive-looking data.

**What it could lead to:** tampering with trusted values

**Why it matters:** Hidden fields are fully editable by the user; trusting them (e.g. price, role) invites tampering.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and read the hidden field value.

**What we saw:**

```
<input type=hidden name=price value='10'>
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Access control & IDOR](https://portswigger.net/web-security/access-control/idor) · [CWE-472](https://cwe.mitre.org/data/definitions/472.html)

<details><summary>How the site owner would fix it</summary>

Work this value out on the server instead of reading it from the form.

</details>


## content

### 🔵 LOW · Page uses a <base> tag

`content.base_tag` · content · confirmed · seen on 1 page

> **In plain words:** A <base> tag changes where relative links point.

**What it could lead to:** can redirect resources/links

**Why it matters:** A base tag (especially if user-influenced) can repoint relative URLs to attacker resources.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and read the <base href>.

**What we saw:**

```
<base href="https://evil.example/">
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting)

<details><summary>How the site owner would fix it</summary>

Add base-uri 'self' (or 'none') to the CSP.

</details>


## thirdparty

### 🟡 MEDIUM · Third-party script without integrity check

`thirdparty.no_sri` · thirdparty · confirmed · seen on 1 page

> **In plain words:** A third-party script is loaded without an integrity check.

**What it could lead to:** supply-chain script tampering

**Why it matters:** Without Subresource Integrity, if the third party (or its CDN) is compromised, altered script runs on this site.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and check external <script> tags for an integrity= attribute.

**What we saw:**

```
https://cdn.other.com/lib.js
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-353](https://cwe.mitre.org/data/definitions/353.html)

<details><summary>How the site owner would fix it</summary>

Add integrity="sha384-…" and crossorigin="anonymous", or host the file yourself.

</details>


### 🟡 MEDIUM · Third-party script without integrity check

`thirdparty.no_sri` · thirdparty · confirmed · seen on 1 page

> **In plain words:** A third-party script is loaded without an integrity check.

**What it could lead to:** supply-chain script tampering

**Why it matters:** Without Subresource Integrity, if the third party (or its CDN) is compromised, altered script runs on this site.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and check external <script> tags for an integrity= attribute.

**What we saw:**

```
https://raw.githubusercontent.com/x/y/main/a.js
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-353](https://cwe.mitre.org/data/definitions/353.html)

<details><summary>How the site owner would fix it</summary>

Add integrity="sha384-…" and crossorigin="anonymous", or host the file yourself.

</details>


### 🟡 MEDIUM · Script from a host anyone can publish to

`thirdparty.dangerous_cdn` · thirdparty · likely · seen on 1 page

> **In plain words:** A script loads from a risky or user-content CDN.

**What it could lead to:** untrusted code execution

**Why it matters:** CDNs that host arbitrary user content can serve attacker-controlled scripts under a trusted-looking URL.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and review the script host.

**What we saw:**

```
https://raw.githubusercontent.com/x/y/main/a.js
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [MDN: Subresource Integrity](https://developer.mozilla.org/en-US/docs/Web/Security/Subresource_Integrity) · [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-829](https://cwe.mitre.org/data/definitions/829.html)

<details><summary>How the site owner would fix it</summary>

Host the file yourself, or pin an exact version with an integrity hash.

</details>


### 🔴 HIGH · Script loaded from a domain that doesn't exist

`thirdparty.dead_domain` · thirdparty · candidate · seen on 1 page

> **In plain words:** The site references a domain that looks unregistered/dead.

**What it could lead to:** domain takeover of a dependency

**Why it matters:** A referenced domain that can be registered by anyone lets an attacker serve content from it.

**Check it yourself** *(only on sites you're allowed to test)*

1. Check whether the domain in the evidence resolves / is registered.

**What we saw:**

```
https://gone.example/x.js: net::ERR_NAME_NOT_RESOLVED
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP WSTG: Test for subdomain takeover](https://owasp.org/www-project-web-security-testing-guide/latest/4-Web_Application_Security_Testing/02-Configuration_and_Deployment_Management_Testing/10-Test_for_Subdomain_Takeover) · [CWE-829](https://cwe.mitre.org/data/definitions/829.html)

<details><summary>How the site owner would fix it</summary>

Remove the reference, or register the domain yourself.

</details>


### 🔵 LOW · Third-party iframe without sandbox

`thirdparty.iframes` · thirdparty · confirmed · seen on 1 page

> **In plain words:** Third-party content is embedded in iframes.

**What it could lead to:** trust and clickjacking surface

**Why it matters:** Embedded third-party frames extend trust and can interact with the page.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and list iframe sources.

**What we saw:**

```
https://widgets.other.com/w
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: Clickjacking](https://portswigger.net/web-security/clickjacking) · [CWE-1021](https://cwe.mitre.org/data/definitions/1021.html)

<details><summary>How the site owner would fix it</summary>

Add sandbox with only the permissions it needs.

</details>


## libraries

### 🟡 MEDIUM · php 5.6.40 has known vulnerabilities

`libraries.vulnerable` · libraries · likely · seen on 1 page

> **In plain words:** A front-end library with known vulnerabilities is in use.

**What it could lead to:** known exploits may apply

**Why it matters:** Outdated libraries with published CVEs give attackers ready-made techniques.

**Check it yourself** *(only on sites you're allowed to test)*

1. Confirm the library and version in the page source, then look it up in a CVE database.

**What we saw:**

```
found by response header: https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/
PHP before 8.1 no longer gets security fixes
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html)

<details><summary>How the site owner would fix it</summary>

Upgrade php to the latest version.

</details>


### 🟡 MEDIUM · jquery 1.12.4 has known vulnerabilities

`libraries.vulnerable` · libraries · likely · seen on 1 page

> **In plain words:** A front-end library with known vulnerabilities is in use.

**What it could lead to:** known exploits may apply

**Why it matters:** Outdated libraries with published CVEs give attackers ready-made techniques.

**Check it yourself** *(only on sites you're allowed to test)*

1. Confirm the library and version in the page source, then look it up in a CVE database.

**What we saw:**

```
found by banner comment: https://site.test/static/jquery.js
CVE-2015-9251: cross-domain ajax can run script
CVE-2019-11358: prototype pollution in $.extend
CVE-2020-11022, CVE-2020-11023: XSS in .html() and DOM methods
```

**Where:** https://site.test/static/jquery.js

**Related findings:** jquery 1.12.4 is no longer maintained

**Learn more:** [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-1395](https://cwe.mitre.org/data/definitions/1395.html)

<details><summary>How the site owner would fix it</summary>

Upgrade jquery to the latest version.

</details>


### 🔵 LOW · apache 2.2.15 is no longer maintained

`libraries.eol` · libraries · likely · seen on 1 page

> **In plain words:** A library that is end-of-life is in use.

**What it could lead to:** unpatched weaknesses accumulate

**Why it matters:** End-of-life libraries receive no security fixes, so issues pile up unpatched.

**Check it yourself** *(only on sites you're allowed to test)*

1. Identify the library/version in the page source and check its support status.

**What we saw:**

```
Apache 2.2 and older are end-of-life
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)

<details><summary>How the site owner would fix it</summary>

Move off apache 2.2.15.

</details>


### 🔵 LOW · jquery 1.12.4 is no longer maintained

`libraries.eol` · libraries · likely · seen on 1 page

> **In plain words:** A library that is end-of-life is in use.

**What it could lead to:** unpatched weaknesses accumulate

**Why it matters:** End-of-life libraries receive no security fixes, so issues pile up unpatched.

**Check it yourself** *(only on sites you're allowed to test)*

1. Identify the library/version in the page source and check its support status.

**What we saw:**

```
jQuery 1.x and 2.x are end-of-life
```

**Where:** https://site.test/static/jquery.js

**Related findings:** jquery 1.12.4 has known vulnerabilities

**Learn more:** [OWASP Top 10: Vulnerable and outdated components](https://owasp.org/Top10/A06_2021-Vulnerable_and_Outdated_Components/) · [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html)

<details><summary>How the site owner would fix it</summary>

Move off jquery 1.12.4.

</details>


## dom

### 🟡 MEDIUM · URL data may reach innerHTML (DOM XSS)

`dom.source_to_sink` · dom · candidate · seen on 1 page

> **In plain words:** User-controllable input flows into a dangerous DOM sink.

**What it could lead to:** DOM-based cross-site scripting

**Why it matters:** When data from the URL or storage reaches a sink like innerHTML, it can execute as script in the page.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Sources on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/: trace the flagged source into its sink.

**What we saw:**

```
var q = location.hash; document.getElementById('x').innerHTML = q; window.addEventListener('message', function(e){ eval(e.data) }); localStorag
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: DOM-based vulnerabilities](https://portswigger.net/web-security/dom-based) · [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

<details><summary>How the site owner would fix it</summary>

Use textContent / safe DOM APIs, or sanitize with DOMPurify.

</details>


### 🟡 MEDIUM · URL data may reach eval (DOM XSS)

`dom.source_to_sink` · dom · candidate · seen on 1 page

> **In plain words:** User-controllable input flows into a dangerous DOM sink.

**What it could lead to:** DOM-based cross-site scripting

**Why it matters:** When data from the URL or storage reaches a sink like innerHTML, it can execute as script in the page.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Sources on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/: trace the flagged source into its sink.

**What we saw:**

```
ElementById('x').innerHTML = q; window.addEventListener('message', function(e){ eval(e.data) }); localStorage.setItem('access_token', 'x'); var cfg = {apiKey: "AKIAA
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: DOM-based vulnerabilities](https://portswigger.net/web-security/dom-based) · [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

<details><summary>How the site owner would fix it</summary>

Use textContent / safe DOM APIs, or sanitize with DOMPurify.

</details>


### 🟡 MEDIUM · Message listener doesn't check origin

`dom.postmessage` · dom · candidate · seen on 1 page

> **In plain words:** A postMessage handler may not check the sender.

**What it could lead to:** cross-origin message abuse

**Why it matters:** Handlers that don't validate origin/data can be driven by any page that can message them.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Sources → inspect the message event listener on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/.

**What we saw:**

```
var q = location.hash; document.getElementById('x').innerHTML = q; window.addEventListener('message', function(e){ eval(e.data) }); localStorage.setItem('access_token', 'x'); var cfg = {apiKey: "AKIAABCDEFGHIJKLMNOP"}; fetch('/api/admin/users');
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [PortSwigger: DOM-based vulnerabilities](https://portswigger.net/web-security/dom-based) · [CWE-346](https://cwe.mitre.org/data/definitions/346.html)

<details><summary>How the site owner would fix it</summary>

Check event.origin against an exact allow-list first.

</details>


### 🔵 LOW · Script stores 'access_token' in browser storage

`dom.storage_sensitive_write` · dom · likely · seen on 1 page

> **In plain words:** Scripts write sensitive data to browser storage.

**What it could lead to:** exposure via scripting

**Why it matters:** Sensitive writes to storage leave data readable by any script on the origin.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Application → Storage → observe values written on https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/.

**What we saw:**

```
innerHTML = q; window.addEventListener('message', function(e){ eval(e.data) }); localStorage.setItem('access_token', 'x'); var cfg = {apiKey: "AKIAABCDEFGHIJKLMNOP"}; fetch('/api/admin/users');
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP: HTML5 security cheat sheet](https://cheatsheetseries.owasp.org/cheatsheets/HTML5_Security_Cheat_Sheet.html) · [CWE-922](https://cwe.mitre.org/data/definitions/922.html)

<details><summary>How the site owner would fix it</summary>

Keep tokens in HttpOnly cookies.

</details>


### 🔵 LOW · Link opens another site without noopener

`dom.target_blank` · dom · confirmed · seen on 1 page

> **In plain words:** Links use target=_blank without rel=noopener.

**What it could lead to:** reverse tabnabbing

**Why it matters:** Without noopener, the opened page can redirect the original tab to a phishing clone.

**Check it yourself** *(only on sites you're allowed to test)*

1. View source of https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ and check target=_blank links for rel=noopener.

**What we saw:**

```
<a href="https://other.site/" target=_blank>
```

**Where:** https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/

**Related findings:** No X-Content-Type-Options; No Referrer-Policy; Page can be framed (clickjacking); Weak CSP: 'unsafe-inline' in script-src; Weak CSP: * in script-src

**Learn more:** [OWASP: Reverse tabnabbing](https://owasp.org/www-community/attacks/Reverse_Tabnabbing) · [CWE-1022](https://cwe.mitre.org/data/definitions/1022.html)

<details><summary>How the site owner would fix it</summary>

Add rel="noopener noreferrer".

</details>


## injection

### 🔴 HIGH · Parameter 'q' comes back unescaped

`injection.reflected_params` · injection · likely · seen on 1 page

> **In plain words:** A parameter's value is reflected back in the response.

**What it could lead to:** possible reflected XSS

**Why it matters:** Reflected input is a prerequisite for reflected XSS and worth testing on an authorized target.

**Check it yourself** *(only on sites you're allowed to test)*

1. Note the reflected parameter in https://site.test/; on an authorized target, probe it with a benign marker.

**What we saw:**

```
q=<x"'> appears raw in the response (text)
```

**Where:** https://site.test/

**Related findings:** Parameter 'next' is reflected in the page (attribute)

**Learn more:** [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

<details><summary>How the site owner would fix it</summary>

HTML-escape output for the context it's in.

</details>


### 🟡 MEDIUM · Parameter 'next' is reflected in the page (attribute)

`injection.reflected_params` · injection · candidate · seen on 1 page

> **In plain words:** A parameter's value is reflected back in the response.

**What it could lead to:** possible reflected XSS

**Why it matters:** Reflected input is a prerequisite for reflected XSS and worth testing on an authorized target.

**Check it yourself** *(only on sites you're allowed to test)*

1. Note the reflected parameter in https://site.test/; on an authorized target, probe it with a benign marker.

**What we saw:**

```
next=https://evil.example/ -> …itle>Admin Dashboard</title><base href="https://evil.example/">
<script src="https://cdn.other.com/li…
```

**Where:** https://site.test/

**Related findings:** Parameter 'q' comes back unescaped

**Learn more:** [PortSwigger: Cross-site scripting](https://portswigger.net/web-security/cross-site-scripting) · [CWE-79](https://cwe.mitre.org/data/definitions/79.html)

<details><summary>How the site owner would fix it</summary>

HTML-escape output for the context it's in.

</details>


## surface

### 🟡 MEDIUM · GET request that seems to change something

`surface.state_changing_get` · surface · candidate · seen on 1 page

> **In plain words:** State-changing actions are reachable via GET.

**What it could lead to:** CSRF and accidental triggering

**Why it matters:** Actions that change state over GET are easy to trigger cross-site or by prefetching.

**Check it yourself** *(only on sites you're allowed to test)*

1. DevTools → Network → confirm the action uses GET.

**What we saw:**

```
delete in GET https://site.test/account/delete
```

**Where:** https://site.test/account/delete

**Learn more:** [PortSwigger: CSRF](https://portswigger.net/web-security/csrf) · [CWE-352](https://cwe.mitre.org/data/definitions/352.html)

<details><summary>How the site owner would fix it</summary>

Use POST (with a CSRF token) for anything that changes data.

</details>


---

## Notes (info)

Not problems, just things worth knowing about the site or the capture.

| Check | Finding | Seen | Example |
|---|---|---|---|
| `headers.missing` | No Permissions-Policy | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `headers.hsts_weak` | HSTS doesn't cover subdomains | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `headers.coop_coep_corp` | No Cross-Origin-Opener-Policy | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `headers.content_type_missing` | HTML without a charset | 5 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `headers.nosniff_on_assets` | Scripts and styles sent without nosniff | 1 | https://site.test/static/jquery.js |
| `cookies.samesite_missing_session` | Session cookie without an explicit SameSite | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `cookies.readable_data` | Cookie holds readable JSON | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `cookies.readable_data` | Cookie holds readable JSON | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `https.hsts_preload_missing` | HSTS not marked for preload | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `leaks.html_comments` | Interesting HTML comment | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `leaks.error_status` | Server error 500 | 1 | https://site.test/error?id=1' |
| `console.errors` | Uncaught JavaScript error | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `websockets.inventory` | WebSocket in use | 1 | ws://site.test/socket |
| `forms.password_autocomplete` | Password field without autocomplete hint | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `forms.file_upload` | File upload form | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `forms.no_captcha_login` | Login form without a CAPTCHA | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `content.charset_missing` | No character set anywhere | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `content.admin_panels` | Admin or management page reachable | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `thirdparty.inventory` | 2 third-party hosts | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `libraries.inventory` | 3 libraries and server versions detected | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `dom.eval_usage` | Script uses eval / new Function | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `dom.hidden_endpoints` | 1 API paths in JavaScript that weren't called | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `injection.sqli_params` | Parameter 'q' is a SQL injection candidate | 1 | https://site.test/ |
| `injection.sqli_params` | Parameter 'id' is a SQL injection candidate | 1 | https://site.test/error |
| `injection.sqli_params` | Parameter 'id' is a SQL injection candidate | 1 | https://site.test/account/delete |
| `injection.idor_ids` | Numeric id in parameter 'id' | 1 | https://site.test/account/delete |
| `surface.summary` | Attack surface: 13 endpoints, 11 inputs | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `surface.auth_endpoints` | 2 login/account endpoints | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |
| `meta.session` | Captured while logged in | 1 | https://site.test/?q=%3Cx%22%27%3E&next=https://evil.example/ |

Run with `--only <check id>` and read findings.json for the evidence behind a note.
