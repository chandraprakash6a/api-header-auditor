# API & Web Security Header Auditor

A fast Python CLI tool to audit REST APIs and web endpoints for missing defense-in-depth HTTP headers, permissive CORS misconfigurations, and exposed server version banners.

## What It Checks
- **Security Headers:** `Strict-Transport-Security`, `Content-Security-Policy`, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, `Cross-Origin-Opener-Policy`, and `Cross-Origin-Resource-Policy`
- **CORS Misconfigurations:** Detects arbitrary `Origin` reflection, `null` origin acceptance, and wildcard (`*`) paired with `Access-Control-Allow-Credentials: true`
- **Information Disclosure:** Flags leaked `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, and `X-Runtime` headers

## Usage
```bash
pip install -r requirements.txt
python3 auditor.py -u https://httpbin.org/get

```
## Example Output
```
[*] Auditing target: https://httpbin.org/get
----------------------------------------------------------------
[+] Final URL : https://httpbin.org/get (HTTP 200)

[1] Security Headers:
  [-] MISSING: Strict-Transport-Security -> Enforces HTTPS and prevents protocol downgrade attacks
  [-] MISSING: Content-Security-Policy -> Mitigates XSS and unauthorized script/resource execution
  [-] MISSING: X-Content-Type-Options -> Prevents MIME-type sniffing (recommended: 'nosniff')
  [-] MISSING: X-Frame-Options -> Protects against clickjacking attacks
  [-] MISSING: Referrer-Policy -> Controls referrer URL/token leakage across origins
  [-] MISSING: Permissions-Policy -> Restricts browser feature access (camera, mic, geolocation)
  [-] MISSING: Cross-Origin-Opener-Policy -> Isolates browsing context against cross-window attacks
  [-] MISSING: Cross-Origin-Resource-Policy -> Prevents unauthorized cross-origin resource embedding

[2] CORS Configuration:
  [+] Access-Control-Allow-Origin: *

[3] Technology / Banner Disclosure:
  [!] EXPOSED: Server: gunicorn/19.9.0
----------------------------------------------------------------
[*] Done. Security headers present: 0/8
```
