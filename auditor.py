#!/usr/bin/env python3
import argparse
import sys
import requests

SECURITY_HEADERS = {
    "Strict-Transport-Security": "Enforces HTTPS and prevents protocol downgrade attacks",
    "Content-Security-Policy": "Mitigates XSS and unauthorized script/resource execution",
    "X-Content-Type-Options": "Prevents MIME-type sniffing (recommended: 'nosniff')",
    "X-Frame-Options": "Protects against clickjacking attacks",
    "Referrer-Policy": "Controls referrer URL/token leakage across origins",
    "Permissions-Policy": "Restricts browser feature access (camera, mic, geolocation)",
    "Cross-Origin-Opener-Policy": "Isolates browsing context against cross-window attacks",
    "Cross-Origin-Resource-Policy": "Prevents unauthorized cross-origin resource embedding",
}

BANNER_HEADERS = [
    "Server",
    "X-Powered-By",
    "X-AspNet-Version",
    "X-AspNetMvc-Version",
    "X-Runtime",
]

TEST_ORIGIN = "https://evil-attacker.example"


def normalize_url(url: str) -> str:
    if not url.startswith(("http://", "https://")):
        return f"https://{url}"
    return url


def check_cors(headers: dict) -> None:
    acao = headers.get("access-control-allow-origin")
    acac = headers.get("access-control-allow-credentials")

    print("\n[2] CORS Configuration:")
    if acao == TEST_ORIGIN and acac == "true":
        print("  [!!] HIGH RISK: Arbitrary Origin reflected WITH Allow-Credentials: true")
    elif acao == "*" and acac == "true":
        print("  [!] MISCONFIG: Wildcard Origin (*) paired with Allow-Credentials: true")
    elif acao == TEST_ORIGIN:
        print("  [!] WARNING: Arbitrary Origin reflected in Access-Control-Allow-Origin")
    elif acao == "null":
        print("  [!] WARNING: 'null' Origin allowed in Access-Control-Allow-Origin")
    elif acao:
        print(f"  [+] Access-Control-Allow-Origin: {acao}")
    else:
        print("  [+] No permissive CORS reflection detected")


def audit_target(url: str, timeout: int = 8) -> None:
    target = normalize_url(url)
    print(f"\n[*] Auditing target: {target}")
    print("-" * 64)

    try:
        resp = requests.get(
            target,
            headers={"Origin": TEST_ORIGIN},
            timeout=timeout,
            allow_redirects=True,
        )
    except requests.RequestException as exc:
        print(f"[!] Request failed: {exc}")
        sys.exit(1)

    headers = {k.lower(): v for k, v in resp.headers.items()}
    print(f"[+] Final URL : {resp.url} (HTTP {resp.status_code})\n")

    print("[1] Security Headers:")
    missing = 0
    for header, impact in SECURITY_HEADERS.items():
        val = headers.get(header.lower())
        if not val:
            print(f"  [-] MISSING: {header} -> {impact}")
            missing += 1
        else:
            print(f"  [+] PRESENT: {header}: {val}")

    check_cors(headers)

    print("\n[3] Technology / Banner Disclosure:")
    leaked = False
    for banner in BANNER_HEADERS:
        val = headers.get(banner.lower())
        if val:
            print(f"  [!] EXPOSED: {banner}: {val}")
            leaked = True
    if not leaked:
        print("  [+] No standard server version headers leaked")

    print("-" * 64)
    present = len(SECURITY_HEADERS) - missing
    print(f"[*] Done. Security headers present: {present}/{len(SECURITY_HEADERS)}\n")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Audit web/API endpoints for security headers, CORS flaws, and banner leaks."
    )
    parser.add_argument("-u", "--url", required=True, help="Target URL or domain")
    parser.add_argument("-t", "--timeout", type=int, default=8, help="Timeout in seconds")
    args = parser.parse_args()
    audit_target(args.url, args.timeout)


if __name__ == "__main__":
    main()
