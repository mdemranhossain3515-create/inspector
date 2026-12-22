import argparse
import json
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

TARGET_URL = "https://www.cloudflare.com"
TIMEOUT = 10.0
USER_AGENT = "AntiBotInspector/1.0 (+diagnostic-only)"
MAX_BODY_BYTES = 65536

WAF_HEADER_SIGNATURES: dict[str, list[tuple[str, str]]] = {
    "Cloudflare": [
        ("cf-ray", "header present"),
        ("cf-cache-status", "header present"),
        ("server", "cloudflare"),
    ],
    "AWS WAF / CloudFront": [
        ("x-amzn-waf-action", "header present"),
        ("x-amz-cf-id", "header present"),
        ("x-amz-cf-pop", "header present"),
    ],
    "Akamai": [
        ("x-akamai-transformed", "header present"),
        ("akamai-grn", "header present"),
        ("server", "akamai"),
    ],
    "Fastly": [
        ("x-served-by", "cache-"),
        ("x-fastly-request-id", "header present"),
    ],
    "Imperva / Incapsula": [
        ("x-iinfo", "header present"),
        ("x-cdn", "incapsula"),
    ],
    "Sucuri": [
        ("x-sucuri-id", "header present"),
        ("x-sucuri-cache", "header present"),
    ],
    "Vercel": [
        ("x-vercel-id", "header present"),
    ],
    "Nginx": [
        ("server", "nginx"),
    ],
}

CHALLENGE_KEYWORDS: list[tuple[str, str]] = [
    ("cf-browser-verification", "Cloudflare JS challenge marker"),
    ("cdn-cgi/challenge-platform", "Cloudflare challenge platform path"),
    ("challenge-platform", "Challenge platform reference"),
    ("g-recaptcha", "reCAPTCHA widget reference"),
    ("h-captcha", "hCaptcha widget reference"),
    ("cf-turnstile", "Turnstile widget reference"),
    ("attention required", "Block/challenge notice text"),
    ("access denied", "Access denied text"),
    ("just a moment", "Browser wait/challenge text"),
    ("robot or human", "Bot check prompt"),
    ("perimeterx", "PerimeterX reference"),
    ("_pxhd", "PerimeterX cookie/marker"),
    ("datadome", "DataDome reference"),
]

INTERESTING_HEADERS = [
    "server",
    "content-type",
    "cache-control",
    "cf-ray",
    "cf-cache-status",
    "x-frame-options",
    "content-security-policy",
    "strict-transport-security",
    "x-robots-tag",
    "x-amzn-waf-action",
    "x-amz-cf-id",
    "x-akamai-transformed",
    "x-cache",
    "via",
]


class RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        super().__init__()
        self.hops: list[dict[str, Any]] = []

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        resolved = urllib.parse.urljoin(req.full_url, newurl)
        self.hops.append({"status": code, "from": req.full_url, "to": resolved})
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def extract_cookie_names(set_cookie_values: list[str]) -> list[str]:
    names: list[str] = []
    for raw in set_cookie_values:
        first_part = raw.split(";", 1)[0].strip()
        if "=" in first_part:
            name = first_part.split("=", 1)[0].strip()
            if name and name not in names:
                names.append(name)
    return names


def analyze_signals(
    status_code: int,
    headers_lower: dict[str, list[str]],
    body_text: str,
) -> list[dict[str, str]]:
    findings: list[dict[str, str]] = []

    for vendor, rules in WAF_HEADER_SIGNATURES.items():
        matched_reasons: list[str] = []
        for header_name, expected in rules:
            vals = headers_lower.get(header_name, [])
            if not vals:
                continue
            joined = " ".join(vals).lower()
            if expected == "header present" or expected in joined:
                matched_reasons.append(f"{header_name}: {joined[:120]}")
        if matched_reasons:
            findings.append(
                {
                    "type": "edge_or_waf_header",
                    "name": vendor,
                    "confidence": "medium",
                    "evidence": "; ".join(matched_reasons),
                }
            )

    body_lower = body_text.lower()
    for needle, label in CHALLENGE_KEYWORDS:
        if needle in body_lower:
            findings.append(
                {
                    "type": "body_marker",
                    "name": label,
                    "confidence": "low-to-medium",
                    "evidence": f"matched '{needle}' in response body",
                }
            )

    if status_code in (401, 403, 429, 503):
        findings.append(
            {
                "type": "status_signal",
                "name": f"HTTP {status_code}",
                "confidence": "high",
                "evidence": "non-200 response often indicates rate-limiting, auth wall, or blocking",
            }
        )

    return findings


def inspect_url(
    url: str,
    timeout: float,
    user_agent: str,
    max_body_bytes: int,
) -> dict[str, Any]:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.netloc:
        raise ValueError(f"Invalid HTTP/HTTPS URL: {url}")

    redirect_handler = RecordingRedirectHandler()
    opener = urllib.request.build_opener(redirect_handler)

    request = urllib.request.Request(
        url=url,
        method="GET",
        headers={
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.9",
            "Connection": "close",
        },
    )

    start = time.perf_counter()
    status_code = 0
    final_url = url
    response_headers: dict[str, list[str]] = {}
    body_bytes = b""
    error_message: str | None = None

    try:
        with opener.open(request, timeout=timeout) as resp:
            status_code = getattr(resp, "status", resp.getcode())
            final_url = resp.geturl()
            for k, v in resp.info().items():
                response_headers.setdefault(k.lower(), []).append(v)
            body_bytes = resp.read(max_body_bytes)
    except urllib.error.HTTPError as exc:
        status_code = exc.code
        final_url = exc.geturl() or url
        if exc.headers is not None:
            for k, v in exc.headers.items():
                response_headers.setdefault(k.lower(), []).append(v)
        try:
            body_bytes = exc.read(max_body_bytes)
        except Exception:
            body_bytes = b""
        error_message = f"HTTPError: {exc.code} {exc.reason}"
    except urllib.error.URLError as exc:
        error_message = f"URLError: {exc.reason}"
    except Exception as exc:
        error_message = f"{type(exc).__name__}: {exc}"

    elapsed_ms = round((time.perf_counter() - start) * 1000, 2)
    body_text = body_bytes.decode("utf-8", errors="replace")
    cookie_names = extract_cookie_names(response_headers.get("set-cookie", []))
    selected_headers = {
        h: response_headers[h] for h in INTERESTING_HEADERS if h in response_headers
    }
    signals = analyze_signals(status_code, response_headers, body_text)

    return {
        "requested_url": url,
        "final_url": final_url,
        "status_code": status_code,
        "elapsed_ms": elapsed_ms,
        "redirect_count": len(redirect_handler.hops),
        "redirects": redirect_handler.hops,
        "cookie_names": cookie_names,
        "headers": selected_headers,
        "body_sample_bytes": len(body_bytes),
        "signals": signals,
        "error": error_message,
    }


def print_human_report(report: dict[str, Any]) -> None:
    print(f"URL:        {report['requested_url']}")
    print(f"Final URL:  {report['final_url']}")
    print(f"Status:     {report['status_code']}")
    print(f"Latency:    {report['elapsed_ms']} ms")
    print(f"Redirects:  {report['redirect_count']}")
    if report["error"]:
        print(f"Error:      {report['error']}")

    cookies = report["cookie_names"]
    print(f"Cookies:    {', '.join(cookies) if cookies else '(none)'}")

    print("Headers:")
    if report["headers"]:
        for k, vals in report["headers"].items():
            print(f"  {k}: {' | '.join(vals)}")
    else:
        print("  (none of the tracked headers returned)")

    print("Signals:")
    if report["signals"]:
        for sig in report["signals"]:
            print(
                f"  - [{sig['confidence']}] {sig['name']} ({sig['type']}): {sig['evidence']}"
            )
    else:
        print("  (no obvious WAF/challenge markers detected)")


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Diagnostic CLI to inspect HTTP responses, headers, cookies, and bot/WAF signals."
    )
    parser.add_argument("url", nargs="?", default=TARGET_URL, help="Target HTTP/HTTPS URL")
    parser.add_argument("--timeout", type=float, default=TIMEOUT)
    parser.add_argument("--user-agent", default=USER_AGENT)
    parser.add_argument("--max-bytes", type=int, default=MAX_BODY_BYTES)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--output")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(sys.argv[1:] if argv is None else argv)
    try:
        report = inspect_url(args.url, args.timeout, args.user_agent, args.max_bytes)
    except ValueError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    if args.output:
        with open(args.output, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, ensure_ascii=False)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print_human_report(report)
        print("\nJSON:")
        print(json.dumps(report, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())