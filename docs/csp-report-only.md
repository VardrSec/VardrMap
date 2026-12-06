# Nonce-based script CSP

The enforcing page CSP in `frontend/next.config.ts` remains unchanged:
`frame-ancestors 'none'; base-uri 'self'; object-src 'none'`.

On HTML navigation, the existing Auth.js `frontend/proxy.ts` adds a
`Content-Security-Policy-Report-Only` script directive with a fresh 128-bit
random nonce, and forwards the same policy and `x-nonce` header to Next.js.
The root layout reads request headers so HTML is dynamically rendered.
HTML responses are non-cacheable (no-store) to prevent nonce reuse.

The script policy is **report-only**. No scripts are blocked. There is no
central violation collector or third-party reporting endpoint; browser
developer tools can show policy violations. Authentication handlers, RSC
requests, and static assets retain the existing paths and enforcement.

## Verify the policy

Use browser developer tools to inspect response headers, verify that the
nonce changes for each HTML response, and check report-only violations.
Report-only violations do not establish that scripts would run correctly
under an enforced policy. The existing framing, base URI and object controls
remain enforced.
