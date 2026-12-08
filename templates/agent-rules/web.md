### Web apps
- Sessions in `HttpOnly; Secure; SameSite` cookies; CSRF protection on cookie-authenticated state changes;
  CORS allow-list of exact origins (never `*` with credentials).
- Security headers on every response: CSP (nonces, no `unsafe-inline` scripts), HSTS, `nosniff`,
  `Referrer-Policy`, `frame-ancestors 'none'`.
- Every API route and Server Action re-checks auth and object ownership; middleware and layouts are not
  authorization. Keep server-only code out of client bundles (`import "server-only"`).
- Only public values in `NEXT_PUBLIC_*` / `VITE_*` / `REACT_APP_*` / `EXPO_PUBLIC_*`.
- Render user content with framework escaping; sanitize with DOMPurify before any `dangerouslySetInnerHTML`,
  `v-html` or `{@html}`. Validate URL schemes in `href` / redirects.
