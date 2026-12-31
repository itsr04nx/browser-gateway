# browser-gateway UI (Wave 3 React+Vite+TypeScript)

Pages: portal, gotos, status, offboarding. Exactly same look/content:
body markup, CSS and inline scripts are verbatim from `templates/*.html`
(`src/pages/<page>.fragment.html`, `.css`, `.legacy.ts`), rendered by
React (`src/App.tsx`, `display:contents` wrappers so body layout is
unchanged) and initialised synchronously (`flushSync`) like the legacy
end-of-body script. Inline `onclick` handlers keep working via window
assignments in each legacy module. Content tests pin extracted text,
DOM ids, titles and `__USER__` placeholders against the templates.

Each page builds to a single self-contained `dist/<page>.html`
(JS/CSS inlined, `scripts/build.mjs` + `vite.config.ts`). This is
deliberate: nginx exposes only explicit gateway locations per host, so
`/assets/*` would not reach the gateway on internal/auth hosts; no
nginx, auth/SSO, websocket or Selkies change is needed or made.
The `no-selkies-workspace` deny (config/sessions/forward-auth) is
untouched and asserted by tests.

Serving: `gateway.config.ui_html()` prefers `dist/<page>.html` read
per request, falling back to the legacy template. The Docker image
builds dist in a Node stage; on a1 the compose bind mount shadows
`/app`, so the deployed dist is extracted from the GHCR image built
from the same commit (bind-mount drift warning in browser-infra
`docs/ghcr-browser-gateway.md`).

Rollback: remove/rename `dist/` on a1 (instant, no restart, legacy
templates serve), or pull/run the previous GHCR SHA tag
(pre-refactor: b146fc6088b6a9d9f4a0aad872fe156c8c549037), or restore
local `build: ./gateway` in compose and rebuild.

CI: `.github/workflows/ci.yml` lint/typecheck/test/build/secret scan
plus Python compile/unit tests. GHCR image build stays in private
browser-infra (multi-arch, SHA tags, public package).
