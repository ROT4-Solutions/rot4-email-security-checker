# ROT4 Email Security Checker

An open-source, DNS-only email authentication configuration reviewer from ROT4 Advanced Technology Solutions. Audit SPF, DKIM selectors, DMARC policy and MX records without sending emails or collecting credentials.

## Run the web app
No dependencies or build step. Start any local static web server:
```bash
python3 -m http.server 8000 --directory docs
```
Open http://localhost:8000 in a browser. Enter a domain, optionally specify DKIM selectors, and run the check. **Try example data** runs an offline simulated example. Export the report in JSON.

The browser app uses Google's public DNS-over-HTTPS JSON endpoint. The queried names are shared with that resolver; the app has no analytics or backend. The CLI uses the operating system DNS configuration instead.

## Command-line interface
Requires Node.js 20 or newer. No npm packages are necessary.
```bash
node cli.mjs example.com selector1,selector2
```
If selectors are omitted, the tool tries a small list of common names. Look up the exact DKIM signing domain (d=) and selector (s=) from a legitimate message header when available.

## Results and scope
- **SPF:** one-record check, permissive policy, recursion through explicit include/redirect terms and bounded static DNS-triggering term count. This is not a full RFC 7208 evaluator. Macros, real IP matching, all DNS lookup sublimits and execution paths are not simulated.
- **DKIM:** checks supplied selector TXT records, missing/revoked public keys, basic tag/base64 syntax. Key presence does not verify a signature, key strength or delivery; unknown selectors never prove the absence of DKIM.
- **DMARC:** exact-domain record and basic policy/tag review, including RFC 9989 test mode and legacy pct note. Does not implement organizational domain tree walk, external reporting authorization or message alignment. Missing exact-domain policy is therefore unknown, not proof of absent DMARC.
- **MX:** displays explicit records; does not test delivery.
- "Present / observed" is not a security certification; review legitimate senders and aggregate reports before any policy change.
- No private data, emails or mailbox credentials are requested or collected.

## Test
```bash
npm test
```
Tests use deterministic mocked DNS. No external resolver is necessary.

## Publish on GitHub Pages
Create a new public repository named `rot4-email-security-checker`, push these files and select **Settings → Pages → Deploy from a branch → main → /docs**. The static site can also be hosted under your own domain. A GitHub Actions workflow runs tests on every push or pull request. No deployment credentials are included.

## References
- [SPF RFC 7208](https://www.rfc-editor.org/rfc/rfc7208)
- [DKIM RFC 6376](https://www.rfc-editor.org/rfc/rfc6376)
- [DMARC RFC 9989](https://www.rfc-editor.org/rfc/rfc9989)
- [Google DNS JSON API](https://developers.google.com/speed/public-dns/docs/doh/json)

MIT License · [ROT4](https://rot4.com.eg)
