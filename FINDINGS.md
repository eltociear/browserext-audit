# What we found scanning 1,594 popular browser extensions

This is the research behind `browserext-audit`: a real scan of the most-used Firefox add-ons and
Chrome Web Store extensions with this exact engine, calibrated so that "clean" means clean before any
number is reported. Same method as [mcp-audit](https://github.com/eltociear/mcp-audit/blob/main/FINDINGS.md)
and [vsix-audit](https://github.com/eltociear/vsix-audit/blob/main/FINDINGS.md).

## Method

1. **Firefox:** the top 1,000 extensions on addons.mozilla.org by average daily users (AMO API v5,
   `sort=users`). Rank 1 has ~11.6M daily users; rank 1,000 has ~4,600.
2. **Chrome:** the Chrome Web Store has no public popularity API, so the corpus is the 600 extensions
   linked from the store's own category and collection pages (2026-11-25), ranked by the user count on
   each extension's store page. Median: 100,000 users; top: 354M. 108 pages showed no user count and
   rank last. This is "what the store features", not a strict top-600.
3. **Packages:** downloaded from the stores' own endpoints (AMO file URLs; `clients2.google.com/service/update2/crx`).
   Only scannable text (JS/HTML + manifest) was kept. Nothing was installed or executed.
   1,594 of 1,600 downloaded: 2 AMO files failed repeatedly and 4 Chrome IDs returned no package
   (delisted). 4.7 GB of JavaScript was scanned; 0 timeouts, 0 errors.
4. **Calibration set (896):** AMO ranks 1–600 + Chrome ranks 1–300. Rules were tuned here.
5. **Held-out set (698):** AMO ranks 601–1,000 + Chrome ranks 301–600. The rules were frozen and
   committed *before* this set was scanned, and it was scanned exactly once.

Scan dates: 2026-11-25/26, latest versions at the time.

## Headline

| Result | Calibration (896) | Held-out (698) |
| --- | --- | --- |
| **Clean / below MEDIUM** | 892 | **695** |
| MEDIUM | 4 | 2 |
| HIGH | 0 (23 with first-draft rules) | **1** |
| CRITICAL | 0 | **0** |

**No extension in either set showed a theft or remote-code-execution shape**: no fetched code run
through `eval` / `executeScript`, no cookie or session-token harvesting next to a collector, no
password keylogging, no clipboard swapping, no blockchain C2, no invisible-Unicode payloads.
That is the expected result for the most-used extensions. It is what makes a CRITICAL on an
extension you have *never* heard of mean something.

The held-out HIGH is accurate, not a false positive: an anti-phishing extension hard-codes a
Discord webhook and posts to it the hostname of every page it blocks and the name of every download
it deletes. Its store description doesn't disclose this. That is undisclosed browsing telemetry to
a third-party collector, which is exactly what the rule describes. It is not credential theft. (The
extension isn't named here, and the webhook isn't reproduced.)

## The noise: what looks dangerous in an extension but isn't

The first-draft rules flagged **23 of 896 (2.6%)** at HIGH or CRITICAL. Every one was benign. The
drivers:

| Signal | Extensions | Why it's noise |
| --- | --- | --- |
| `.then(e => function(e) {…})` | 10 | A case-insensitive `Function(e)` sink matched the keyword `function`. Sinks are now case-sensitive |
| `executeScript({code: variable})` | 7 at HIGH, 12 more at MEDIUM | MV2 userscript managers, page savers, password managers and screenshotters build code strings locally. Now HIGH only when the variable is a fetched response |
| Wallet extensions (Solana memo + `atob` + "eval-capable") | 4 | `setTimeout(fn, …)` counted as an eval sink, and memo/decode/eval were matched anywhere in a 10 MB bundle. Now they must sit together, and only string `setTimeout` counts |
| `"new Function(atob("` inside a filter list | 1 | An ad-blocker's *detection* rule for badware, as a string literal |
| `a[href*="tag="]` CSS selectors | 2 (MEDIUM) | Ad-block cosmetic filters for affiliate links, the opposite of injecting them |

**Capabilities, not attacks**, across all 1,594:

| Capability | Share |
| --- | --- |
| Runs on (or can read) every site: `<all_urls>`, `*://*/*` or an all-sites content script | **68.6%** |
| Makes network requests | 79.8% |
| `tabs` permission | 46.1% |
| Uses `scripting` / `tabs.executeScript` / `userScripts` | 32.9% |
| `webRequest` / `scripting` permission | 29.8% each |
| Reads `document.cookie` | 23.8% |
| Ships ≥ 4 KB embedded data blobs (fonts, wasm, images) | 18.7% |
| Touches password fields | 18.2% |
| `cookies` permission | 16.6% |
| `cookies` **and** every-site access | **14.3%** |
| Manifest V2 (still allowed on Firefox) | 40.2% |
| CSP allows `unsafe-eval` | 7.8% |
| `nativeMessaging` (can talk to a local program) | 7.3% |
| `management` (can disable other extensions) | 5.6% |
| Replaces the default search engine (declared) | 3.6% |
| Any website can message it (`externally_connectable` all sites) | 2.7% |
| `debugger` (Chrome DevTools protocol on tabs) | 0.3% |

This is why permission warnings alone don't protect anyone. One extension in seven can already read
every cookie on every site, including httpOnly session cookies. Two-thirds see every page. A
hijacked update to any of them is a full account-takeover kit, and the only difference between
"Cookie-Editor" and a stealer is where the cookies go next.

Zero of the 1,594 ship javascript-obfuscator output (≥ 25 `_0x` identifiers). Both stores' policies
forbid obfuscation, and among popular extensions it is honoured.

## What sits at MEDIUM

Six extensions, all doing what the pattern says and all, on review, part of their stated function:

- **Affiliate rewriting (3):** two cashback/coupon extensions and one shopping assistant append
  affiliate or sub-ID parameters to store URLs. This is how cashback is paid, and also exactly how
  affiliate-hijacking extensions steal commissions. Users should know which they installed.
- **Session cookies of a high-value site (1):** a game-inventory extension reads the user's
  Steam Community cookies and calls Steam with them. That's legitimate, but it holds the keys to the
  user's Steam account.
- **Paste-site-hosted config (1):** an extension downloads its site list from a pastebin "raw" URL.
  Whoever controls that paste controls the extension's behaviour.
- **Search redirect rule (1):** a user-configurable redirect tool's built-in example rule.

## Known incidents and the rules that catch them

- **Cyberhaven (Dec 2024):** a phished developer account shipped a malicious update that pulled
  configuration from an attacker host and exfiltrated cookies, session tokens and Facebook (EAA)
  access tokens. That is the `token_exfil` / `cookie_exfil` / `remote_config_exec` shape. Dozens of
  other extensions were compromised in the same campaign.
- **2025 hijacked-update campaigns:** several clusters of long-trusted extensions, some carrying store
  "featured" or "verified" badges, turned malicious through ordinary updates (browser hijacking,
  remote-config C2, data harvesting). That is the `remote_code_inject` / `remote_config_exec` /
  `search_redirect` / `affiliate_rewrite` shape.
- **GlassWorm (2025, VS Code / Open VSX):** invisible-Unicode loaders and Solana-memo C2. The same
  techniques work in any JavaScript, and `browserext-audit` carries the same detectors as vsix-audit.

Each shape has an inert canary in `tests/fixtures/`, and each fires at its expected severity.

## Takeaways

1. **Permissions don't tell you if an extension is safe.** Every popular extension asks for a lot;
   the question is what the code does with it. Scan the package, not the permission prompt.
2. **Watch updates, not installs.** Every incident above was a *new version* of an extension
   people already trusted. `browserext_audit.py --installed` in a scheduled job covers it.
3. **Cookies + every-site access is the jackpot permission pair.** 14% of popular extensions hold
   it. Keep that list short.
4. **Score combinations, not capabilities.** `fetch`, `document.cookie`, password-field listeners
   and `executeScript` are in the most-used extensions on Earth.

---

Reproduce: `python browserext_audit.py --firefox <slug>` / `--chrome <id>` for any extension above.

*Findings are pattern matches warranting human review, not verdicts. No extension in the corpus is
accused of anything. Suspected malicious extensions should be reported to the store
(Chrome Web Store "Report abuse", addons.mozilla.org "Report this add-on") and the developer, not
published as unverified accusations.*
