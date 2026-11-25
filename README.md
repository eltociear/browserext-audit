# browserext-audit

**Scan Chrome / Chromium and Firefox extensions for malicious patterns before you install them.** One file, zero dependencies, MIT.

```bash
python browserext_audit.py --chrome kbfnbcaeplbcioakkpcpgfkobkghlhen   # from the Chrome Web Store
python browserext_audit.py --firefox ublock-origin                     # from addons.mozilla.org
python browserext_audit.py --installed                                 # every extension in your Chrome/Brave/Edge/Arc/Firefox profiles
python browserext_audit.py suspicious.crx unpacked-dir/ addon.xpi
python browserext_audit.py --text "fetch(u).then(r=>r.text()).then(c=>eval(c))"
# 🔴 <text>  [CRITICAL]  score=25  (1 findings, 1 info)
#     CRITICAL Remote Code Execution  <text>:1
```

## Why this exists

An extension with broad host permissions sees every page you load, every cookie (including the
httpOnly session cookies the page's own JavaScript cannot read) and every form you type into. Store
review is a point-in-time check of one version. In December 2024 the Cyberhaven extension, which was
popular, reviewed and trusted, was hijacked through its developer's store account. One malicious update
went to every user and harvested session cookies and Facebook access tokens. Dozens of other
extensions were compromised the same way in the same campaign.

Permission warnings don't help: two-thirds of popular extensions already ask for access to every
site. What matters is what the code does with that access. `browserext-audit` reads the package
(it never installs or runs anything) and looks for the specific shapes of abuse:

| Pattern | Severity |
| --- | --- |
| Fetched code handed to `eval` / `new Function` (remote code execution; banned in MV3) | CRITICAL |
| Bulk cookie / session read next to a collector host or raw IP (`cookie_exfil`) | CRITICAL |
| Password-field key listener + send to a collector host / raw IP (`password_keylogger`) | CRITICAL |
| Facebook EAA access-token harvesting next to a collector (`token_exfil`, the Cyberhaven shape) | CRITICAL |
| Solana-memo C2: memo read + decode + eval in the same place (GlassWorm) | CRITICAL |
| Invisible-Unicode payloads (long variation-selector / tag-character runs) | CRITICAL / HIGH |
| `executeScript({code})` / `userScripts.register({code})` of a **fetched** response | HIGH |
| `eval(config.code)` of fetched data (dynamic C2 config) | HIGH |
| Hard-coded webhook / paste / tunnel / OAST collector with a send nearby | HIGH |
| Crypto clipboard swap (intercepts copy, matches addresses, rewrites; HIGH with a hard-coded address) | HIGH / MEDIUM |
| `eval(atob(…))`, `Function(String.fromCharCode(…))`, javascript-obfuscator output | HIGH / MEDIUM |
| Affiliate-parameter injection into navigations, search redirects | MEDIUM |
| Remote `<script src=https://…>` injected into web pages by a content script | MEDIUM |
| Config downloaded from a paste site, Google-Calendar C2 pointers, raw-IP URLs next to cookie/eval/password code | MEDIUM |

11 scored patterns (18 signatures) plus 8 file-level combination detectors. Another 9 code patterns
and 6 manifest checks (powerful permissions, `unsafe-eval` CSP, off-store `update_url`, search-engine
override, `externally_connectable` from any site) are reported as context. Deterministic: no LLM,
and nothing needs the network to score.

## Calibrated, not noisy

Every popular extension uses `fetch`, `<all_urls>`, `tabs`, `scripting` and `document.cookie`, and
every password manager listens on password fields. A scanner that scores those flags everything and
gets ignored. Here they are **capabilities**, reported under `info` with a score of 0. Risk comes
from **combinations**: the bulk cookie read *next to a webhook*, the `executeScript` whose code
*came from a fetch*, the password listener *that posts to a raw IP*.

Measured on **1,594 of the most-used extensions** (998 Firefox add-ons by daily users, 596 Chrome Web Store extensions):

| Set | Scanned | HIGH / CRITICAL |
| --- | --- | --- |
| Calibration, first-draft rules | 896 | 23 (2.6%), all benign |
| Calibration, final rules | 896 | **0** |
| Held-out, rules frozen first (never looked at before the run) | 698 | **1 (0.14%)**: accurate, not a false positive (see FINDINGS) |

**Full results: [FINDINGS.md](FINDINGS.md)**: method, noise taxonomy, permission statistics and
what was actually worth flagging.

## Usage

```bash
# local packages: .crx (CRX2/CRX3), .xpi, .zip, or an unpacked directory
python browserext_audit.py ext.crx addon.xpi ./unpacked

# store downloads
python browserext_audit.py --chrome <32-char-id> [...]
python browserext_audit.py --firefox <slug-or-guid> [...]

# everything installed in Chrome, Chromium, Brave, Edge, Arc, Vivaldi, Opera and Firefox profiles
# (macOS, Linux and Windows paths)
python browserext_audit.py --installed

# machine-readable / show INFO context
python browserext_audit.py --json --verbose ext.crx
```

Exit code is `2` if any target is HIGH or CRITICAL, so it drops straight into CI or an MDM check.

```bash
python tests/run.py   # 12 inert malicious canaries, 4 MEDIUM cases, 9 benign controls, archive + perf checks
```

## Limits

- Static analysis of what ships in the package. Code an extension downloads *later* is only seen as
  the sink that would run it (`eval` / `executeScript` of a fetched string), which is why those sinks score.
- WebAssembly and other binaries can't be text-scanned; they are listed as INFO.
- A HIGH means "this code does what the pattern describes", not "this extension is malware". Review the evidence.

## Related

Same engine family: [mcp-audit](https://github.com/eltociear/mcp-audit) (MCP servers),
[vsix-audit](https://github.com/eltociear/vsix-audit) (VS Code / Open VSX),
[npm-audit](https://github.com/eltociear/npm-audit), [obsidian-audit](https://github.com/eltociear/obsidian-audit),
[homebrew-audit](https://github.com/eltociear/homebrew-audit), [winpkg-audit](https://github.com/eltociear/winpkg-audit),
[crate-audit](https://github.com/eltociear/crate-audit).

MIT licensed.
