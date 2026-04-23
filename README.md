# cache.sh — Cache & Transport Attack Scanner

**8-phase scanner targeting HTTP caching and transport-layer vulnerabilities: cache poisoning, cache deception, request smuggling, H2C upgrade abuse, CDN bypass, and connection desynchronization.**

---

## Features

### 8-Phase Pipeline

| Phase | Script | What It Tests |
|-------|--------|---------------|
| 1 | `ct_fingerprint.sh` | CDN/WAF identification (Cloudflare, Akamai, Fastly), cache header analysis |
| 2 | `ct_cache_poison.sh` | Unkeyed header injection — `X-Forwarded-Host`, `X-Original-URL`, `X-Rewrite-URL` |
| 3 | `ct_cache_deception.sh` | Trick cache into storing authenticated responses at static-looking paths |
| 4 | `ct_smuggle_detect.sh` | CL.TE, TE.CL, TE.TE HTTP request smuggling variants |
| 5 | `ct_smuggle_h2c.sh` | HTTP/2 cleartext upgrade smuggling (`Upgrade: h2c`) |
| 6 | `ct_host_header.sh` | Host header injection — cache poisoning and SSRF chaining |
| 7 | `ct_desync.sh` | Connection state desynchronization via chunked encoding tricks |
| 8 | `ct_cdn_bypass.sh` | Direct origin access bypassing CDN/WAF (`cloud*-pri`, staging, raw IPs) |

### Quality
- **Resume support** — Stop/restart any phase, picks up from where it left off
- **VRT-aware output** — Findings tagged P1–P5 and `[DO_NOT_SUBMIT]`
- **Deduplication** — Skips already-reported findings via `submitted_findings.txt`
- **JSON manifest** — Phase timing and exit codes for pipeline chaining
- **Report generation** — Bugcrowd/H1-ready Markdown with curl PoC commands

---

## Requirements

### Required
```bash
sudo pacman -S curl
```

### Recommended
```bash
sudo pacman -S nmap python3
```

### Optional API Keys
```bash
export SHODAN_API_KEY="your_key"    # Origin IP discovery for CDN bypass phase
```

---

## Installation

```bash
git clone https://github.com/Sharon-Needles/cache
cd cache
chmod +x cache.sh scripts/*.sh

# Global symlink (optional)
sudo ln -s "$(pwd)/cache.sh" /usr/local/bin/cache
```

---

## Quick Start

### Interactive Mode
```bash
./cache.sh
```
Prompts for target name, domains file, and platform.

### CLI Mode
```bash
./cache.sh --target "Acme Corp" --domains scope.txt --platform bugcrowd
```

### Resume Interrupted Scan
```bash
./cache.sh --resume ./hunts/Acme_CACHE_20260423_120000
```

### Run Single Phase Standalone
```bash
./scripts/ct_fingerprint.sh --domains scope.txt -o ./results
./scripts/ct_cache_poison.sh -d example.com -o ./results
./scripts/ct_smuggle_detect.sh -d api.example.com -o ./results
```

---

## Usage

```
cache.sh [OPTIONS]

Modes:
  (no args)               Interactive — prompts for all inputs
  --target NAME           Target program name
  --domains FILE          File with domains (one per line)
  --platform PLATFORM     bugcrowd | hackerone | other
  --out DIR               Output directory (default: ./hunts)
  --resume PATH           Resume from previous run directory

Options:
  -t, --threads N         Concurrency (default: 30)
  -h, --help              Show help
  --version               Print version
```

### Examples

**Full scope scan:**
```bash
cache --target "Acme Corp" --domains scope.txt --platform bugcrowd
```

**Quick CDN fingerprint only:**
```bash
./scripts/ct_fingerprint.sh --domains scope.txt -o ./fingerprint_out
```

**Resume after interruption:**
```bash
cache --resume ./hunts/Acme_CACHE_20260423_120000
```

---

## Output Structure

```
Acme_Corp_CACHE_20260423_120000/
├── manifest.json                  # Phase timing, status, exit codes
├── phase_status.txt               # Human-readable phase completion
├── timeline.log                   # Timestamped execution log
│
├── ct_fingerprint/
│   ├── cdn_results.txt            # CDN identified per domain
│   ├── cache_headers.txt          # Cache-Control, Vary, Age values
│   └── cacheable_paths.txt        # Paths returning cached responses
│
├── ct_cache_poison/
│   ├── poison_candidates.txt      # Headers that alter response content
│   ├── confirmed_poison.txt       # Verified cache poisoning (2-request proof)
│   └── curl_poc.txt               # Reproducible PoC curl commands
│
├── ct_cache_deception/
│   ├── deception_candidates.txt   # Paths where deception may apply
│   └── confirmed_deception.txt    # Verified — authenticated content cached publicly
│
├── ct_smuggle_detect/
│   ├── cl_te_candidates.txt       # CL.TE smuggling suspects
│   ├── te_cl_candidates.txt       # TE.CL smuggling suspects
│   └── smuggle_poc.txt            # Request pairs for proof
│
├── ct_smuggle_h2c/
│   └── h2c_results.txt            # H2C upgrade responses
│
├── ct_host_header/
│   └── host_injection.txt         # Injected Host value reflected in response
│
├── ct_desync/
│   └── desync_results.txt         # Connection state anomalies
│
├── ct_cdn_bypass/
│   ├── origin_candidates.txt      # Potential direct-origin paths/IPs
│   └── bypass_confirmed.txt       # WAF/CDN successfully bypassed
│
├── findings.txt                   # All findings across all phases
├── validated_findings.txt         # High-confidence, confirmed issues
├── [SUBMIT:P1].txt               # Critical — submit immediately
├── [SUBMIT:P2].txt               # High severity
├── [SUBMIT:P3].txt               # Medium severity
├── [REVIEW:P4].txt               # Manual triage required
├── [DO_NOT_SUBMIT:P5].txt        # Informational only
└── report.md                      # Bugcrowd/H1-ready Markdown report
```

---

## High-Value Finding Patterns

### Cache Poison (P1–P2) — High Payout
Unkeyed header reflected in cacheable response. Two-step proof:
1. Request with `X-Forwarded-Host: evil.com` — confirm it's reflected in body
2. Second request WITHOUT the header from incognito — does evil.com still appear?

If yes: confirmed cache poison. Full exploit = serving malicious JS to all visitors.

### Cache Deception (P2) — Often Missed
Append `.css` or `.jpg` to an authenticated endpoint:
```bash
curl -sk -b "session=YOUR_TOKEN" https://example.com/account.css
```
Then in incognito (no cookie), request the same URL. If you get authenticated content: cache deception confirmed.

### HTTP Request Smuggling (P1) — Highest Payout
CL.TE example: frontend counts `Content-Length`, backend uses `Transfer-Encoding`. Send:
```
POST / HTTP/1.1
Content-Length: 13
Transfer-Encoding: chunked

0

SMUGGLED
```
Backend sees "SMUGGLED" prepended to next user's request.

### CDN Bypass (P2–P3) — Enables Other Attacks
Direct origin found at `cloud-pri.example.com` or `123.45.67.89` — bypasses Cloudflare WAF. Chain with any blocked finding to report it via unprotected path.

### What NOT to Submit
- Missing cache headers alone (`no-store`, `private`) → P5, never report
- CDN fingerprint as a finding → P5
- Smuggling timing anomaly without demonstrated impact → not ready

---

## Integration with hunt.sh

Feed cache scanner live hosts from hunt's sweep phase:
```bash
# Extract live domains from hunt phase 3 output
cat ./hunts/Target_*/ct_cache_poison* 2>/dev/null || \
  cat ./hunts/Target_*/quick_sweep_live.txt | \
  awk -F/ '{print $3}' | sort -u > cache_scope.txt

cache --target "Target" --domains cache_scope.txt --platform bugcrowd
```

If CDN bypass succeeds, chain findings with access.sh on the origin:
```bash
cat ./hunts/Target_CACHE_*/ct_cdn_bypass/bypass_confirmed.txt | \
  awk '{print $1}' > origins.txt

access --target "Target" --domains origins.txt --platform bugcrowd
```

---

## Troubleshooting

### Phase 4 (Smuggling) takes too long
Smuggling relies on HTTP timing. Test one domain at a time:
```bash
./scripts/ct_smuggle_detect.sh -d api.example.com -o ./out -t 5
```

### "No CDN detected" on all domains
CDN may use non-standard headers. Check manually:
```bash
curl -sk -I https://example.com | grep -i 'cf-ray\|x-cache\|via\|server\|x-amz'
```

### Cache Poison false positive
Verify with a clean session — repeat the request without the injected header:
```bash
curl -sk https://example.com/ | grep "evil.com"
```
If evil.com appears without the header, it's cached. Otherwise it's just reflection.

### Can't resume
```bash
ls -la ./hunts/ | grep CACHE
cache --resume ./hunts/[EXACT_DIRECTORY_NAME]
```

---

## Tested On

- **OS**: BlackArch Linux (Arch-based), Ubuntu 22.04
- **Bash**: 5.x
- **Dependencies**: curl (required), jq + Python 3 (recommended)

---

## Performance Notes

- **Typical runtime**: 10–25 minutes for 50 domains
- **Phase 4** (smuggling): slowest phase — uses HTTP timing (~1 min per domain)
- **Phase 8** (CDN bypass): network-dependent — may timeout on strict firewalls
- **Threads**: default 30; lower to 10 if hitting rate limits

---

## License

MIT

---

## Disclaimer

Use only on targets with explicit written permission. Only test within the defined scope of an active bug bounty program.
