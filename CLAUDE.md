# CLAUDE.md — cache.sh

Cache & transport attack scanner — CDN fingerprint, cache poison, H2C smuggling, desync, origin bypass.

## What It Does

8-phase scanner for cache and HTTP transport-layer vulnerabilities:
1. CDN/WAF fingerprinting
2. Cache poisoning (Host header, X-Forwarded-For)
3. Cache deception (bypassing to cache sensitive content)
4. HTTP request smuggling detection
5. HTTP/2 connection upgrade smuggling
6. Host header injection for cache bypass
7. Connection state desynchronization
8. CDN bypass to origin server

---

## Quick Commands

```bash
cache --target "Target" --domains scope.txt
cache --resume ./hunts/Target_CACHE_*
```

---

MIT License.
