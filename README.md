# shinobi 忍

Fast **passive** subdomain enumeration, written in Go. Single static binary,
zero dependencies, installs with one command.

shinobi discovers subdomains by querying many public data sources concurrently
— Certificate Transparency logs, passive DNS aggregators, and web archives — and
**never sends traffic to the target itself**. That makes it safe for the
reconnaissance phase of authorized testing and bug bounty work, and fast, since
the network is the only bottleneck.

## Install

```bash
go install github.com/yorusec/shinobi/cmd/shinobi@latest
```

Or build from source:

```bash
git clone https://github.com/yorusec/shinobi
cd shinobi
go build -o shinobi ./cmd/shinobi
# or: make build && make install
```

Requires Go 1.21+. The resulting binary has no runtime dependencies — drop it on
any box and run.

## Sources

**Free (no API key):** crt.sh, HackerTarget, AlienVault OTX, Anubis (jldc.me),
RapidDNS, Certspotter, Wayback Machine, urlscan.io, subdomain.center

**Optional (API key raises coverage):** VirusTotal, SecurityTrails, Shodan,
BinaryEdge — auto-skipped when no key is configured.

## Usage

```bash
# basic
shinobi -d example.com

# read targets from stdin, stream results to the next tool
echo example.com | shinobi -silent | httpx -title -status-code

# multiple targets, resolve to live only, include IPs, save to file
shinobi -d example.com,other.com -r -oI -o live.txt

# many roots from a file, one output file per domain, JSONL with attribution
shinobi -dL roots.txt -oD out/ -oJ -cs

# keep only api/dev hosts, drop staging
shinobi -d example.com -m api,dev -f staging

# route source traffic through a proxy to inspect it
shinobi -d example.com -proxy http://127.0.0.1:8080

# recursive: re-query recursive-capable sources on discovered subdomains
shinobi -d example.com -recursive -r

# list sources and which keys are set
shinobi -ls
```

### Flags

| Flag | Meaning |
|------|---------|
| `-d`, `-domain` | target domain (repeatable, or comma-separated) |
| `-dL`, `-domain-list` | file with one domain per line |
| *(stdin)* | piped domains are read when no `-d`/`-dL` is given |
| `-s`, `-sources` | comma-separated sources to use |
| `-es`, `-exclude-sources` | sources to skip |
| `-recursive` | re-query recursive-capable sources on discovered subdomains |
| `-ls`, `-list-sources` | list sources and exit |
| `-m`, `-match` | keep only subdomains containing pattern (substring/file) |
| `-f`, `-filter` | drop subdomains containing pattern (substring/file) |
| `-r`, `-resolve`, `-active` | keep only subdomains that resolve (A/AAAA) |
| `-oI`, `-ip` | include resolved IPs in output (implies `-resolve`) |
| `-resolvers` | comma-separated resolvers (default `1.1.1.1,8.8.8.8,9.9.9.9`) |
| `-resolver-list` | file with one resolver per line |
| `-c`, `-concurrency` | DNS resolver concurrency (default 100) |
| `-o`, `-output` | write results to a file (also streams to stdout) |
| `-oD`, `-output-dir` | write one file per domain into a directory |
| `-oJ`, `-json` | JSON Lines output (one object per subdomain) |
| `-cs`, `-collect-sources` | include per-subdomain source attribution (JSON only) |
| `-silent` | only print subdomains (no banner/summary) |
| `-v`, `-verbose` | show per-source result counts |
| `-nc`, `-no-color` | disable color |
| `-t`, `-timeout` | per-request timeout, seconds (default 30) |
| `-max-time` | global cap on enumeration time, minutes (0 = none) |
| `-proxy` | HTTP proxy, e.g. `http://127.0.0.1:8080` |
| `-k`, `-insecure` | skip TLS verification |
| `-V`, `-version` | show version |

### Pipe-friendly by design

Subdomains go to **stdout**; the banner, progress, and summary go to
**stderr**, so `shinobi -d example.com -silent | anytool` just works. `-o`
writes a file while still streaming to stdout.

JSON output is **JSON Lines** — one object per subdomain — so it plays nicely
with `jq` and `anew`:

```bash
shinobi -d example.com -oJ -cs | jq -r 'select(.sources|length>1) | .host'
```

## API keys (optional)

Set environment variables:

```bash
export VIRUSTOTAL_API_KEY=...
export SHODAN_API_KEY=...
```

…or create `~/.config/shinobi/keys.json`:

```json
{
  "virustotal": "...",
  "securitytrails": "...",
  "shodan": "...",
  "binaryedge": "...",
  "urlscan": ""
}
```

Environment variables override the file. Key-based sources are skipped
automatically when no key is set.

## Extending it

A source is just data plus a `Run` closure, so adding one means appending a
struct literal to `AllSources()` in `pkg/shinobi/sources.go`:

```go
func srcExample(ctx context.Context, domain string, s *Session) ([]string, error) {
    var resp struct {
        Subdomains []string `json:"subdomains"`
    }
    if err := s.GetJSON(ctx, "https://api.example.com/subs?d="+domain, nil, &resp); err != nil {
        return nil, err
    }
    return resp.Subdomains, nil
}

// in AllSources():  Name, Key ("" = free), Recursive, Run
{Name: "example", Recursive: true, Run: srcExample},
```

`Session` handles timeouts, the proxy, and TLS. Normalization, deduplication,
and source attribution are applied centrally, so a new source just returns
candidate strings.

## Project layout

```
cmd/shinobi/main.go      CLI: flags, banner, wiring
pkg/shinobi/
  options.go              runtime configuration
  session.go              HTTP client + JSON/text helpers
  sources.go              the source registry (add sources here)
  normalize.go            hostname validation
  resolve.go              DNS resolution + wildcard detection
  output.go               match/filter + plain/JSONL rendering
  runner.go               orchestration
  log.go                  colored stderr logging
```

## Notes

- Resolution mode detects wildcard DNS and warns you, since wildcards can
  inflate results with false positives.
- Each source runs in its own goroutine: if one is down, rate-limited, or
  errors, the run continues with the others, and a per-source hang can't stall
  the whole run.
- Free sources are rate-limited upstream; crt.sh + AlienVault usually carry the
  bulk. Add API keys for heavier coverage.
- Use only against assets you're authorized to test.

## License

MIT — see [LICENSE](LICENSE).

---
夜 YoruSec
