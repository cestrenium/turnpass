# turnpass

Go-based Cloudflare Turnstile and challenge solver, powered by the
[cfsolve](https://github.com/chris124567/cfsolve) Rust library via cgo.

turnpass wraps the full cfsolve solver (HTTP, TLS, deobfuscation, VM
execution, payload encoding) as a static library and calls it from Go
through a coarse-grained FFI. No headless browser, no JavaScript runtime
in Go — cfsolve handles the entire solving flow in Rust.

## Executables

| Binary | Purpose |
|--------|---------|
| `turnpass` | CLI solver. Solves Turnstile widgets and clears Cloudflare challenge pages. |
| `turnpass-x` | FlareSolverr-compatible HTTP API server. |

## Build

### Prerequisites

- Go 1.27
- The cfsolve full static library (`.a` + `.h`) in `cfsolve-vm-full/`

### Get the static library

The library is built by the **Cfsolve Full** GitHub Actions workflow
(manual dispatch on the `main` branch). Download the artifact for your
target and place the files in `cfsolve-vm-full/`:

```
cfsolve-vm-full/
├── libcfsolve_full.a
├── cfsolve_full.h
└── BUILD_INFO
```

Or build it locally (requires Rust 1.98.0, cmake, libclang):

```bash
python3 scripts/build_cfsolve_full.py --output-dir cfsolve-vm-full
```

### Build turnpass

```bash
CGO_ENABLED=1 go build -tags cfsolve -o turnpass ./cmd/turnpass
```

Without `-tags cfsolve`, the build succeeds but solving returns an error
directing you to build with the tag.

## Usage

### Solve a Cloudflare challenge page

```bash
turnpass --url https://example.com/ --profile profiles/safari-26-ios.json --mode challenge
```

Output: `cf_clearance=<cookie value>`

### Solve a Turnstile widget

```bash
turnpass --url https://example.com/ --profile profiles/safari-26-ios.json --mode turnstile
```

Output: the Turnstile token string.

### Auto-detect (challenge or Turnstile)

```bash
turnpass --url https://example.com/ --profile profiles/safari-26-ios.json --mode auto
```

### Turnstile with specific sitekey (blank page)

```bash
turnpass --url https://example.com/ --profile profiles/safari-26-ios.json \
  --mode turnstile --sitekey 0x4AAAA... --blank-page
```

### Flags

| Flag | Description |
|------|-------------|
| `--url, -u` | Target page URL (required) |
| `--profile, -f` | Browser profile JSON file (required) |
| `--mode, -m` | Solve mode: `auto`, `turnstile`, or `challenge` (default: `auto`) |
| `--sitekey, -k` | Turnstile sitekey (selects a specific widget) |
| `--action, -a` | Turnstile action |
| `--cdata, -d` | Turnstile cData |
| `--blank-page, -B` | Render widget on a blank page (requires `--sitekey`) |
| `--proxy, -p` | Proxy URL (`http://`, `https://`, `socks5://`, `socks5h://`) |
| `--timeout, -t` | Request timeout (default: `1m`) |
| `--verbose, -v` | Enable verbose progress output |
| `--debug-dir, -D` | Directory to write debug artifacts |

## Browser profiles

Profiles are cfsolve-compatible JSON files that describe the browser
fingerprint (TLS ClientHello, headers, timing, interaction data). The
`profiles/` directory contains an iOS Safari 26 profile. Use cfsolve's
[profiles](https://github.com/chris124567/cfsolve/tree/main/profiles) for
the latest format.

## Branch layout

| Branch | Purpose |
|--------|---------|
| `dev` | Primary development branch. |
| `main` | GitHub Actions workflows and release infrastructure. |
| `pruned-vm` | Archived: earlier pruned-VM approach (partial cfsolve, Go-side goja fallback). |

## How it works

```
turnpass (Go CLI)
  └── internal/cfsolvefull (cgo binding)
        └── cfsolve_full.a (Rust static library)
              └── cfsolve::Browser::solve()
                    ├── HTTP/2 via wreq + boringssl (btls-sys)
                    ├── Deobfuscation (oxc AST)
                    ├── VM execution (challenge bytecode)
                    ├── Payload encoding (RSA + XTEA + base64)
                    └── Cookie management
```

The Go side passes a URL and fingerprint path to the Rust FFI. cfsolve
handles all HTTP requests, TLS fingerprinting, deobfuscation, VM
execution, and payload encoding internally using its own tokio runtime.
Go receives the result (Turnstile token or cf_clearance cookie) as a
JSON string.

## Updating cfsolve

When Cloudflare ships a new build:

1. Dispatch the **Cfsolve Full** workflow on `main` with the new cfsolve
   commit (or `HEAD` for latest).
2. Download the artifact for your target.
3. Place `libcfsolve_full.a` and `cfsolve_full.h` in `cfsolve-vm-full/`.
4. Rebuild turnpass.

The Go code doesn't need to change — the FFI boundary is stable.
