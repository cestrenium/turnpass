# cfsolve-vm — Static library for turnpass CGO integration

This directory contains the static library and header file built from
[cfsolve](https://github.com/chris124567/cfsolve) by the pruning script.

## Building

```bash
# Install Rust if needed:
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y
source ~/.cargo/env

# Install cmake if needed:
pip install cmake

# Build the static library:
python3 ../scripts/prune_cfsolve.py --commit HEAD

# Or with a specific cfsolve commit:
python3 ../scripts/prune_cfsolve.py --commit 3d2f67e
```

This produces:
- `libcfsolve_vm.a` — the static library
- `cfsolve_vm.h` — the C header
- `BUILD_INFO` — the cfsolve commit used

## Using with turnpass

Build turnpass with the `cfsolve` build tag to enable CGO integration:

```bash
CGO_ENABLED=1 go build -tags cfsolve -o turnpass ./cmd/turnpass
```

Without the tag, turnpass uses the goja-based VM execution fallback.

## How it works

The pruning script:

1. **Clones cfsolve** at the specified commit
2. **Removes HTTP/TLS modules** (browser.rs, session/, http/, solver.rs, capture/)
3. **Adds a C FFI wrapper** (ffi.rs) with `extern "C"` functions
4. **Builds as `staticlib`** (`.a`) with size-optimized settings:
   - `opt-level = "z"` (optimize for size)
   - `codegen-units = 1` (better dead-code elimination)
   - `panic = "abort"` (smaller binary, no unwinding)
   - `strip = true` (remove debug info)
   - `lto = true` (link-time optimization)
5. **Copies** the `.a`, `.h`, and `BUILD_INFO` to this directory

## Updating on new Cloudflare builds

When Cloudflare ships a new build and cfsolve publishes a fix:

```bash
python3 ../scripts/prune_cfsolve.py --commit <latest-cfsolve-commit>
```

This re-clones, re-prunes, re-builds, and re-copies — all automatically.
