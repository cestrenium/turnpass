#!/usr/bin/env python3
"""
Prune cfsolve to a minimal static library (.a) for use with turnpass via CGO.

Static linking produces a single self-contained Go binary — no runtime .so
dependency, no LD_LIBRARY_PATH issues, better for cross-compilation and
deployment.

This script:
1. Clones cfsolve at a specific commit
2. Creates a minimal Cargo project that includes only the VM, deobfuscation,
   challenge, and js modules (no HTTP/TLS/cookies)
3. Adds a C FFI wrapper (ffi.rs) and a C header (cfsolve_vm.h)
4. Builds as a staticlib (.a)
5. Copies the .a and .h to the turnpass project

Usage:
    python3 prune_cfsolve.py [--commit HEAD] [--output-dir cfsolve-vm/]

Optimization: The script uses panic=abort to reduce binary size, opt-level=z
for size-optimized builds, and strips debug info. It also uses codegen-units=1
for better dead-code elimination.
"""

import argparse, os, shutil, subprocess, sys
from pathlib import Path

EXCLUDE_MODULES = [
    "browser.rs", "capture.rs", "capture/", "http.rs", "http/",
    "session.rs", "session/", "solver.rs", "bin/", "profiling.rs",
    "deep_stack.rs",
]

FFI_RS = r'''//! C FFI for cfsolve VM analysis — static library for CGO.
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use serde::Serialize;
use base64::Engine;
use crate::challenge::installed;
use crate::challenge::program::PreparedSession;
use crate::challenge::source::InitialRequest;
use crate::deobfuscate;
use crate::script::Source;
use crate::js::json;

fn to_c(s: &str) -> *mut c_char { CString::new(s).unwrap_or_default().into_raw() }

#[no_mangle] pub extern "C" fn cfsolve_free(ptr: *mut c_char) {
    if !ptr.is_null() { unsafe { let _ = CString::from_raw(ptr); } }
}

#[derive(Serialize)]
struct Analysis {
    deobfuscated: bool, vm_found: bool,
    initial_program: String, runner_name: String,
    encoder_name: String, alphabet: String,
    modulus: String, secret: String,
    post_url: String, cf_chl: String,
    options: serde_json::Value, window: serde_json::Value,
    built: serde_json::Value, payload_fields: serde_json::Value,
    error: String,
}

#[no_mangle]
pub extern "C" fn cfsolve_analyze(orch: *const c_char, _opts: *const c_char) -> *mut c_char {
    let r = analyze(orch, _opts);
    to_c(&serde_json::to_string(&r).unwrap_or_default())
}

fn analyze(orch: *const c_char, _opts: *const c_char) -> Analysis {
    let mut o = Analysis {
        deobfuscated: false, vm_found: false,
        initial_program: String::new(), runner_name: String::new(),
        encoder_name: String::new(), alphabet: String::new(),
        modulus: String::new(), secret: String::new(),
        post_url: String::new(), cf_chl: String::new(),
        options: serde_json::Value::Null, window: serde_json::Value::Null,
        built: serde_json::Value::Null, payload_fields: serde_json::Value::Null,
        error: String::new(),
    };
    let js = unsafe { match CStr::from_ptr(orch).to_str() { Ok(s) => s, Err(e) => { o.error = format!("{e}"); return o; } } };
    let deobf = match deobfuscate::deobfuscate(js.to_owned()) {
        Ok(d) => { o.deobfuscated = true; d.text }
        Err(e) => { o.error = format!("{e:#}"); return o; }
    };
    let src = match Source::try_new(&deobf) {
        Ok(s) => s, Err(e) => { o.error = format!("{e:#}"); return o; }
    };
    let base = url::Url::parse("https://example.com/").unwrap();
    if let Ok(req) = InitialRequest::from_script(src.script(), &base) {
        o.post_url = req.url.to_string();
        o.cf_chl = req.cf_chl.clone();
    }
    match PreparedSession::try_new(&src, &base) {
        Ok(p) => {
            o.vm_found = true;
            let e = p.program().encoder_json();
            o.initial_program = e.initial_program.clone();
            o.runner_name = e.runner_name.clone();
            o.encoder_name = e.encoder.clone();
            o.alphabet = e.alphabet.to_string();
            o.modulus = e.modulus.clone();
            o.secret = e.key_secret.clone();
            let f: Vec<_> = e.payload_fields.iter().map(|f| serde_json::json!({"name":f.name,"expression":f.expression})).collect();
            o.payload_fields = serde_json::Value::Array(f);
        }
        Err(e) => { o.error = format!("{e:#}"); }
    }
    if !o.initial_program.is_empty() {
        if let Ok(b) = base64::engine::general_purpose::STANDARD.decode(o.initial_program.trim()) {
            if let Ok(m) = src.machine() {
                if let Ok(inst) = installed::read(&src, &b) {
                    let opts: serde_json::Map<_,_> = inst.options.iter().map(|(k,v)|(k.clone(),json::to_value(v))).collect();
                    o.options = serde_json::Value::Object(opts);
                    let win: serde_json::Map<_,_> = inst.window.iter().map(|(k,v)|(k.clone(),json::to_value(v))).collect();
                    o.window = serde_json::Value::Object(win);
                    let bld: serde_json::Map<_,_> = inst.built.iter().map(|(k,v)|(k.clone(),serde_json::Value::String(v.clone()))).collect();
                    o.built = serde_json::Value::Object(bld);
                }
            }
        }
    }
    o
}
'''

LIB_RS = r'''//! Pruned cfsolve VM library for turnpass (static, CGO).
#![allow(dead_code, unreachable_pub, unused_imports)]
pub mod vm;
pub mod challenge;
pub mod deobfuscate;
pub mod js;
pub mod script;
pub mod engine;
pub mod candidates;
pub mod error;
pub mod listing;
pub mod performance_clock;
pub mod random_id;
pub mod resource_timing;
pub mod fingerprint;
pub mod embedding_page;
pub mod stage2;
pub mod ffi;
'''

CARGO_TOML = '''[package]
name = "cfsolve-vm"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["staticlib"]
name = "cfsolve_vm"

[dependencies]
anyhow = "1.0"
base64 = "0.22"
num-bigint = "0.4"
serde = { version = "1", features = ["derive"] }
serde_json = "1"
oxc = { version = "9", features = ["semantic"] }
url = "2"
flate2 = "1"
getrandom = "0.4"
indexmap = { version = "2", features = ["serde"] }
rustc-hash = "2"
self_cell = "0.10"
chrono = "0.4"

[profile.release]
opt-level = "z"
codegen-units = 1
panic = "abort"
strip = true
lto = true
'''

CFSOLVE_VM_H = r'''/* cfsolve_vm.h — C header for cfsolve VM static library */
#ifndef CFSOLVE_VM_H
#define CFSOLVE_VM_H

#ifdef __cplusplus
extern "C" {
#endif

/* Analyze the orchestrator JavaScript and return all extracted data as JSON.
 *
 * orchestrator_js: null-terminated C string of the raw orchestrator source.
 * cf_chl_opt_json: null-terminated C string of JSON object of _cf_chl_opt values.
 *                  Can be NULL.
 *
 * Returns: null-terminated JSON string (must be freed with cfsolve_free).
 *          Returns NULL on allocation failure.
 *
 * The returned JSON contains:
 *   - deobfuscated: bool
 *   - vm_found: bool
 *   - initial_program: base64 string
 *   - runner_name, encoder_name: string
 *   - alphabet: 64-char string
 *   - modulus: hex string
 *   - secret: 16-byte string
 *   - post_url, cf_chl: string
 *   - options: JSON object (VM-installed _cf_chl_opt properties)
 *   - window: JSON object (VM-installed window globals)
 *   - built: JSON object (VM-built function globals)
 *   - payload_fields: JSON array of {name, expression}
 *   - error: string (empty on success)
 */
char* cfsolve_analyze(const char* orchestrator_js, const char* cf_chl_opt_json);

/* Free a string returned by cfsolve_analyze. */
void cfsolve_free(char* ptr);

#ifdef __cplusplus
}
#endif

#endif /* CFSOLVE_VM_H */
'''

def run(cmd, cwd=None, env=None):
    print(f"  $ {' '.join(cmd) if isinstance(cmd, list) else cmd}")
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, shell=isinstance(cmd, str))
    if r.returncode != 0:
        print(f"  FAILED: {r.stderr[-500:] if r.stderr else 'no stderr'}")
        return False
    return True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--commit", default="HEAD", help="cfsolve commit/tag to use")
    parser.add_argument("--output-dir", default="cfsolve-vm", help="output directory for .a and .h")
    args = parser.parse_args()

    work = Path("/tmp/cfsolve-pruned")
    if work.exists():
        shutil.rmtree(work)

    print("1. Cloning cfsolve...")
    if not run(["git", "clone", "--depth", "1", "https://github.com/chris124567/cfsolve", str(work)]):
        sys.exit(1)

    if args.commit != "HEAD":
        run(["git", "fetch", "--depth", "1", "origin", args.commit], cwd=work)
        run(["git", "checkout", args.commit], cwd=work)

    # Get the actual commit hash
    commit_hash = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work).decode().strip()[:12]
    print(f"  Using cfsolve commit: {commit_hash}")

    print("2. Creating pruned Cargo project (staticlib)...")
    (work / "Cargo.toml").write_text(CARGO_TOML)
    (work / "src" / "lib.rs").write_text(LIB_RS)
    (work / "src" / "ffi.rs").write_text(FFI_RS)

    # Remove excluded modules
    for mod_name in EXCLUDE_MODULES:
        p = work / "src" / mod_name
        if p.exists():
            if p.is_dir():
                shutil.rmtree(p)
            else:
                p.unlink()

    print("3. Building static library (.a)...")
    cargo_env = os.environ.copy()
    cargo_env["PATH"] = os.path.expanduser("~/.cargo/bin:") + cargo_env.get("PATH", "")

    result = subprocess.run(
        ["cargo", "build", "--release", "--lib"],
        cwd=work, env=cargo_env, capture_output=True, text=True
    )

    if result.returncode != 0:
        print(f"  Build failed:\n{result.stderr[-3000:]}")
        print("\n  Note: The pruned crate may need dependency adjustments.")
        print("  The VM modules have internal cross-references that need resolution.")
        sys.exit(1)

    print("4. Copying static library and header...")
    # Find the .a file
    a_files = list((work / "target" / "release").glob("*.a"))
    if not a_files:
        print("  No .a file found!")
        sys.exit(1)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    # Copy the .a file
    for a_file in a_files:
        dest = output_dir / a_file.name
        shutil.copy2(a_file, dest)
        print(f"  Copied {a_file.name} ({a_file.stat().st_size // 1024} KB)")

    # Write the C header
    header_path = output_dir / "cfsolve_vm.h"
    header_path.write_text(CFSOLVE_VM_H)
    print(f"  Wrote {header_path}")

    # Write a build info file with the commit hash
    (output_dir / "BUILD_INFO").write_text(f"cfsolve_commit={commit_hash}\n")
    print(f"  Wrote BUILD_INFO (commit: {commit_hash})")

    print(f"\n5. Done! Static library in {output_dir}/")
    print("\n  Use with CGO in Go:")
    print('    // #cgo CFLAGS: -I${SRCDIR}/cfsolve-vm')
    print('    // #cgo LDFLAGS: -L${SRCDIR}/cfsolve-vm -lcfsolve_vm -lm')
    print('    // #include "cfsolve_vm.h"')
    print('    import "C"')
    print("\n  Build with CGO_ENABLED=1 (default for native builds).")
    print("  The static library is linked into the Go binary — no .so needed.")

if __name__ == "__main__":
    main()
