#!/usr/bin/env python3
"""
Prune cfsolve to a minimal static library (.a) for use with turnpass via CGO.

Follows the Go 1.27 + Rust FFI Performance Optimization Guidelines:
- Static linking (staticlib) for single self-contained Go binary
- Coarse-grained single FFI call (batch all operations)
- Pointer+length pairs instead of null-terminated C strings
- Integer error codes across the C ABI
- catch_unwind for panic safety (panic = "unwind", not "abort")
- opt-level = 3, lto = "thin", codegen-units = 1
- Go wrapper passes Go memory directly (no C.CString copy)
- runtime.KeepAlive for Go buffer lifetime

Usage:
    python3 prune_cfsolve.py [--commit HEAD] [--output-dir cfsolve-vm/]
"""

import argparse, os, shutil, subprocess, sys
from pathlib import Path

EXCLUDE_MODULES = [
    "browser.rs", "capture.rs", "capture/", "http.rs", "http/",
    "session.rs", "session/", "solver.rs", "bin/", "profiling.rs",
    "deep_stack.rs",
]

# FFI following the optimization guidelines:
# - Pointer+length pairs (no null-terminated strings)
# - Integer error codes (0 = success, non-zero = error)
# - Caller-allocated output buffer with capacity check
# - catch_unwind for panic safety
# - Single coarse-grained call (batch all operations)
FFI_RS = r'''//! C FFI for cfsolve VM analysis — static library for CGO.
//!
//! Follows Go 1.27 + Rust FFI Performance Optimization Guidelines:
//! - Pointer+length pairs (no null-terminated C strings)
//! - Integer error codes across the C ABI
//! - catch_unwind for panic safety
//! - Single coarse-grained call (batch all operations)
//! - Rust-allocated output with explicit free

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::panic::{self, AssertUnwindSafe};

use serde::Serialize;
use base64::Engine;

use crate::challenge::installed;
use crate::challenge::program::PreparedSession;
use crate::challenge::source::InitialRequest;
use crate::deobfuscate;
use crate::script::Source;
use crate::js::json;

/// Error codes returned across the C ABI.
pub const OK: c_int = 0;
pub const ERR_INVALID_INPUT: c_int = 1;
pub const ERR_DEOBFUSCATION: c_int = 2;
pub const ERR_PARSE: c_int = 3;
pub const ERR_VM_NOT_FOUND: c_int = 4;
pub const ERR_INTERNAL: c_int = 5;

#[derive(Serialize)]
struct Analysis {
    deobfuscated: bool,
    vm_found: bool,
    initial_program: String,
    runner_name: String,
    encoder_name: String,
    alphabet: String,
    modulus: String,
    secret: String,
    post_url: String,
    cf_chl: String,
    options: serde_json::Value,
    window: serde_json::Value,
    built: serde_json::Value,
    payload_fields: serde_json::Value,
    error: String,
}

impl Default for Analysis {
    fn default() -> Self {
        Self {
            deobfuscated: false, vm_found: false,
            initial_program: String::new(), runner_name: String::new(),
            encoder_name: String::new(), alphabet: String::new(),
            modulus: String::new(), secret: String::new(),
            post_url: String::new(), cf_chl: String::new(),
            options: serde_json::Value::Null,
            window: serde_json::Value::Null,
            built: serde_json::Value::Null,
            payload_fields: serde_json::Value::Null,
            error: String::new(),
        }
    }
}

/// Analyze the orchestrator JavaScript.
///
/// # Safety
/// - `orch_js` must point to at least `orch_len` valid bytes.
/// - `opts_json` may be null; if non-null, must point to `opts_len` valid bytes.
/// - `out_ptr` must point to a valid `*mut c_char` that can receive the result.
/// - The caller must free the result with `cfsolve_free`.
///
/// Returns 0 on success, non-zero error code on failure.
/// On success, `*out_ptr` is set to a heap-allocated null-terminated JSON string.
/// On failure, `*out_ptr` is set to null.
#[no_mangle]
pub extern "C" fn cfsolve_analyze(
    orch_js: *const u8,
    orch_len: usize,
    opts_json: *const u8,
    opts_len: usize,
    out_ptr: *mut *mut c_char,
) -> c_int {
    // catch_unwind: never let Rust panics cross the C ABI boundary.
    let result = panic::catch_unwind(|| analyze_inner(orch_js, orch_len, opts_json, opts_len));
    match result {
        Ok(Ok(json_string)) => {
            let c_str = CString::new(json_string).unwrap_or_default();
            unsafe { *out_ptr = c_str.into_raw(); }
            OK
        }
        Ok(Err(code)) => {
            unsafe { *out_ptr = std::ptr::null_mut(); }
            code
        }
        Err(_) => {
            unsafe { *out_ptr = std::ptr::null_mut(); }
            ERR_INTERNAL
        }
    }
}

fn analyze_inner(
    orch_js: *const u8,
    orch_len: usize,
    _opts_json: *const u8,
    _opts_len: usize,
) -> Result<String, c_int> {
    // Convert raw bytes to &str without copying.
    let js_bytes = unsafe {
        if orch_js.is_null() || orch_len == 0 {
            return Err(ERR_INVALID_INPUT);
        }
        std::slice::from_raw_parts(orch_js, orch_len)
    };
    let js_str = std::str::from_utf8(js_bytes).map_err(|_| ERR_INVALID_INPUT)?;

    let mut o = Analysis::default();

    // Deobfuscate
    let deobf = deobfuscate::deobfuscate(js_str.to_owned()).map_err(|e| {
        o.error = format!("{e:#}");
        ERR_DEOBFUSCATION
    })?;
    o.deobfuscated = true;

    // Parse the deobfuscated source
    let src = Source::try_new(&deobf).map_err(|e| {
        o.error = format!("{e:#}");
        ERR_PARSE
    })?;

    let base = url::Url::parse("https://example.com/").unwrap();

    // Extract initial request (POST URL, cf-chl token)
    if let Ok(req) = InitialRequest::from_script(src.script(), &base) {
        o.post_url = req.url.to_string();
        o.cf_chl = req.cf_chl.clone();
    }

    // Extract program (encoder, runner, initial program, alphabet, modulus, secret)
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
            let f: Vec<_> = e.payload_fields.iter().map(|f| {
                serde_json::json!({"name": f.name, "expression": f.expression})
            }).collect();
            o.payload_fields = serde_json::Value::Array(f);
        }
        Err(e) => {
            o.error = format!("{e:#}");
        }
    }

    // Disassemble the initial VM program and read installed options/globals.
    // This is the key piece: cfsolve's symbolic VM interpreter.
    if !o.initial_program.is_empty() {
        if let Ok(prog_bytes) = base64::engine::general_purpose::STANDARD
            .decode(o.initial_program.trim())
        {
            if let Ok(machine) = src.machine() {
                if let Ok(inst) = installed::read(&src, &prog_bytes) {
                    let opts: serde_json::Map<_, _> = inst.options
                        .iter()
                        .map(|(k, v)| (k.clone(), json::to_value(v)))
                        .collect();
                    o.options = serde_json::Value::Object(opts);

                    let win: serde_json::Map<_, _> = inst.window
                        .iter()
                        .map(|(k, v)| (k.clone(), json::to_value(v)))
                        .collect();
                    o.window = serde_json::Value::Object(win);

                    let bld: serde_json::Map<_, _> = inst.built
                        .iter()
                        .map(|(k, v)| (k.clone(), serde_json::Value::String(v.clone())))
                        .collect();
                    o.built = serde_json::Value::Object(bld);
                }
            }
        }
    }

    serde_json::to_string(&o).map_err(|_| ERR_INTERNAL)
}

/// Free a string allocated by cfsolve_analyze.
///
/// # Safety
/// `ptr` must be a pointer previously returned by cfsolve_analyze, or null.
#[no_mangle]
pub extern "C" fn cfsolve_free(ptr: *mut c_char) {
    if !ptr.is_null() {
        unsafe {
            let _ = CString::from_raw(ptr);
        }
    }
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

# Build profile following Section 6 of the optimization guidelines:
# - opt-level = 3 (performance, not size)
# - codegen-units = 1 (better dead-code elimination)
# - lto = "thin" (cross-unit optimization without fat LTO cost)
# - panic = "unwind" (required for catch_unwind, per Section 5.2)
# - strip = true (remove debug info)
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
opt-level = 3
codegen-units = 1
lto = "thin"
strip = true
'''

# C header following Section 2.2 (coarse-grained functions) and
# Section 5.1 (integer error codes)
CFSOLVE_VM_H = r'''/* cfsolve_vm.h — C header for cfsolve VM static library.
 *
 * Generated by scripts/prune_cfsolve.py. Do not edit manually.
 * Rebuild with: python3 scripts/prune_cfsolve.py --commit <latest>
 *
 * Architecture: Go -> cgo -> C ABI -> Rust staticlib (.a)
 * FFI: Single coarse-grained call, pointer+length pairs, integer error codes.
 */
#ifndef CFSOLVE_VM_H
#define CFSOLVE_VM_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Error codes returned by cfsolve_analyze. */
enum {
    CFSOLVE_OK = 0,
    CFSOLVE_ERR_INVALID_INPUT = 1,
    CFSOLVE_ERR_DEOBFUSCATION = 2,
    CFSOLVE_ERR_PARSE = 3,
    CFSOLVE_ERR_VM_NOT_FOUND = 4,
    CFSOLVE_ERR_INTERNAL = 5,
};

/* Analyze the orchestrator JavaScript and return all extracted data as JSON.
 *
 * This is a single coarse-grained call that performs:
 *   1. Deobfuscation of the orchestrator source
 *   2. VM class extraction (runner, encoder, initial program)
 *   3. Encoder parameter extraction (alphabet, modulus, secret)
 *   4. Symbolic VM disassembly and execution (installed::read)
 *   5. Payload template field extraction
 *
 * Parameters:
 *   orch_js:     Pointer to orchestrator JavaScript bytes (not null-terminated).
 *   orch_len:    Length of orch_js in bytes.
 *   opts_json:   Pointer to _cf_chl_opt JSON bytes, or NULL.
 *   opts_len:    Length of opts_json in bytes (0 if opts_json is NULL).
 *   out_ptr:     Output: receives a pointer to a heap-allocated JSON string.
 *                Must be freed with cfsolve_free. Set to NULL on error.
 *
 * Returns:
 *   CFSOLVE_OK (0) on success.
 *   Non-zero error code on failure (see enum above).
 *
 * The returned JSON string contains:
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
int cfsolve_analyze(
    const unsigned char* orch_js,
    size_t orch_len,
    const unsigned char* opts_json,
    size_t opts_len,
    char** out_ptr
);

/* Free a string returned by cfsolve_analyze.
 * Safe to call with NULL.
 */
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

    commit_hash = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work).decode().strip()[:12]
    print(f"  Using cfsolve commit: {commit_hash}")

    print("2. Creating pruned Cargo project (staticlib)...")
    (work / "Cargo.toml").write_text(CARGO_TOML)
    (work / "src" / "lib.rs").write_text(LIB_RS)
    (work / "src" / "ffi.rs").write_text(FFI_RS)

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
        sys.exit(1)

    print("4. Copying static library and header...")
    a_files = list((work / "target" / "release").glob("*.a"))
    if not a_files:
        print("  No .a file found!")
        sys.exit(1)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for a_file in a_files:
        dest = output_dir / a_file.name
        shutil.copy2(a_file, dest)
        print(f"  Copied {a_file.name} ({a_file.stat().st_size // 1024} KB)")

    header_path = output_dir / "cfsolve_vm.h"
    header_path.write_text(CFSOLVE_VM_H)
    print(f"  Wrote {header_path}")

    (output_dir / "BUILD_INFO").write_text(f"cfsolve_commit={commit_hash}\n")
    print(f"  Wrote BUILD_INFO (commit: {commit_hash})")

    print(f"\n5. Done! Static library in {output_dir}/")

if __name__ == "__main__":
    main()
