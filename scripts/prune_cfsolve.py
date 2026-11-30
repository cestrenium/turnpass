#!/usr/bin/env python3
"""
Prune cfsolve to a minimal shared library (.so) for use with turnpass via CGO.

This script:
1. Clones cfsolve at a specific commit
2. Creates a minimal Cargo project that includes only the VM, deobfuscation,
   challenge, and js modules (no HTTP/TLS/cookies)
3. Adds a C FFI wrapper (ffi.rs)
4. Builds as a cdylib (.so)
5. Copies the .so to the turnpass project

Usage:
    python3 prune_cfsolve.py [--commit HEAD] [--output libcfsolve_vm.so]
"""

import argparse, os, shutil, subprocess, sys
from pathlib import Path

VM_MODULES = [
    "vm/", "challenge/", "deobfuscate.rs", "deobfuscate/",
    "js/", "script.rs", "engine.rs", "candidates.rs",
    "error.rs", "listing/", "performance_clock.rs",
    "random_id.rs", "resource_timing.rs", "fingerprint.rs",
    "embedding_page/", "stage2/",
]

EXCLUDE_MODULES = [
    "browser.rs", "capture.rs", "capture/", "http.rs", "http/",
    "session.rs", "session/", "solver.rs", "bin/", "profiling.rs",
    "deep_stack.rs",
]

FFI_RS = r'''//! C FFI for cfsolve VM analysis.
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

LIB_RS = r'''//! Pruned cfsolve VM library for turnpass.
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

def run(cmd, cwd=None, env=None):
    print(f"  $ {' '.join(cmd) if isinstance(cmd, list) else cmd}")
    r = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, shell=isinstance(cmd, str))
    if r.returncode != 0:
        print(f"  FAILED: {r.stderr[-500:] if r.stderr else 'no stderr'}")
        return False
    return True

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--commit", default="HEAD")
    parser.add_argument("--output", default="libcfsolve_vm.so")
    args = parser.parse_args()

    work = Path("/tmp/cfsolve-pruned")
    if work.exists(): shutil.rmtree(work)

    print("1. Cloning cfsolve...")
    if not run(["git", "clone", "--depth", "1", "https://github.com/chris124567/cfsolve", str(work)]):
        sys.exit(1)

    print("2. Creating pruned Cargo project...")
    (work / "Cargo.toml").write_text('''[package]
name = "cfsolve-vm"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["cdylib"]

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
''')

    (work / "src" / "lib.rs").write_text(LIB_RS)
    (work / "src" / "ffi.rs").write_text(FFI_RS)

    for mod_name in EXCLUDE_MODULES:
        p = work / "src" / mod_name
        if p.exists():
            if p.is_dir(): shutil.rmtree(p)
            else: p.unlink()

    print("3. Building .so...")
    cargo_env = os.environ.copy()
    cargo_env["PATH"] = os.path.expanduser("~/.cargo/bin:") + cargo_env.get("PATH", "")

    result = subprocess.run(
        ["cargo", "build", "--release", "--lib"],
        cwd=work, env=cargo_env, capture_output=True, text=True
    )

    if result.returncode != 0:
        print(f"  Build failed:\n{result.stderr[-2000:]}")
        print("\n  Note: The pruned crate may need dependency adjustments.")
        sys.exit(1)

    print("4. Copying .so...")
    so_path = work / "target" / "release" / "libcfsolve_vm.so"
    if not so_path.exists():
        so_files = list((work / "target" / "release").glob("*.so"))
        if so_files: so_path = so_files[0]
        else:
            print("  No .so file found!")
            sys.exit(1)

    output = Path(args.output)
    shutil.copy2(so_path, output)
    print(f"  Copied to {output}")
    print("\n5. Done! Use with CGO in Go:")

if __name__ == "__main__":
    main()
