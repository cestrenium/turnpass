#!/usr/bin/env python3
"""
Prune cfsolve to a minimal static library (.a) for use with turnpass via CGO.

Follows the Go 1.27 + Rust FFI Performance Optimization Guidelines.
Strips all HTTP/TLS/cookie dependencies (wreq, btls-sys) by replacing
modules that depend on them with stubs.

Usage:
    python3 prune_cfsolve.py [--commit HEAD] [--target <triple>] [--output-dir cfsolve-vm/]

--target examples:
    x86_64-unknown-linux-gnu       (native on amd64 runners)
    aarch64-unknown-linux-gnu      (cross-compile for arm64; requires
                                    gcc-aarch64-linux-gnu and the
                                    CARGO_TARGET_<triple>_LINKER env var)
"""

import argparse, os, shutil, subprocess, sys
from pathlib import Path

# Modules to completely remove
REMOVE_MODULES = [
    "browser.rs", "capture.rs", "capture/", "http.rs", "http/",
    "session.rs", "session/", "solver.rs", "bin/", "deep_stack.rs",
]

# Modules to replace with stubs (they depend on wreq/session/http)
STUB_MODULES = {
    "error.rs": '''//! Stub error type for pruned build (no wreq/session dependencies).
use std::fmt;
#[derive(Debug)]
pub enum Error { Unsupported(anyhow::Error) }
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self { Self::Unsupported(e) => fmt::Display::fmt(e, f) }
    }
}
impl std::error::Error for Error {}
#[derive(Debug)]
pub struct Refused { pub stage: u8, pub message: String }
impl fmt::Display for Refused {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { f.write_str(&self.message) }
}
impl std::error::Error for Refused {}
''',
    "fingerprint.rs": '''//! Stub fingerprint module for pruned build.
pub struct Fingerprint;
''',
}

FFI_RS = r'''//! C FFI for cfsolve VM analysis — static library for CGO.
use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::panic::{self};
use serde::Serialize;
use base64::Engine;
use crate::challenge::installed;
use crate::challenge::program::PreparedSession;
use crate::challenge::source::InitialRequest;
use crate::deobfuscate;
use crate::script::Source;
use crate::js::json;

pub const OK: c_int = 0;
pub const ERR_INVALID_INPUT: c_int = 1;
pub const ERR_DEOBFUSCATION: c_int = 2;
pub const ERR_PARSE: c_int = 3;
pub const ERR_VM_NOT_FOUND: c_int = 4;
pub const ERR_INTERNAL: c_int = 5;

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

impl Default for Analysis {
    fn default() -> Self {
        Self {
            deobfuscated: false, vm_found: false,
            initial_program: String::new(), runner_name: String::new(),
            encoder_name: String::new(), alphabet: String::new(),
            modulus: String::new(), secret: String::new(),
            post_url: String::new(), cf_chl: String::new(),
            options: serde_json::Value::Null, window: serde_json::Value::Null,
            built: serde_json::Value::Null, payload_fields: serde_json::Value::Null,
            error: String::new(),
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_analyze(
    orch_js: *const c_char,
    page_url: *const c_char,
    initial_program: *const c_char,
    error_code: *mut c_int,
) -> *const c_char {
    let result = panic::catch_unwind(|| analyze_inner(orch_js, page_url, initial_program));
    match result {
        Ok(Ok(json_string)) => {
            let c_str = CString::new(json_string).unwrap_or_default();
            unsafe { *error_code = OK; }
            c_str.into_raw()
        }
        Ok(Err(code)) => {
            unsafe { *error_code = code; }
            std::ptr::null_mut()
        }
        Err(_) => {
            unsafe { *error_code = ERR_INTERNAL; }
            std::ptr::null_mut()
        }
    }
}

fn analyze_inner(orch_js: *const c_char, page_url: *const c_char, initial_program: *const c_char) -> Result<String, c_int> {
    let js = unsafe {
        if orch_js.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(orch_js).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let url_str = unsafe {
        if page_url.is_null() { "https://example.com/".to_string() }
        else { std::ffi::CStr::from_ptr(page_url).to_str().unwrap_or("https://example.com/").to_string() }
    };
    let mut o = Analysis::default();
    let base = url::Url::parse(&url_str).unwrap_or_else(|_| url::Url::parse("https://example.com/").unwrap());

    // Run full deobfuscation.
    let deobf = match deobfuscate::deobfuscate(js.to_owned()) {
        Ok(d) => d,
        Err(e) => {
            o.error = format!("deobfuscate: {e:#}");
            return serde_json::to_string(&o).map_err(|_| ERR_INTERNAL);
        }
    };
    o.deobfuscated = true;
    let deobf_text = &deobf.text;
    let cf_chl_found = deobf_text.contains("cf-chl");
    if !cf_chl_found {
        o.error = format!("cf-chl not in deobfuscated text (len={}, unconverged={:?})",
            deobf_text.len(), deobf.unconverged);
    }
    let src = match Source::try_new(deobf_text) {
        Ok(s) => s,
        Err(e) => {
            o.error = format!("Source::try_new: {e:#}");
            return serde_json::to_string(&o).map_err(|_| ERR_INTERNAL);
        }
    };

    // Skip InitialRequest and PreparedSession — they use static_value which
    // can't evaluate lazy-init patterns (Vo||(Vo=`cf-chl`)) that remain
    // in the deobfuscated text when the memoized_strings pass doesn't converge.
    //
    // Instead, directly use the machine + installed::read with the initial
    // program that the Go side already extracted.
    let init_prog_str = unsafe {
        if initial_program.is_null() { String::new() }
        else { std::ffi::CStr::from_ptr(initial_program).to_str().unwrap_or("").to_string() }
    };

    if let Ok(machine) = src.machine() {
        o.vm_found = true;

        // If we have the initial program, disassemble and read installed options
        if !init_prog_str.is_empty() {
            if let Ok(prog_bytes) = base64::engine::general_purpose::STANDARD
                .decode(init_prog_str.trim())
            {
                if let Ok(inst) = installed::read(&src, &prog_bytes) {
                    o.error = String::new();

                    // Extract installed options
                    let opts: serde_json::Map<_,_> = inst.options.iter()
                        .map(|(k,v)|(k.clone(), serde_json::to_value(v).unwrap_or(serde_json::Value::Null)))
                        .collect();
                    o.options = serde_json::Value::Object(opts);

                    let win: serde_json::Map<_,_> = inst.window.iter()
                        .map(|(k,v)|(k.clone(), serde_json::to_value(v).unwrap_or(serde_json::Value::Null)))
                        .collect();
                    o.window = serde_json::Value::Object(win);

                    let bld: serde_json::Map<_,_> = inst.built.iter()
                        .map(|(k,v)|(k.clone(), serde_json::Value::String(v.clone())))
                        .collect();
                    o.built = serde_json::Value::Object(bld);
                } else {
                    o.error = format!("installed::read failed");
                }
            } else {
                o.error = format!("base64 decode of initial program failed");
            }
        } else {
            o.error = format!("VM machine created, no initial program provided");
        }
    }

    serde_json::to_string(&o).map_err(|_| ERR_INTERNAL)
}

#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_free(ptr: *mut c_char) {
    if !ptr.is_null() { unsafe { let _ = CString::from_raw(ptr); } }
}

/// Encode the first orchestrator payload using cfsolve's full VM pipeline.
///
/// This calls PreparedSession::try_new (which does InitialRequest, encoder
/// extraction, installed::read, codec construction), evaluates the payload
/// template fields, creates a session encoder with a fresh random seed,
/// and returns the encoded payload string.
///
/// Returns the encoded payload as a C string (caller must cfsolve_free),
/// or null on error (error_code is set).
#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_encode(
    orch_js: *const c_char,
    page_url: *const c_char,
    error_code: *mut c_int,
) -> *const c_char {
    let result = panic::catch_unwind(|| encode_inner(orch_js, page_url));
    match result {
        Ok(Ok(encoded)) => {
            let c_str = CString::new(encoded).unwrap_or_default();
            unsafe { *error_code = OK; }
            c_str.into_raw()
        }
        Ok(Err(code)) => {
            unsafe { *error_code = code; }
            std::ptr::null_mut()
        }
        Err(_) => {
            unsafe { *error_code = ERR_INTERNAL; }
            std::ptr::null_mut()
        }
    }
}

/// Encode a payload JSON using cfsolve's codec with externally-provided parameters.
///
/// This bypasses PreparedSession entirely — the caller provides the alphabet,
/// modulus (hex), secret (hex), and the raw orchestrator JS. The function
/// deobfuscates the JS, extracts ScriptState, builds the payload template,
/// adds send-time fields, creates a Codec, and encodes the payload.
///
/// This is used when PreparedSession fails (deobfuscation doesn't converge
/// enough for InitialRequest) but the Go side has already extracted the
/// encoding parameters.
#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_encode_with_params(
    alphabet: *const c_char,
    modulus_hex: *const c_char,
    secret_hex: *const c_char,
    orch_js: *const c_char,
    page_url: *const c_char,
    error_code: *mut c_int,
) -> *const c_char {
    let result = panic::catch_unwind(|| encode_with_params_inner(alphabet, modulus_hex, secret_hex, orch_js, page_url));
    match result {
        Ok(Ok(encoded)) => {
            let c_str = CString::new(encoded).unwrap_or_default();
            unsafe { *error_code = OK; }
            c_str.into_raw()
        }
        Ok(Err(code)) => {
            unsafe { *error_code = code; }
            std::ptr::null_mut()
        }
        Err(_) => {
            unsafe { *error_code = ERR_INTERNAL; }
            std::ptr::null_mut()
        }
    }
}

fn encode_with_params_inner(
    alphabet: *const c_char,
    modulus_hex: *const c_char,
    secret_hex: *const c_char,
    orch_js: *const c_char,
    page_url: *const c_char,
) -> Result<String, c_int> {
    let alphabet_str = unsafe {
        if alphabet.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(alphabet).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let modulus_hex_str = unsafe {
        if modulus_hex.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(modulus_hex).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let secret_hex_str = unsafe {
        if secret_hex.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(secret_hex).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let js = unsafe {
        if orch_js.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(orch_js).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let url_str = unsafe {
        if page_url.is_null() { "https://example.com/".to_string() }
        else { std::ffi::CStr::from_ptr(page_url).to_str().unwrap_or("https://example.com/").to_string() }
    };

    // Parse modulus from hex.
    let modulus = num_bigint::BigUint::parse_bytes(modulus_hex_str.as_bytes(), 16)
        .ok_or(ERR_INVALID_INPUT)?;

    // Parse secret from hex (must be 16 bytes = 32 hex chars).
    let secret_bytes = hex_decode(secret_hex_str).map_err(|_| ERR_INVALID_INPUT)?;
    if secret_bytes.len() != 16 {
        eprintln!("cfsolve_encode_with_params: secret must be 16 bytes, got {}", secret_bytes.len());
        return Err(ERR_INVALID_INPUT);
    }
    let mut secret = [0u8; 16];
    secret.copy_from_slice(&secret_bytes);

    // Create the codec.
    let codec = crate::challenge::codec::Codec::try_new(alphabet_str, modulus, secret)
        .map_err(|e| {
            eprintln!("cfsolve_encode_with_params: Codec::try_new failed: {e:#}");
            ERR_INTERNAL
        })?;

    // Deobfuscate the orchestrator JS to get the source for payload template extraction.
    let deobf = crate::deobfuscate::deobfuscate(js.to_owned()).map_err(|e| {
        eprintln!("cfsolve_encode_with_params: deobfuscate failed: {e:#}");
        ERR_DEOBFUSCATION
    })?;
    let source = crate::script::Source::try_new(&deobf.text).map_err(|e| {
        eprintln!("cfsolve_encode_with_params: Source::try_new failed: {e:#}");
        ERR_PARSE
    })?;

    // Get the script for state extraction.
    let script = source.script();

    // Extract bootstrap options (static _cf_chl_opt values).
    let options = crate::challenge::source::bootstrap_options(script);

    // Try to get ScriptState (timing, counters, getters).
    let state = crate::challenge::state::ScriptState::from_script(script, &options).ok();

    // Extract payload template fields from the source.
    // We need to find the payload template ObjectExpression and evaluate its fields.
    use oxc::ast_visit::Visit;
    struct TemplateFinder<'s> {
        script: crate::js::Script<'s>,
        options: &'s crate::js::Options,
        fields: Option<Result<Vec<crate::challenge::payload::Field>, anyhow::Error>>,
    }
    impl<'s, 'a> Visit<'a> for TemplateFinder<'s> {
        fn visit_object_expression(&mut self, object: &oxc::ast::ast::ObjectExpression<'a>) {
            if crate::challenge::source::is_payload_template(object, self.options) {
                self.fields = Some(crate::challenge::program::payload_fields(self.script, object, self.options));
            }
            oxc::ast_visit::walk::walk_object_expression(self, object);
        }
    }
    let mut finder = TemplateFinder { script, options: &options, fields: None };
    finder.visit_program(script.program);

    let payload = if let Some(Ok(fields)) = finder.fields {
        // Infer globals from the fields + state.
        let window = if let Some(ref st) = state {
            crate::challenge::payload::infer_globals(&fields, st, &options, &crate::js::Window::new())
        } else {
            crate::js::Window::new()
        };
        // Build the payload from template fields.
        match crate::challenge::payload::build(&fields, &options, &window) {
            Ok(p) => p,
            Err(e) => {
                eprintln!("cfsolve_encode_with_params: payload build failed: {e:#}");
                return Err(ERR_INTERNAL);
            }
        }
    } else {
        eprintln!("cfsolve_encode_with_params: no payload template found, using empty payload");
        crate::js::Payload::new()
    };

    // Add send-time fields if we have state.
    if let Some(ref st) = state {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as i64;
        crate::challenge::payload::append_send_time_at(
            &mut payload.clone(), st, &options, now,
        );
    }

    // Generate a fresh random seed.
    let mut seed = [0u8; 128]; // SEED_LENGTH = 128 bytes (1024 bits)
    getrandom::fill(&mut seed).map_err(|_| ERR_INTERNAL)?;

    // Encode.
    let encoded = codec.encode(&payload, seed);
    Ok(encoded)
}

fn hex_decode(hex: &str) -> Result<Vec<u8>, ()> {
    if hex.len() % 2 != 0 { return Err(()); }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&hex[i..i+2], 16).map_err(|_| ()))
        .collect()
}

fn encode_inner(orch_js: *const c_char, page_url: *const c_char) -> Result<String, c_int> {
    let js = unsafe {
        if orch_js.is_null() { return Err(ERR_INVALID_INPUT); }
        std::ffi::CStr::from_ptr(orch_js).to_str().map_err(|_| ERR_INVALID_INPUT)?
    };
    let url_str = unsafe {
        if page_url.is_null() { "https://example.com/".to_string() }
        else { std::ffi::CStr::from_ptr(page_url).to_str().unwrap_or("https://example.com/").to_string() }
    };

    // Deobfuscate the orchestrator JS using cfsolve's own deobfuscation pipeline.
    // PreparedSession requires deobfuscated input — it expects cf-chl tokens and
    // /fo/ paths to be visible as string literals.
    let deobf = crate::deobfuscate::deobfuscate(js.to_owned()).map_err(|e| {
        eprintln!("cfsolve_encode: deobfuscate failed: {e:#}");
        ERR_DEOBFUSCATION
    })?;
    let deobf_text = &deobf.text;
    // Debug: write to a file since eprintln may be swallowed by Go.
    {
        use std::io::Write;
        if let Ok(mut f) = std::fs::File::create("/tmp/cfsolve_encode_debug.txt") {
            let _ = writeln!(f, "deobfuscated {} -> {} bytes, unconverged={:?}",
                js.len(), deobf_text.len(), deobf.unconverged);
            let lazy_count = deobf_text.matches("||(").count();
            let _ = writeln!(f, "remaining ||( patterns: {}", lazy_count);
            let _ = writeln!(f, "cf-chl in text: {}", deobf_text.contains("cf-chl"));
            // Write the first 2000 chars of deobfuscated text
            let _ = writeln!(f, "--- first 2000 chars ---");
            let _ = f.write_all(&deobf_text.as_bytes()[..deobf_text.len().min(2000)]);
        }
    }

    // Parse the deobfuscated source.
    let source = Source::try_new(deobf_text).map_err(|e| {
        eprintln!("cfsolve_encode: Source::try_new failed: {e:#}");
        ERR_PARSE
    })?;

    // Build the prepared session — this does InitialRequest, encoder extraction,
    // installed::read, codec construction, and payload field extraction.
    let base = url::Url::parse(&url_str)
        .unwrap_or_else(|_| url::Url::parse("https://example.com/").unwrap());
    let prepared = PreparedSession::try_new(&source, &base).map_err(|e| {
        // Debug: write the deobfuscated text on failure.
        use std::io::Write;
        match std::fs::File::create("/tmp/cfsolve_encode_fail.txt") {
            Ok(mut f) => {
                let _ = writeln!(f, "PreparedSession failed: {e:#}");
                let _ = writeln!(f, "deobfuscated {} bytes, unconverged={:?}", deobf_text.len(), deobf.unconverged);
                let lazy = deobf_text.matches("||(").count();
                let _ = writeln!(f, "remaining ||( patterns: {}", lazy);
                let _ = writeln!(f, "cf-chl in text: {}", deobf_text.contains("cf-chl"));
                for (idx, _) in deobf_text.match_indices("cf-chl") {
                    let start = idx.saturating_sub(40);
                    let end = (idx + 40).min(deobf_text.len());
                    let _ = writeln!(f, "  cf-chl at {}: ...{}...", idx, &deobf_text[start..end]);
                }
            }
            Err(fe) => {
                eprintln!("cfsolve_encode: could not create debug file: {fe}");
            }
        }
        eprintln!("cfsolve_encode: PreparedSession failed: {e:#}");
        ERR_DEOBFUSCATION
    })?;

    // Get the script state (timing, counters, getters).
    let state = prepared.state().map_err(|e| {
        eprintln!("cfsolve_encode: state failed: {e:#}");
        ERR_INTERNAL
    })?;

    let program = prepared.into_program();

    // Merge installed options into request options.
    let mut options = program.request.options.clone();
    for (k, v) in program.installed.options.iter() {
        options.insert(k.clone(), v.clone());
    }

    // Infer window globals from payload fields.
    let window = crate::challenge::payload::infer_globals(
        &program.payload_fields, &state, &options, &program.installed.window,
    );

    // Build the plaintext payload by evaluating template fields.
    let plaintext = crate::challenge::payload::build(
        &program.payload_fields, &options, &window,
    ).map_err(|e| {
        eprintln!("cfsolve_encode: payload build failed: {e:#}");
        ERR_INTERNAL
    })?;

    // Create a session encoder with a fresh random seed.
    let encoder = program.session_encoder().map_err(|e| {
        eprintln!("cfsolve_encode: session_encoder failed: {e:#}");
        ERR_INTERNAL
    })?;

    // Encode the payload.
    let encoded = encoder.encode(&plaintext);
    Ok(encoded)
}
'''

LIB_RS = r'''//! Pruned cfsolve VM library for turnpass (static, CGO).
#![allow(dead_code, unreachable_pub, unused_imports, unused_variables, unused_mut)]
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
pub mod profiling;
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
anyhow = "1.0.104"
base64 = "0.22.1"
chrono = "0.4.42"
ego-tree = "0.11.0"
getrandom = "0.4.3"
html5ever = "0.39.0"
indexmap = { version = "2", features = ["serde"] }
iana-time-zone = "0.1.64"
num-bigint = "0.4.6"
oxc = { version = "0.157.0", features = ["ast_visit", "codegen", "semantic"] }
oxc_ecmascript = { version = "0.157.0", features = ["constant_evaluation"] }
regex = "1.12.2"
ryu-js = "1.0.2"
rustc-hash = "2.1.1"
scraper = { version = "0.27.0", features = ["deterministic"] }
serde = { version = "1.0.228", features = ["derive"] }
serde_json = { version = "1.0.151", features = ["float_roundtrip", "preserve_order"] }
self_cell = "1.2.0"
sha2 = "0.10.9"
url = "2.5.8"
percent-encoding = "2.3.2"
cssparser = "0.37"
flate2 = "1.1.10"
brotli = "8.0.4"
zstd = "0.13.3"
libc = "0.2"

[profile.release]
opt-level = 3
codegen-units = 1
lto = "thin"
strip = true
'''

CFSOLVE_VM_H = r'''/* cfsolve_vm.h */
#ifndef CFSOLVE_VM_H
#define CFSOLVE_VM_H
#ifdef __cplusplus
extern "C" {
#endif
#define CFSOLVE_OK              0
#define CFSOLVE_ERR_INVALID_INPUT  1
#define CFSOLVE_ERR_DEOBFUSCATION  2
#define CFSOLVE_ERR_PARSE          3
#define CFSOLVE_ERR_VM_NOT_FOUND   4
#define CFSOLVE_ERR_INTERNAL       5
const char* cfsolve_analyze(const char* orch_js, const char* page_url, const char* initial_program, int* error_code);
const char* cfsolve_encode(const char* orch_js, const char* page_url, int* error_code);
const char* cfsolve_encode_with_params(const char* alphabet, const char* modulus_hex, const char* secret_hex, const char* payload_json, int* error_code);
void cfsolve_free(char* ptr);
#ifdef __cplusplus
}
#endif
#endif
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
    parser.add_argument("--target", default=None,
                        help="Rust target triple (e.g. x86_64-unknown-linux-gnu, "
                             "aarch64-unknown-linux-gnu, aarch64-linux-android). When set, "
                             "cargo builds for that target and the .a is read from "
                             "target/<triple>/release/.")
    parser.add_argument("--ndk-abi", default=None,
                        help="Android ABI for cargo-ndk (e.g. arm64-v8a). When set "
                             "together with --ndk-api, the build is driven through "
                             "`cargo ndk -t <abi> -p <api>` so the Android NDK "
                             "toolchain is used. Requires --target to be the matching "
                             "Rust triple (e.g. aarch64-linux-android) and "
                             "ANDROID_NDK_HOME to be set in the environment.")
    parser.add_argument("--ndk-api", type=int, default=None,
                        help="Android API level for cargo-ndk (e.g. 24). "
                             "Required when --ndk-abi is set.")
    parser.add_argument("--output-dir", default="cfsolve-vm")
    args = parser.parse_args()

    work = Path("/tmp/cfsolve-pruned")
    if work.exists(): shutil.rmtree(work)

    print("1. Cloning cfsolve...")
    clone_cmd = ["git", "clone", "--depth", "1"]
    # Allow building from a specific commit/branch/tag via --commit.
    # --depth 1 only works with branch/tag names, so for a full hash we
    # fall back to a full clone + checkout.
    if args.commit and args.commit != "HEAD":
        clone_cmd = ["git", "clone", "--no-single-branch"]
    clone_cmd += ["https://github.com/chris124567/cfsolve", str(work)]
    if not run(clone_cmd):
        sys.exit(1)
    if args.commit and args.commit != "HEAD":
        if not run(["git", "checkout", args.commit], cwd=work):
            sys.exit(1)

    commit_hash = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=work).decode().strip()[:12]
    print(f"  Using cfsolve commit: {commit_hash}")

    # Remove cfsolve's rust-toolchain.toml so cargo uses the default toolchain
    # (the one the CI installed and added cross-targets to). cfsolve pins to a
    # specific version with profile="minimal", which lacks rust-std for our
    # cross-compilation targets, causing E0463 "can't find crate for std".
    for tcfile in ("rust-toolchain", "rust-toolchain.toml"):
        p = work / tcfile
        if p.exists():
            p.unlink()
            print(f"  Removed {tcfile} (pinned toolchain override)")

    print("2. Creating pruned Cargo project...")
    (work / "Cargo.toml").write_text(CARGO_TOML)
    (work / "src" / "lib.rs").write_text(LIB_RS)
    (work / "src" / "ffi.rs").write_text(FFI_RS)

    # Remove excluded modules
    for mod_name in REMOVE_MODULES:
        p = work / "src" / mod_name
        if p.exists():
            if p.is_dir(): shutil.rmtree(p)
            else: p.unlink()

    # Replace modules that depend on wreq/session/http with stubs
    for mod_name, stub_content in STUB_MODULES.items():
        (work / "src" / mod_name).write_text(stub_content)
        print(f"  Stubbed {mod_name}")

    # Remove vendor directory (btls-sys, wreq)
    vendor = work / "vendor"
    if vendor.exists():
        shutil.rmtree(vendor)
        print("  Removed vendor/")

    # Patch source files that reference removed modules
    # stage2/replay.rs imports crate::http::ResponseMetrics
    replay_rs = work / "src" / "stage2" / "replay.rs"
    if replay_rs.exists():
        content = replay_rs.read_text()
        content = content.replace(
            "use crate::http::ResponseMetrics;",
            "// stub: use crate::http::ResponseMetrics;\npub struct ResponseMetrics { pub decoded_bytes: u64, pub encoded_bytes: u64, pub content_encoding: String, pub server_timing: Vec<(String, f64)> }"
        )
        replay_rs.write_text(content)
        print("  Patched stage2/replay.rs")

    # stage2/benchmark.rs calls crate::deobfuscate() instead of crate::deobfuscate::deobfuscate()
    benchmark_rs = work / "src" / "stage2" / "benchmark.rs"
    if benchmark_rs.exists():
        content = benchmark_rs.read_text()
        content = content.replace(
            "crate::deobfuscate(source.clone())",
            "crate::deobfuscate::deobfuscate(source.clone())"
        )
        benchmark_rs.write_text(content)
        print("  Patched stage2/benchmark.rs")

    # Make deobfuscate_capturing public so the FFI can use it.
    # This is the key fix: deobfuscate_capturing keeps the deobfuscated AST
    # (with resolved b0() string calls) instead of re-parsing the printed text.
    deobf_rs = work / "src" / "deobfuscate.rs"
    if deobf_rs.exists():
        content = deobf_rs.read_text()
        content = content.replace(
            "pub(crate) use pipeline::{decode, deobfuscate_capturing};",
            "pub use pipeline::{decode, deobfuscate_capturing};"
        )
        deobf_rs.write_text(content)
        print("  Made deobfuscate_capturing public (re-export)")

    # Also make the functions public in pipeline.rs itself
    pipeline_rs = work / "src" / "deobfuscate" / "pipeline.rs"
    if pipeline_rs.exists():
        content = pipeline_rs.read_text()
        content = content.replace(
            "pub(crate) fn decode(",
            "pub fn decode("
        )
        content = content.replace(
            "pub(crate) fn deobfuscate_capturing<T>(",
            "pub fn deobfuscate_capturing<T>("
        )
        pipeline_rs.write_text(content)
        print("  Made deobfuscate_capturing public (definition)")

    # Make payload module functions public for FFI access.
    payload_rs = work / "src" / "challenge" / "payload.rs"
    if payload_rs.exists():
        content = payload_rs.read_text()
        content = content.replace("pub(crate) fn infer_globals(", "pub fn infer_globals(")
        content = content.replace("pub(crate) fn build(", "pub fn build(")
        content = content.replace("pub(crate) fn append_send_time_at(", "pub fn append_send_time_at(")
        payload_rs.write_text(content)
        print("  Made payload functions public")

    # Make ScriptState::from_script public for FFI access.
    state_rs = work / "src" / "challenge" / "state.rs"
    if state_rs.exists():
        content = state_rs.read_text()
        content = content.replace("pub(crate) fn from_script(", "pub fn from_script(")
        state_rs.write_text(content)
        print("  Made ScriptState::from_script public")

    # Make InitialRequest::from_script public (needed by PreparedSession).
    source_rs = work / "src" / "challenge" / "source.rs"
    if source_rs.exists():
        content = source_rs.read_text()
        content = content.replace("pub(crate) fn from_script(", "pub fn from_script(")
        content = content.replace("pub(crate) fn bootstrap_options(", "pub fn bootstrap_options(")
        content = content.replace("pub(crate) fn is_payload_template(", "pub fn is_payload_template(")
        source_rs.write_text(content)
        print("  Made InitialRequest::from_script + is_payload_template public")

    # Make Codec public for direct encoding from FFI.
    codec_rs = work / "src" / "challenge" / "codec.rs"
    if codec_rs.exists():
        content = codec_rs.read_text()
        content = content.replace("pub(crate) struct Codec", "pub struct Codec")
        content = content.replace("pub(crate) fn try_new(", "pub fn try_new(")
        content = content.replace("pub(crate) fn encode(", "pub fn encode(")
        codec_rs.write_text(content)
        print("  Made Codec public")

    # Make payload_fields public for FFI access.
    program_rs = work / "src" / "challenge" / "program.rs"
    if program_rs.exists():
        content = program_rs.read_text()
        content = content.replace("fn payload_fields(", "pub fn payload_fields(")
        program_rs.write_text(content)
        print("  Made payload_fields public")

    # Make Script and Source::script public for FFI access.
    ast_rs = work / "src" / "js" / "ast.rs"
    if ast_rs.exists():
        content = ast_rs.read_text()
        content = content.replace("pub(crate) struct Script<'a>", "pub struct Script<'a>")
        ast_rs.write_text(content)
        print("  Made Script struct public")

    # Make the ast module public and re-export Script.
    js_rs = work / "src" / "js.rs"
    if js_rs.exists():
        content = js_rs.read_text()
        content = content.replace("pub(crate) mod ast;", "pub mod ast;")
        # Also re-export Script at the js module level.
        if "pub use ast::Script;" not in content:
            content = content.replace("pub use objects::{Options, Payload, Window};", "pub use objects::{Options, Payload, Window};\npub use ast::Script;")
        js_rs.write_text(content)
        print("  Made ast module public + re-exported Script")

    script_rs = work / "src" / "script.rs"
    if script_rs.exists():
        content = script_rs.read_text()
        content = content.replace("pub(crate) fn script(", "pub fn script(")
        script_rs.write_text(content)
        print("  Made Source::script public")

    print("3. Building static library (.a)...")
    cargo_env = os.environ.copy()
    cargo_env["PATH"] = os.path.expanduser("~/.cargo/bin:") + cargo_env.get("PATH", "")

    if args.ndk_abi:
        if not args.ndk_api:
            print("  --ndk-abi requires --ndk-api")
            sys.exit(1)
        if not args.target:
            print("  --ndk-abi requires --target (the matching Rust triple)")
            sys.exit(1)
        ndk_home = cargo_env.get("ANDROID_NDK_HOME")
        if not ndk_home:
            print("  ANDROID_NDK_HOME is not set; cannot configure NDK toolchain")
            sys.exit(1)
        ndk_home = Path(ndk_home)
        # The NDK ships a prebuilt clang wrapper per (triple, api-level).
        # We configure it as the linker and C/C++ compiler via .cargo/config.toml
        # and CC_*/CXX_*/AR_* env vars, then use plain `cargo build --target`.
        # This avoids the cargo-ndk wrapper (whose v4 CLI is incompatible and panics).
        prebuilt = ndk_home / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
        if not prebuilt.exists():
            # macOS host fallback (not used in CI but useful for local dev).
            prebuilt = ndk_home / "toolchains" / "llvm" / "prebuilt" / "darwin-x86_64" / "bin"
        clang = prebuilt / f"{args.target}{args.ndk_api}-clang"
        clangxx = prebuilt / f"{args.target}{args.ndk_api}-clang++"
        llvm_ar = prebuilt / "llvm-ar"
        if not clang.exists():
            print(f"  NDK clang not found: {clang}")
            sys.exit(1)
        # Write .cargo/config.toml so cargo uses the NDK linker.
        cargo_cfg_dir = work / ".cargo"
        cargo_cfg_dir.mkdir(exist_ok=True)
        target_slug = args.target.replace("-", "_")
        (cargo_cfg_dir / "config.toml").write_text(
            f'[target.{args.target}]\n'
            f'linker = "{clang}"\n'
            f'ar = "{llvm_ar}"\n'
        )
        # Also set env vars for build scripts (cc crate, etc.).
        cargo_env[f"CC_{target_slug}"] = str(clang)
        cargo_env[f"CXX_{target_slug}"] = str(clangxx)
        cargo_env[f"AR_{target_slug}"] = str(llvm_ar)
        print(f"  NDK toolchain: {prebuilt}")
        print(f"  CC  = {clang}")
        print(f"  CXX = {clangxx}")
        print(f"  AR  = {llvm_ar}")

    build_cmd = ["cargo", "build", "--release", "--lib"]
    if args.target:
        build_cmd += ["--target", args.target]
        print(f"  Target: {args.target}")
    if args.ndk_abi:
        print(f"  Android ABI: {args.ndk_abi}, API: {args.ndk_api}")

    result = subprocess.run(
        build_cmd,
        cwd=work, env=cargo_env, capture_output=True, text=True
    )

    if result.returncode != 0:
        print(f"  Build output:\n{result.stdout[-2000:]}")
        print(f"  Build errors:\n{result.stderr[-3000:]}")
        sys.exit(1)

    print("4. Copying static library and header...")
    # cargo puts the artifact in target/release/ for the native target, and in
    # target/<triple>/release/ when --target is given.
    if args.target:
        release_dir = work / "target" / args.target / "release"
    else:
        release_dir = work / "target" / "release"
    a_files = list(release_dir.glob("*.a"))
    if not a_files:
        print(f"  No .a file found in {release_dir}!")
        sys.exit(1)

    output_dir = Path(args.output_dir)
    output_dir.mkdir(parents=True, exist_ok=True)

    for a_file in a_files:
        dest = output_dir / a_file.name
        shutil.copy2(a_file, dest)
        print(f"  Copied {a_file.name} ({a_file.stat().st_size // 1024} KB)")

        # Strip the .llvmbc and .llvmcmd sections embedded by Rust's thin LTO.
        # Go's cgo rejects static archives containing these sections:
        #   "disallowed LTO section .llvmbc in #cgo LDFLAGS"
        #   "disallowed LTO section .llvmcmd in #cgo LDFLAGS"
        # Removing them makes the .a compatible with `go build -tags cfsolve`.
        for sec in (".llvmbc", ".llvmcmd"):
            strip_result = subprocess.run(
                ["objcopy", "--remove-section", sec, str(dest)],
                capture_output=True, text=True
            )
            if strip_result.returncode == 0:
                print(f"  Stripped {sec} section")
            else:
                print(f"  Warning: could not strip {sec}: {strip_result.stderr.strip()[:200]}")
        print(f"  Final size: {dest.stat().st_size // 1024} KB")

    (output_dir / "cfsolve_vm.h").write_text(CFSOLVE_VM_H)
    (output_dir / "BUILD_INFO").write_text(f"cfsolve_commit={commit_hash}\n")
    print(f"  Wrote cfsolve_vm.h and BUILD_INFO (commit: {commit_hash})")
    print(f"\n5. Done! Static library in {output_dir}/")

if __name__ == "__main__":
    main()
