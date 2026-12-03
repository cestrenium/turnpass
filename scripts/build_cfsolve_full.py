#!/usr/bin/env python3
"""
Build the full cfsolve as a static library (.a) for use with turnpass via CGO.

Unlike prune_cfsolve.py, this does NOT prune any modules. It wraps the full
cfsolve (including HTTP/TLS/cookies) and exposes a coarse-grained FFI:
  - cfsolve_solve: navigate to a page, clear challenge or solve Turnstile
  - cfsolve_solve_turnstile: solve a specific Turnstile widget
  - cfsolve_free: free Rust-allocated output

Usage:
    python3 build_cfsolve_full.py [--commit HEAD] [--target <triple>] [--ndk-abi <abi>] [--ndk-api <api>] [--output-dir cfsolve-vm-full/]
"""

import argparse, os, shutil, subprocess, sys
from pathlib import Path

FFI_RS = r'''//! Full cfsolve FFI — wraps cfsolve::Browser with a coarse-grained C ABI.
//!
//! The Go side calls cfsolve_solve or cfsolve_solve_turnstile. Each call
//! creates a dedicated tokio runtime (so Go's goroutines and Rust's tokio
//! never conflict), runs the solve to completion, and returns the result
//! as a JSON string. The caller frees the string with cfsolve_free.

use std::ffi::CString;
use std::os::raw::{c_char, c_int};
use std::panic::{self};
use std::sync::OnceLock;

use cfsolve::{Browser, Options, Outcome, PageSource, Turnstile, Widget};
use url::Url;

pub const OK: c_int = 0;
pub const ERR_INVALID_INPUT: c_int = 1;
pub const ERR_NETWORK: c_int = 2;
pub const ERR_CHALLENGED: c_int = 3;
pub const ERR_CONFIG: c_int = 4;
pub const ERR_INTERNAL: c_int = 5;

/// Global tokio runtime. Created once on first use, reused for all solves.
/// Using a global runtime avoids the overhead of creating/destroying a
/// multi-threaded runtime on every call.
static RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();

fn runtime() -> &'static tokio::runtime::Runtime {
    RUNTIME.get_or_init(|| {
        tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("failed to create tokio runtime")
    })
}

/// Result of a solve, serialized as JSON for the Go side to parse.
#[derive(serde::Serialize)]
struct SolveResult {
    /// "token" for Turnstile token, "cleared" for cf_clearance.
    kind: String,
    /// The Turnstile token (when kind == "token") or cf_clearance value (when kind == "cleared").
    value: String,
    /// All cookies the browser would send, as "name=value" strings.
    cookies: Vec<String>,
    /// The page URL the challenge protected (when kind == "cleared").
    page_url: String,
    /// Error message from cfsolve (empty on success).
    error: String,
}

/// Solves a Cloudflare challenge at `page_url`.
///
/// Navigates to the page, detects whether it's a challenge page or a page
/// with a Turnstile widget, and solves it. Returns a JSON string with the
/// result (token or cf_clearance + cookies).
///
/// `fingerprint_path` is the path to the browser fingerprint JSON file
/// (same format as cfsolve's --fingerprint). cfsolve loads the fingerprint
/// and its named answer files from this path.
/// `proxy` is an optional proxy URL (http://, https://, socks5://, socks5h://).
/// `trusted_root_pem` is an optional PEM certificate to trust.
#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_solve(
    page_url: *const c_char,
    fingerprint_path: *const c_char,
    proxy: *const c_char,
    trusted_root_pem: *const c_char,
    error_code: *mut c_int,
) -> *const c_char {
    let result = panic::catch_unwind(|| {
        solve_inner(page_url, fingerprint_path, proxy, trusted_root_pem, None, false)
    });
    finish(result, error_code)
}

/// Solves a specific Turnstile widget at `page_url`.
///
/// Like cfsolve_solve, but solves a Turnstile widget instead of a challenge
/// page. `sitekey` selects the widget; `action` and `cdata` are optional.
/// `blank_page` renders the widget on a blank page (for --blank-page mode).
#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_solve_turnstile(
    page_url: *const c_char,
    fingerprint_path: *const c_char,
    sitekey: *const c_char,
    action: *const c_char,
    cdata: *const c_char,
    proxy: *const c_char,
    trusted_root_pem: *const c_char,
    blank_page: c_int,
    error_code: *mut c_int,
) -> *const c_char {
    let blank = blank_page != 0;
    let widget_sitekey = cstr(sitekey);
    let widget_action = cstr(action);
    let widget_cdata = cstr(cdata);
    let widget = if widget_sitekey.is_empty() && widget_action.is_empty() && widget_cdata.is_empty() {
        None
    } else {
        Some(Widget {
            sitekey: widget_sitekey,
            action: if widget_action.is_empty() { None } else { Some(widget_action) },
            cdata: if widget_cdata.is_empty() { None } else { Some(widget_cdata) },
        })
    };
    let result = panic::catch_unwind(|| {
        solve_inner(page_url, fingerprint_path, proxy, trusted_root_pem, widget, blank)
    });
    finish(result, error_code)
}

fn cstr(ptr: *const c_char) -> String {
    if ptr.is_null() { return String::new(); }
    unsafe { std::ffi::CStr::from_ptr(ptr).to_str().unwrap_or("").to_owned() }
}

fn finish(result: std::thread::Result<Result<String, c_int>>, error_code: *mut c_int) -> *const c_char {
    match result {
        Ok(Ok(json)) => {
            let c_str = CString::new(json).unwrap_or_default();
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

fn solve_inner(
    page_url: *const c_char,
    fingerprint_path: *const c_char,
    proxy: *const c_char,
    trusted_root_pem: *const c_char,
    widget: Option<Widget>,
    blank_page: bool,
) -> Result<String, c_int> {
    let url_str = cstr(page_url);
    let fp_path = cstr(fingerprint_path);
    let proxy_str = cstr(proxy);
    let pem_str = cstr(trusted_root_pem);

    if url_str.is_empty() { return Err(ERR_INVALID_INPUT); }
    if fp_path.is_empty() { return Err(ERR_INVALID_INPUT); }

    // Load the browser from the fingerprint file path.
    // Browser::read loads the fingerprint + answer files named in it.
    let browser = Browser::read(&fp_path)
        .map_err(|e| { eprintln!("cfsolve: browser config error: {e}"); ERR_CONFIG })?;

    // Build options.
    let mut options = Options::default();
    if !proxy_str.is_empty() { options.proxy = Some(proxy_str); }
    if !pem_str.is_empty() { options.trusted_root = Some(pem_str.into_bytes()); }

    // Parse the URL.
    let url = Url::parse(&url_str)
        .map_err(|e| { eprintln!("cfsolve: URL parse error: {e}"); ERR_INVALID_INPUT })?;

    // Run the solve on the tokio runtime.
    let rt = runtime();
    let result = if let Some(widget) = widget {
        // Turnstile solve. solve_turnstile returns Result<String, Error>.
        let page_source = if blank_page { PageSource::Blank } else { PageSource::Navigate };
        let turnstile = Turnstile { url: url.clone(), page: page_source, widget: Some(widget) };
        rt.block_on(async {
            browser.solve_turnstile(turnstile, &options).await
        }).map(Outcome::Token)
    } else {
        // Auto-detect: challenge page or Turnstile.
        rt.block_on(async {
            browser.solve(&url, &options).await
        })
    };

    match result {
        Ok(Outcome::Token(token)) => {
            let sr = SolveResult {
                kind: "token".to_owned(),
                value: token,
                cookies: Vec::new(),
                page_url: url_str,
                error: String::new(),
            };
            serde_json::to_string(&sr).map_err(|_| ERR_INTERNAL)
        }
        Ok(Outcome::Cleared(clearance)) => {
            let cookies: Vec<String> = clearance.cookies.iter()
                .map(|c| c.to_string())
                .collect();
            let sr = SolveResult {
                kind: "cleared".to_owned(),
                value: clearance.clearance,
                cookies,
                page_url: clearance.page.url.to_string(),
                error: String::new(),
            };
            serde_json::to_string(&sr).map_err(|_| ERR_INTERNAL)
        }
        Err(e) => {
            eprintln!("cfsolve: solve error: {e}");
            // Return the error as a JSON result with error field set,
            // so the Go side can read the error message.
            let sr = SolveResult {
                kind: "error".to_owned(),
                value: String::new(),
                cookies: Vec::new(),
                page_url: url_str,
                error: format!("{e}"),
            };
            serde_json::to_string(&sr).map_err(|_| ERR_INTERNAL)
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn cfsolve_free(ptr: *mut c_char) {
    if !ptr.is_null() { unsafe { let _ = CString::from_raw(ptr); } }
}
'''

LIB_RS = r'''//! Full cfsolve static library wrapper for turnpass CGO integration.
#![allow(dead_code, unreachable_pub, unused_imports, unused_variables, unused_mut)]

pub mod ffi;
'''

CARGO_TOML = '''[package]
name = "cfsolve-full"
version = "0.1.0"
edition = "2024"

[lib]
crate-type = ["staticlib"]
name = "cfsolve_full"

[dependencies]
cfsolve = { path = ".." }
tokio = { version = "1", features = ["full"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
url = "2"

# cfsolve's [patch.crates-io] only works in the workspace root. Since this
# crate is the root, we must replicate the patch here so cargo uses the
# vendored wreq/btls-sys/http2 (which have cfsolve-specific patches for
# Chrome 154's ClientHello fields).
[patch.crates-io]
btls-sys = { path = "../vendor/btls-sys" }
wreq = { path = "../vendor/wreq" }
http2 = { path = "../vendor/http2" }

[profile.release]
opt-level = 3
codegen-units = 1
lto = "thin"
strip = true
'''

CFSOLVE_FULL_H = r'''/* cfsolve_full.h */
#ifndef CFSOLVE_FULL_H
#define CFSOLVE_FULL_H
#ifdef __cplusplus
extern "C" {
#endif
#define CFSOLVE_OK                0
#define CFSOLVE_ERR_INVALID_INPUT 1
#define CFSOLVE_ERR_NETWORK       2
#define CFSOLVE_ERR_CHALLENGED    3
#define CFSOLVE_ERR_CONFIG        4
#define CFSOLVE_ERR_INTERNAL      5
const char* cfsolve_solve(const char* page_url, const char* fingerprint_path, const char* proxy, const char* trusted_root_pem, int* error_code);
const char* cfsolve_solve_turnstile(const char* page_url, const char* fingerprint_path, const char* sitekey, const char* action, const char* cdata, const char* proxy, const char* trusted_root_pem, int blank_page, int* error_code);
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
                        help="Rust target triple (e.g. x86_64-unknown-linux-gnu)")
    parser.add_argument("--ndk-abi", default=None,
                        help="Android ABI for NDK cross-compile (e.g. arm64-v8a)")
    parser.add_argument("--ndk-api", type=int, default=None,
                        help="Android API level for NDK cross-compile (e.g. 24)")
    parser.add_argument("--output-dir", default="cfsolve-vm-full")
    args = parser.parse_args()

    work = Path("/tmp/cfsolve-full-build")
    if work.exists(): shutil.rmtree(work)

    print("1. Cloning cfsolve...")
    clone_cmd = ["git", "clone", "--depth", "1"]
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

    # NOTE: Do NOT remove rust-toolchain.toml. cfsolve pins to a specific Rust
    # version (1.98.0) because its vendor crates (btls-sys, wreq) have APIs
    # that match that version. Using a newer Rust version causes field
    # visibility errors on #[non_exhaustive] structs.

    # Apply the Android bindgen patch if building for Android.
    # The patch fixes "Unversioned target triples are not supported!" in
    # btls-sys's bindgen step on NDK r26+.
    if args.ndk_abi:
        print("  Applying Android bindgen patch...")
        patch_path = Path(__file__).parent / "patches" / "cfsolve-android-aarch64-api33-ndk-r30.patch"
        if not patch_path.exists():
            print(f"  Patch file not found: {patch_path}")
            sys.exit(1)
        if not run(["git", "apply", str(patch_path)], cwd=work):
            # Try applying with --reject to see what fails.
            run(["git", "apply", "--reject", str(patch_path)], cwd=work)
            print("  Warning: patch did not apply cleanly")

    print("2. Creating wrapper crate...")
    wrapper = work / "cfsolve-full"
    wrapper.mkdir(exist_ok=True)
    (wrapper / "Cargo.toml").write_text(CARGO_TOML)
    (wrapper / "src").mkdir(exist_ok=True)
    (wrapper / "src" / "lib.rs").write_text(LIB_RS)
    (wrapper / "src" / "ffi.rs").write_text(FFI_RS)
    # Add a rust-toolchain.toml so the wrapper crate also uses 1.98.0
    # (matching cfsolve's pin). This is especially important for Android
    # builds where RUSTUP_TOOLCHAIN is not set (cargo-ndk manages the toolchain).
    (wrapper / "rust-toolchain.toml").write_text(
        '[toolchain]\nchannel = "1.98.0"\nprofile = "minimal"\n'
    )

    print("3. Building static library (.a)...")
    cargo_env = os.environ.copy()
    cargo_env["PATH"] = os.path.expanduser("~/.cargo/bin:") + cargo_env.get("PATH", "")
    # cfsolve pins to Rust 1.98.0 via rust-toolchain.toml. That file only
    # applies to cfsolve's directory, not our wrapper crate. Set RUSTUP_TOOLCHAIN
    # so the wrapper crate also uses 1.98.0.
    # NOTE: cargo-ndk manages the toolchain itself, so don't override it for Android.
    if not args.ndk_abi:
        cargo_env["RUSTUP_TOOLCHAIN"] = "1.98.0"

    if args.ndk_abi:
        if not args.ndk_api:
            print("  --ndk-abi requires --ndk-api")
            sys.exit(1)
        if not args.target:
            print("  --ndk-abi requires --target")
            sys.exit(1)
        ndk_home = cargo_env.get("ANDROID_NDK_HOME")
        if not ndk_home:
            print("  ANDROID_NDK_HOME is not set")
            sys.exit(1)
        ndk_home = Path(ndk_home)
        prebuilt = ndk_home / "toolchains" / "llvm" / "prebuilt" / "linux-x86_64" / "bin"
        clang = prebuilt / f"{args.target}{args.ndk_api}-clang"
        clangxx = prebuilt / f"{args.target}{args.ndk_api}-clang++"
        llvm_ar = prebuilt / "llvm-ar"
        cargo_cfg_dir = wrapper / ".cargo"
        cargo_cfg_dir.mkdir(exist_ok=True)
        target_slug = args.target.replace("-", "_")
        (cargo_cfg_dir / "config.toml").write_text(
            f'[target.{args.target}]\nlinker = "{clang}"\nar = "{llvm_ar}"\n'
        )
        cargo_env[f"CC_{target_slug}"] = str(clang)
        cargo_env[f"CXX_{target_slug}"] = str(clangxx)
        cargo_env[f"AR_{target_slug}"] = str(llvm_ar)
        # Set ANDROID_PLATFORM so the btls-sys bindgen patch can read it.
        cargo_env["ANDROID_PLATFORM"] = f"android-{args.ndk_api}"
        cargo_env["ANDROID_NATIVE_API_LEVEL"] = str(args.ndk_api)
        print(f"  NDK toolchain: {prebuilt}")
        print(f"  Android API: {args.ndk_api}")

    if args.ndk_abi:
        build_cmd = ["cargo", "build", "--release", "--lib", "--target", args.target]
        print(f"  Target: {args.target} (manual NDK config)")
    else:
        build_cmd = ["cargo", "build", "--release", "--lib"]
        if args.target:
            build_cmd += ["--target", args.target]
            print(f"  Target: {args.target}")
            # For GNU cross-compilation, use the cross-gcc as linker (not rust-lld)
            # to avoid --fix-cortex-a53-843419 errors on non-aarch64 hosts.
            if args.target == "aarch64-unknown-linux-gnu":
                cargo_env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER"] = "aarch64-linux-gnu-gcc"
                cargo_env["CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_AR"] = "aarch64-linux-gnu-ar"
                cargo_env["CC_aarch64_unknown_linux_gnu"] = "aarch64-linux-gnu-gcc"
                cargo_env["CXX_aarch64_unknown_linux_gnu"] = "aarch64-linux-gnu-g++"
                print(f"  Using GNU cross-compiler for {args.target}")

    result = subprocess.run(
        build_cmd,
        cwd=wrapper, env=cargo_env, capture_output=True, text=True
    )

    if result.returncode != 0:
        print(f"  Build output:\n{result.stdout[-2000:]}")
        print(f"  Build errors:\n{result.stderr[-3000:]}")
        sys.exit(1)

    print("4. Copying static library and header...")
    if args.target:
        release_dir = wrapper / "target" / args.target / "release"
    else:
        release_dir = wrapper / "target" / "release"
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

        # Strip LTO sections for Go cgo compatibility.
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

    (output_dir / "cfsolve_full.h").write_text(CFSOLVE_FULL_H)
    (output_dir / "BUILD_INFO").write_text(f"cfsolve_commit={commit_hash}\n")
    print(f"  Wrote cfsolve_full.h and BUILD_INFO (commit: {commit_hash})")
    print(f"\n5. Done! Static library in {output_dir}/")

if __name__ == "__main__":
    main()
