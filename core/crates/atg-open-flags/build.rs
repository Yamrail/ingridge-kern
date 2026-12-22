// SPDX-License-Identifier: MIT
// Zero-dependency build script: compiles pure C core only under opt-in `c-parity-ffi`.
use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=../../c_core/atg_open_flags_core.c");
    println!("cargo:rerun-if-changed=../../c_core/atg_open_flags_core.h");
    println!("cargo:rerun-if-changed=../../c_core/atg_open_flags_lut.h");
    println!("cargo:rerun-if-changed=../../abi/abi_constants_7_4_0.h");

    if env::var("CARGO_FEATURE_C_PARITY_FFI").is_err() {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let c_core = manifest_dir.join("../../c_core");
    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());

    let core_c = c_core.join("atg_open_flags_core.c");
    let core_o = out_dir.join("atg_open_flags_core.o");
    let lib_a = out_dir.join("libatg_open_flags_core.a");

    let cc = env::var("CC").unwrap_or_else(|_| "gcc".to_string());
    let status = Command::new(&cc)
        .args([
            "-O3",
            "-std=c11",
            "-Wall",
            "-Wextra",
            "-Werror",
            "-c",
            core_c.to_str().unwrap(),
            "-o",
            core_o.to_str().unwrap(),
        ])
        .status()
        .expect("failed to invoke C compiler for c-parity-ffi");
    assert!(status.success(), "C compiler failed for atg_open_flags_core.c");

    let ar_status = Command::new("ar")
        .args(["crs", lib_a.to_str().unwrap(), core_o.to_str().unwrap()])
        .status()
        .expect("failed to invoke ar");
    assert!(ar_status.success(), "ar failed for libatg_open_flags_core.a");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=atg_open_flags_core");
}
