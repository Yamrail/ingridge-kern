// SPDX-License-Identifier: MIT
fn main() {
    #[cfg(feature = "c-parity-ffi")]
    {
        use std::env;
        use std::path::PathBuf;
        use std::process::Command;

        let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
        let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("CARGO_MANIFEST_DIR"));
        let c_src = manifest_dir.join("../../c_core_r004/atg_cred_lsm_pipe.c");
        let c_inc = manifest_dir.join("../../c_core_r004");
        let obj = out_dir.join("atg_cred_lsm_pipe.o");
        let lib = out_dir.join("libatg_cred_lsm_pipe.a");

        println!("cargo:rerun-if-changed={}", c_src.display());
        println!("cargo:rerun-if-changed={}", c_inc.join("atg_cred_lsm_pipe.h").display());

        let status = Command::new("gcc")
            .args(["-O3", "-mavx2", "-fPIC", "-c"])
            .arg("-I")
            .arg(&c_inc)
            .arg(&c_src)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("failed to invoke gcc");
        assert!(status.success(), "gcc failed compiling atg_cred_lsm_pipe.c");

        let status = Command::new("ar")
            .args(["rcs"])
            .arg(&lib)
            .arg(&obj)
            .status()
            .expect("failed to invoke ar");
        assert!(status.success(), "ar failed archiving libatg_cred_lsm_pipe.a");

        println!("cargo:rustc-link-search=native={}", out_dir.display());
        println!("cargo:rustc-link-lib=static=atg_cred_lsm_pipe");
    }
}
