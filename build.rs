use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=assets/icon.ico");
    println!("cargo:rerun-if-changed=assets/icon-active.ico");
    println!("cargo:rerun-if-env-changed=VR_NO_MANIFEST");

    // `VR_NO_MANIFEST=1 cargo test` skips the requireAdministrator manifest so
    // the unit-test binary can run from a normal (non-elevated) terminal.
    if env::var_os("VR_NO_MANIFEST").is_some() {
        return;
    }

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_obj = out_dir.join("app_res.o");
    let windres = env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".into());
    let status = Command::new(&windres)
        .args(["app.rc", "-O", "coff", "-o"])
        .arg(&res_obj)
        .status()
        .unwrap_or_else(|e| panic!("failed to run {windres}: {e} (install llvm-mingw or set WINDRES)"));
    assert!(status.success(), "windres failed");
    println!("cargo:rustc-link-arg-bins={}", res_obj.display());
}
