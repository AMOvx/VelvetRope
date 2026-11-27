use std::env;
use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=app.rc");
    println!("cargo:rerun-if-changed=app.manifest");
    println!("cargo:rerun-if-changed=assets/icon.ico");

    let out_dir = PathBuf::from(env::var("OUT_DIR").unwrap());
    let res_obj = out_dir.join("app_res.o");

    let status = Command::new(env::var("WINDRES").unwrap_or_else(|_| "x86_64-w64-mingw32-windres".into()))
        .args(["app.rc", "-O", "coff", "-o"])
        .arg(&res_obj)
        .status()
        .expect("Failed to run x86_64-w64-mingw32-windres");
    assert!(status.success(), "windres failed");

    println!("cargo:rustc-link-arg={}", res_obj.display());
}
