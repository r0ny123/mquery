//! Gives every build of the binding an identity of its own.
//!
//! The package version only changes when somebody remembers to bump it.
//! mquery keeps translations it has already made and has to know when
//! the translator that made them is not the one installed any more, so
//! the identity is a hash over everything the build is made from.
use std::{
    env, fs,
    path::{Path, PathBuf},
};

fn collect(path: &Path, out: &mut Vec<PathBuf>) {
    if path.is_dir() {
        for entry in fs::read_dir(path).expect("readable source directory") {
            collect(&entry.expect("directory entry").path(), out);
        }
    } else {
        out.push(path.to_path_buf());
    }
}

// FNV-1a, 64 bit. It only has to tell builds apart.
fn mix(hash: &mut u64, bytes: &[u8]) {
    for byte in bytes {
        *hash ^= u64::from(*byte);
        *hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
}

fn main() {
    let here = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let workspace = here.parent().expect("workspace directory");
    let inputs = [
        "Cargo.toml",
        "Cargo.lock",
        "rust-toolchain.toml",
        "core/Cargo.toml",
        "core/src",
        "py/Cargo.toml",
        "py/build.rs",
        "py/src",
    ];
    let mut files = Vec::new();
    for input in inputs {
        println!("cargo:rerun-if-changed={}", workspace.join(input).display());
        collect(&workspace.join(input), &mut files);
    }
    files.sort();
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for file in &files {
        let name = file.strip_prefix(workspace).expect("file in workspace");
        mix(
            &mut hash,
            name.to_string_lossy().replace('\\', "/").as_bytes(),
        );
        mix(&mut hash, &[0]);
        let content = fs::read(file).expect("readable source file");
        mix(&mut hash, &(content.len() as u64).to_le_bytes());
        mix(&mut hash, &content);
    }
    println!(
        "cargo:rustc-env=YX2URSA_BUILD_ID={}-{hash:016x}",
        env::var("CARGO_PKG_VERSION").expect("package version")
    );
}
