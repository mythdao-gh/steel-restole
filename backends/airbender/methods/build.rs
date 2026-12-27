// Copyright 2026 RISC Zero, Inc.
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

//! Builds the Airbender guest binary and packages the artifacts Airbender's host expects:
//! `app.bin` (raw image), `app.elf`, `app.text` (text section image) and `manifest.toml`.
//!
//! The guest is a separate workspace (it needs nightly + `build-std` against the
//! `riscv32im-risc0-zkvm-elf` target), so this script shells out to cargo for it and to
//! `llvm-objcopy` for the section images — the same steps `airbender-build` performs locally.

use std::path::{Path, PathBuf};
use std::process::Command;

/// The guest binaries to package (each becomes `dist/<name>/`).
/// The first is the demo oracle guest; the others are the conformance and blob-git guests.
const GUEST_BINS: &[&str] = &["airbender-guest-steel", "conformance", "blobgit", "callproof"];
/// Target triple the guest is built for.
const TARGET: &str = "riscv32im-risc0-zkvm-elf";
/// The toolchain the guest requires (matches `guest/rust-toolchain.toml`).
const TOOLCHAIN: &str = "nightly-2026-08-18";

fn main() {
    let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
    let guest_dir = manifest_dir.join("guest");
    // packaged artifacts land in `dist/app/<guest-bin>/`
    let dist_dir = manifest_dir.join("dist").join("app");
    // the guest's own target dir (inside its directory, so the root `target/` ignore covers it)
    let guest_target_dir = guest_dir.join("target");

    for path in [
        guest_dir.join("src").join("main.rs"),
        guest_dir.join("src").join("bin").join("conformance.rs"),
        guest_dir.join("src").join("bin").join("blobgit.rs"),
        guest_dir.join("src").join("bin").join("callproof.rs"),
        guest_dir.join("Cargo.toml"),
        guest_dir.join("Cargo.lock"),
        // the guest's path deps live outside its directory
        manifest_dir.join("../core/src/lib.rs"),
        manifest_dir.join("../../../crates/steel-guest-test/src/lib.rs"),
    ] {
        println!("cargo:rerun-if-changed={}", path.display());
    }

    // 1. build the guest ELF
    //
    // The parent cargo exports `CARGO_ENCODED_RUSTFLAGS` / `RUSTFLAGS` to build scripts; the
    // guest's own `.cargo/config.toml` must be the source of its rustflags (it sets
    // `passes=lower-atomic`, without which `std` fails to link atomics). Clear them for the
    // child so the guest config wins.
    let status = Command::new("cargo")
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .env("RUSTUP_TOOLCHAIN", TOOLCHAIN)
        .env("CARGO_TARGET_DIR", &guest_target_dir)
        .arg("build")
        .arg("--release")
        .arg("--target")
        .arg(TARGET)
        .current_dir(&guest_dir)
        .status()
        .expect("failed to spawn cargo for the guest build");
    assert!(status.success(), "guest build failed: {status}");

    let objcopy_bin = objcopy_path();
    for bin in GUEST_BINS {
        package(&guest_target_dir, &dist_dir, bin, &objcopy_bin);
    }
}

/// Splits one guest binary into the images Airbender's host loads and writes its manifest.
///
/// Artifacts land in `dist/<dist_name>/`: `app.bin` (raw ROM image), `app.elf` (ELF without
/// `.text`), `app.text` (the `.text` section the transpiler decodes) and `manifest.toml`.
fn package(guest_target_dir: &Path, dist_root: &Path, bin: &str, objcopy_bin: &Path) {
    let dist_dir = dist_root.join(bin);
    let elf = guest_target_dir.join(TARGET).join("release").join(bin);
    assert!(
        elf.exists(),
        "guest ELF missing at {} (did the guest build succeed?)",
        elf.display()
    );
    std::fs::create_dir_all(&dist_dir).expect("create guest dist dir");
    let app_bin = dist_dir.join("app.bin");
    let app_elf = dist_dir.join("app.elf");
    let app_text = dist_dir.join("app.text");

    objcopy(objcopy_bin, &elf, &["-O", "binary"], &app_bin);
    objcopy(objcopy_bin, &elf, &["-R", ".text"], &app_elf);
    objcopy(
        objcopy_bin,
        &elf,
        &["-O", "binary", "--only-section=.text"],
        &app_text,
    );

    write_manifest(bin, &dist_dir, &app_bin, &app_elf, &app_text);
}

/// Writes `dist/app/manifest.toml` with the SHA-256 of each artifact.
fn write_manifest(
    package_name: &str,
    dist_dir: &Path,
    app_bin: &Path,
    app_elf: &Path,
    app_text: &Path,
) {
    use airbender_core::manifest::{
        ArtifactEntry, BuildMetadata, CODEC_VERSION_V0, MANIFEST_VERSION_V1, Manifest, Profile,
    };
    use sha2::{Digest, Sha256};

    fn entry(path: &Path) -> ArtifactEntry {
        let bytes = std::fs::read(path).expect("read artifact");
        let digest = Sha256::digest(&bytes);
        let sha256 = digest
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<String>();
        ArtifactEntry {
            path: path.file_name().unwrap().to_string_lossy().into_owned(),
            sha256,
        }
    }

    let manifest = Manifest {
        package: package_name.to_string(),
        bin_name: None,
        manifest: MANIFEST_VERSION_V1.to_string(),
        codec: CODEC_VERSION_V0.to_string(),
        target: TARGET.to_string(),
        bin: entry(app_bin),
        elf: entry(app_elf),
        text: entry(app_text),
        build: BuildMetadata {
            profile: Profile::Release,
            git_branch: "N/A".to_string(),
            git_commit: "N/A".to_string(),
            is_dirty: false,
            reproducible: false,
        },
    };
    manifest
        .write_to_file(&dist_dir.join("manifest.toml"))
        .expect("write manifest");
}

/// Locates `llvm-objcopy`, preferring the one bundled with the guest's toolchain.
fn objcopy_path() -> PathBuf {
    let home = std::env::var("HOME").unwrap();
    let bundled = PathBuf::from(home).join(".rustup/toolchains").join(format!(
        "{TOOLCHAIN}-aarch64-apple-darwin/lib/rustlib/aarch64-apple-darwin/bin/llvm-objcopy"
    ));
    if bundled.exists() {
        return bundled;
    }
    PathBuf::from("llvm-objcopy")
}

fn objcopy(objcopy: &Path, elf: &Path, args: &[&str], out: &Path) {
    let status = Command::new(objcopy)
        .args(args)
        .arg(elf)
        .arg(out)
        .status()
        .unwrap_or_else(|err| panic!("failed to spawn {}: {err}", objcopy.display()));
    assert!(
        status.success(),
        "{} {args:?} failed with {status}",
        objcopy.display()
    );
}
