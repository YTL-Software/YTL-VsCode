use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=secrets.txt");
    println!("cargo:rerun-if-changed=assets/cst_ext.lut");

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").expect("manifest dir"));
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let out = out_dir.join("cst_ext.lut");

    let secrets = manifest_dir.join("secrets.txt");
    if let Ok(raw) = fs::read_to_string(&secrets) {
        let key = b"valve";
        let enc: Vec<u8> = raw
            .as_bytes()
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()].wrapping_add(i as u8))
            .collect();
        fs::write(&out, enc).expect("failed to write generated cst_ext.lut");
        return;
    }

    let fallback = manifest_dir.join("assets/cst_ext.lut");
    if let Ok(bytes) = fs::read(&fallback) {
        fs::write(&out, bytes).expect("failed to copy fallback cst_ext.lut");
    } else {
        fs::write(&out, b"").expect("failed to write empty cst_ext.lut");
    }
}
