//! Sets `sqlcipher_size_hint_salt` when the leg carries sqlcipher#633.

fn main() {
    println!("cargo::rustc-check-cfg=cfg(sqlcipher_size_hint_salt)");
    println!("cargo::rerun-if-env-changed=SQLCIPHER_LEG");
    // Only the prerelease head may carry sqlcipher#633, so every other leg and the release skip the salt check.
    if std::env::var("SQLCIPHER_LEG").is_ok_and(|leg| leg == "prerelease") {
        println!("cargo::rustc-cfg=sqlcipher_size_hint_salt");
    }
}
