fn main() {
    #[expect(
        clippy::expect_used,
        reason = "Cargo always sets TARGET for build scripts, and a panic fails the build"
    )]
    let target = std::env::var("TARGET").expect("TARGET env var must be set by Cargo");
    println!("cargo:rustc-env=OMS_HOST_TARGET_TRIPLE={target}");
    println!("cargo:rerun-if-env-changed=TARGET");
}
