fn main() {
    println!("cargo:rerun-if-changed=../../clients/wobbegong-secure/ui");
    println!("cargo:rerun-if-env-changed=WBG_PACKAGED_UI_SHA256");
    println!("cargo:rerun-if-env-changed=WBG_BUILD_SOURCE_COMMIT");
    if let Some(commit) = std::env::var_os("WBG_BUILD_SOURCE_COMMIT") {
        let commit = commit.to_str().expect("source commit must be ASCII");
        assert!(
            commit.len() == 40
                && commit
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
            "expected a full lowercase Git source commit"
        );
        println!("cargo:rustc-env=WBG_BUILD_SOURCE_COMMIT={commit}");
    }
}
