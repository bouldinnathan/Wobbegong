fn main() {
    println!("cargo:rustc-check-cfg=cfg(cpuid_intrinsics_safe)");
    println!("cargo:rerun-if-changed=build.rs");
    let arch = std::env::var("CARGO_CFG_TARGET_ARCH").expect("Cargo target architecture");
    if arch == "x86" || arch == "x86_64" {
        // Probe compiler API safety, not CPU support. No probe is executed.
        let expression =
            format!("(core::arch::{arch}::__cpuid(0), core::arch::{arch}::__cpuid_count(0, 0))");
        autocfg::new().emit_expression_cfg(&expression, "cpuid_intrinsics_safe");
    }
}
