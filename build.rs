// build.rs - Disabled post-build script
// User requested only the main ztl binary, no extra stealth copies

fn main() {
    // Build script disabled - no post-build operations
    println!("cargo:warning=Build script disabled - only ztl binary will be created");
}
