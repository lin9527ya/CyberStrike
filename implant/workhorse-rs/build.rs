use std::env;
use std::fs;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-env-changed=CYBERSTRIKE_EMBEDDED_CONFIG_B64");
    println!("cargo:rerun-if-env-changed=CYBERSTRIKE_MUTATION_SALT");
    println!("cargo:rerun-if-env-changed=CYBERSTRIKE_MUTATION_LEVEL");
    let out_dir = PathBuf::from(env::var("OUT_DIR").expect("OUT_DIR"));
    let embedded = env::var("CYBERSTRIKE_EMBEDDED_CONFIG_B64").unwrap_or_default();
    let salt = env::var("CYBERSTRIKE_MUTATION_SALT").unwrap_or_default();
    let level = env::var("CYBERSTRIKE_MUTATION_LEVEL").unwrap_or_else(|_| "0".into());
    let generated = format!(
        "pub const EMBEDDED_CONFIG_B64: &str = {:?};\n\
         pub const MUTATION_SALT: &str = {:?};\n\
         pub const MUTATION_LEVEL: u32 = {};\n",
        embedded, salt, level.parse::<u32>().unwrap_or(0)
    );
    fs::write(out_dir.join("embedded_config.rs"), generated).expect("write embedded_config.rs");
    println!("cargo:rustc-env=WORKHORSE_EMBEDDED_CONFIG_B64={embedded}");
}
