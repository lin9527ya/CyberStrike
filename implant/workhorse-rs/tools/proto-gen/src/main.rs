use std::path::PathBuf;
fn main() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../..");
    let proto = root.join("proto");
    let files: Vec<PathBuf> = ["wire.proto", "agent.proto", "task.proto", "common.proto", "worldmodel.proto", "capability.proto", "edge.proto", "control.proto", "policy.proto"]
        .iter().map(|f| proto.join("cyberstrike/v1").join(f)).collect();
    let fds = protox::compile(&files, [&proto]).expect("protox compile");
    let out = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../src/generated");
    std::fs::create_dir_all(&out).unwrap();
    let mut cfg = prost_build::Config::new();
    cfg.out_dir(&out);
    cfg.compile_fds(fds).expect("prost compile");
    println!("generated into {}", out.display());
}
