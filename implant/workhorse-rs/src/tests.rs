use base64::Engine;
use prost::Message;

use crate::config::ImplantConfig;
use crate::pb;
use crate::serverkey;
use crate::wire;

fn b64(bytes: &[u8]) -> String {
    base64::engine::general_purpose::STANDARD.encode(bytes)
}

#[test]
fn config_parse_endpoints_and_keys() {
    let raw = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080/",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32]),
        "server_key_epoch": 3,
        "cold_root_public_key": b64(&[3u8; 32]),
        "sleep_sec": 0,
        "jitter_pct": 0,
        "kill_date_unix": 100,
        "endpoints": [
            {"url": "http://backup:8080/", "transport": "http", "priority": 2},
            {"url": "http://primary:8080/", "transport": "", "priority": 1},
            {"url": "ws://ignored:9000", "transport": "ws", "priority": 0}
        ]
    });
    let mut cfg: ImplantConfig = serde_json::from_value(raw).expect("config");
    cfg.config_path = String::new();
    // validate via load-independent helper: keys() checks base64 sizes
    let keys = cfg.keys().expect("keys");
    assert_eq!(keys.static_public.len(), 32);
    assert_eq!(keys.peer_static, [2u8; 32]);
    assert_eq!(keys.cold_root, Some([3u8; 32]));
    assert_eq!(cfg.peer_static_epoch(), 3);
    assert_eq!(cfg.effective_rekey_after_sec(), 21600);
    assert_eq!(cfg.effective_rekey_after_bytes(), 64 << 20);
    assert!(cfg.kill_date_reached(101));
    assert!(!cfg.kill_date_reached(100));
    assert_eq!(cfg.http_endpoints(), vec!["http://primary:8080".to_string(), "http://backup:8080".to_string()]);
    assert_eq!(cfg.target_host().as_deref(), Some("primary"));
}

#[test]
fn config_rejects_bad_key_length() {
    let raw = serde_json::json!({
        "implant_uuid": "imp-1", "server_url": "http://127.0.0.1:8080",
        "private_key": b64(&[1u8; 16]), "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(raw).expect("config");
    assert!(cfg.keys().is_err());
}

#[test]
fn wire_bundle_round_trip_and_validation() {
    let payload = b"hello".to_vec();
    let frame = wire::make_frame(pb::FrameType::Task, pb::FramePriority::TaskResult, 2, "t-1", payload.clone());
    let bundle = pb::FrameBundle { version: wire::BUNDLE_VERSION, frames: vec![frame] };
    let raw = wire::encode_frame_bundle(&bundle).expect("encode");
    let decoded = wire::decode_frame_bundle(&raw).expect("decode");
    assert_eq!(decoded.version, 1);
    assert_eq!(decoded.frames.len(), 1);
    let h = decoded.frames[0].header.as_ref().unwrap();
    assert_eq!(h.r#type, pb::FrameType::Task as i32);
    assert_eq!(h.priority, pb::FramePriority::TaskResult as i32);
    assert_eq!(h.task_id, "t-1");
    assert_eq!(decoded.frames[0].payload, payload);

    let mut bad = bundle.clone();
    bad.version = 2;
    assert!(wire::encode_frame_bundle(&bad).is_err());
    let mut bad_type = bundle.clone();
    bad_type.frames[0].header.as_mut().unwrap().r#type = pb::FrameType::Unspecified as i32;
    assert!(wire::encode_frame_bundle(&bad_type).is_err());
    let mut bad_len = bundle;
    bad_len.frames[0].header.as_mut().unwrap().payload_size = 99;
    assert!(wire::encode_frame_bundle(&bad_len).is_err());
    assert!(wire::decode_frame_bundle(&[]).is_err());
    assert!(wire::decode_frame_bundle(b"garbage").is_err());
}

#[test]
fn serverkey_rotation_signature_verification() {
    use ed25519_dalek::{Signer, SigningKey};
    let signing = SigningKey::from_bytes(&[7u8; 32]);
    let cold_root = signing.verifying_key().to_bytes();
    let server_pub = [9u8; 32];
    let msg = serverkey::rotation_message(4, &server_pub);
    let expected = format!(
        "cyberstrike.server-key-rotation.v1\nepoch=4\npublic_key={}\n",
        b64(&server_pub)
    );
    assert_eq!(String::from_utf8(msg.clone()).unwrap(), expected);
    let sig = signing.sign(&msg).to_bytes();
    assert_eq!(serverkey::verify_rotation(&cold_root, 4, &server_pub, &sig).unwrap(), true);
    assert_eq!(serverkey::verify_rotation(&cold_root, 5, &server_pub, &sig).unwrap(), false);
    let mut tampered_pub = server_pub;
    tampered_pub[0] ^= 1;
    assert_eq!(serverkey::verify_rotation(&cold_root, 4, &tampered_pub, &sig).unwrap(), false);
    let mut bad_sig = sig;
    bad_sig[0] ^= 1;
    assert_eq!(serverkey::verify_rotation(&cold_root, 4, &server_pub, &bad_sig).unwrap(), false);
    assert_eq!(serverkey::verify_rotation(&cold_root, 0, &server_pub, &sig).unwrap(), false);
    let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key().to_bytes();
    assert_eq!(serverkey::verify_rotation(&other, 4, &server_pub, &sig).unwrap(), false);
}

#[test]
fn noise_handshake_message_shape() {
    let priv_key = [1u8; 32];
    let pub_key = x25519_dalek::x25519(priv_key, x25519_dalek::X25519_BASEPOINT_BYTES);
    let peer = [2u8; 32];
    let mut init = crate::noise::Initiator::new(priv_key, pub_key, peer);
    // e(32) + encrypted static s(32+16) + encrypted payload(payload+16)
    let payload = b"checkin";
    let msg = init.write_message1(payload).unwrap();
    assert_eq!(msg.len(), 32 + 48 + payload.len() + 16);
    // deterministic shape check: short message2 rejected
    let err = init.read_message2(&[0u8; 10]).unwrap_err();
    assert!(err.to_string().contains("too short"));
}

#[test]
fn generated_protobuf_round_trip() {
    let mut c = pb::ControlMessage { body: None };
    c.body = Some(pb::control_message::Body::Heartbeat(pb::Heartbeat {
        session_id: "s-1".into(), sleep_sec: 5, jitter_pct: 10,
        sent_at: Some(crate::capability::now_timestamp()), agent_version: "v".into(),
    }));
    let raw = c.encode_to_vec();
    let decoded = pb::ControlMessage::decode(raw.as_slice()).unwrap();
    match decoded.body {
        Some(pb::control_message::Body::Heartbeat(hb)) => {
            assert_eq!(hb.session_id, "s-1");
            assert_eq!(hb.sleep_sec, 5);
        }
        other => panic!("unexpected body {:?}", other),
    }
    let dispatch = pb::TaskDispatch {
        task_id: "t-1".into(), capability_id: "linux.whoami".into(), capability_version: "0.1.0".into(),
        delivery_semantics: pb::DeliverySemantics::AtLeastOnce as i32,
        params: b"{}".to_vec(), params_type: "json".into(), deadline: None, cancellable: true, interactive_boost: false,
    };
    let dec = pb::TaskDispatch::decode(dispatch.encode_to_vec().as_slice()).unwrap();
    assert_eq!(dec.task_id, "t-1");
    assert_eq!(dec.capability_id, "linux.whoami");
}

#[tokio::test]
async fn capabilities_local_core() {
    use crate::capability::{execute, now_timestamp};
    let who = execute("linux.whoami", b"{}").await.expect("whoami");
    assert_eq!(who.payload_type, "cyberstrike.v1.WhoamiResult");
    let who_res = pb::WhoamiResult::decode(who.payload.as_slice()).unwrap();
    assert!(!who_res.username.is_empty());
    let sys = execute("linux.sysinfo", b"{}").await.expect("sysinfo");
    assert_eq!(sys.payload_type, "cyberstrike.v1.SysInfoResult");
    let sys_res = pb::SysInfoResult::decode(sys.payload.as_slice()).unwrap();
    assert_eq!(sys_res.arch, "amd64");
    let env = execute("linux.env", b"{}").await.expect("env");
    let env_res = pb::EnvResult::decode(env.payload.as_slice()).unwrap();
    assert!(env_res.vars.len() > 0);
    let net = execute("linux.netstat", b"{}").await.expect("netstat");
    assert_eq!(net.payload_type, "cyberstrike.v1.NetstatResult");
    let users = execute("linux.users", b"{}").await.expect("users");
    assert_eq!(users.payload_type, "cyberstrike.v1.LocalUsersResult");
    let cred = execute("linux.cred_enum", b"{}").await.expect("cred_enum");
    assert_eq!(cred.payload_type, "google.protobuf.Struct");
    let cron = execute("linux.cron", b"{}").await.expect("cron");
    assert_eq!(cron.payload_type, "google.protobuf.Struct");
    let groups = execute("linux.groups", b"{}").await.expect("groups");
    assert_eq!(groups.payload_type, "google.protobuf.Struct");
    let _ = now_timestamp();
}

#[tokio::test]
async fn capabilities_files_and_exec() {
    use crate::capability::execute;
    use std::time::{SystemTime, UNIX_EPOCH};
    let base = std::env::temp_dir().join(format!(
        "cs-rs-cap-{}-{}",
        std::process::id(),
        SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos()
    ));
    std::fs::create_dir_all(&base).unwrap();
    let file = base.join("sample.txt");
    let file_str = file.to_string_lossy().to_string();
    let base_str = base.to_string_lossy().to_string();
    let content = b"hello-rust-workhorse";
    let upload_params = serde_json::json!({"path": file_str, "data_base64": b64(content)}).to_string();
    let up = execute("linux.upload", upload_params.as_bytes()).await.expect("upload");
    assert_eq!(pb::FileUploadResult::decode(up.payload.as_slice()).unwrap().size_bytes, content.len() as u64);
    let cat = execute("linux.cat", serde_json::json!({"path": file_str, "max_bytes": 5}).to_string().as_bytes()).await.expect("cat");
    let cat_res = pb::FileContentResult::decode(cat.payload.as_slice()).unwrap();
    assert_eq!(cat_res.data, b"hello");
    assert!(cat_res.truncated);
    let hash = execute("linux.hash", serde_json::json!({"path": file_str}).to_string().as_bytes()).await.expect("hash");
    let hash_res = pb::FileHashResult::decode(hash.payload.as_slice()).unwrap();
    assert_eq!(hash_res.sha256.len(), 64);
    let stat = execute("linux.stat", serde_json::json!({"path": file_str}).to_string().as_bytes()).await.expect("stat");
    assert!(pb::FileStatResult::decode(stat.payload.as_slice()).unwrap().exists);
    let ls = execute("linux.ls", serde_json::json!({"path": base_str}).to_string().as_bytes()).await.expect("ls");
    assert!(!pb::DirectoryListingResult::decode(ls.payload.as_slice()).unwrap().entries.is_empty());
    let chunk = base.join("chunk.bin");
    let chunk_str = chunk.to_string_lossy().to_string();
    execute("linux.upload_chunk", serde_json::json!({"path": chunk_str, "offset": 0, "data_base64": b64(b"abc")}).to_string().as_bytes()).await.expect("chunk1");
    execute("linux.upload_chunk", serde_json::json!({"path": chunk_str, "offset": 3, "data_base64": b64(b"def")}).to_string().as_bytes()).await.expect("chunk2");
    assert_eq!(std::fs::read(&chunk).unwrap(), b"abcdef");
    let rm = execute("linux.rm", serde_json::json!({"path": chunk_str}).to_string().as_bytes()).await.expect("rm");
    assert!(pb::FileDeleteResult::decode(rm.payload.as_slice()).unwrap().existed);
    let rm_again = execute("linux.rm", serde_json::json!({"path": chunk_str}).to_string().as_bytes()).await.expect("rm2");
    assert!(!pb::FileDeleteResult::decode(rm_again.payload.as_slice()).unwrap().existed);
    // Root deletion refused.
    assert!(execute("linux.rm", br#"{"path":"/"}"#).await.is_err());
    // Exec explicit argv.
    #[cfg(windows)]
    let argv = serde_json::json!({"argv": ["cmd.exe", "/C", "echo", "hi-exec"], "timeout_sec": 10});
    #[cfg(not(windows))]
    let argv = serde_json::json!({"argv": ["/bin/echo", "hi-exec"], "timeout_sec": 10});
    let exec = execute("linux.exec", argv.to_string().as_bytes()).await.expect("exec");
    let exec_res = pb::ExecResult::decode(exec.payload.as_slice()).unwrap();
    assert_eq!(exec_res.exit_code, 0);
    assert!(exec_res.stdout.contains("hi-exec"));
    // Port check against a local listener.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let pc = execute("linux.port_check", serde_json::json!({"target": addr, "timeout_ms": 1000}).to_string().as_bytes()).await.expect("port_check");
    assert_eq!(pc.payload_type, "google.protobuf.Struct");
    let mut bad_pc = execute("linux.port_check", b"{}").await;
    assert!(bad_pc.is_err());
    let mut bad_upload = execute("linux.cat", b"{}").await;
    assert!(bad_upload.is_err());
    let _ = &mut bad_pc;
    let _ = &mut bad_upload;
    // Invalid JSON params + unknown capability.
    assert!(execute("linux.whoami", b"not json").await.is_err());
    assert!(execute("no.such.cap", b"{}").await.is_err());
    let _ = std::fs::remove_dir_all(&base);
}
