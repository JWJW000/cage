use bastion_core::desktop::certs::{trust_rdp_cert_at, verify_rdp_cert_at};
use bastion_core::desktop::keymap::{
    char_to_x11_keysym, dom_code_to_scancode, dom_key_to_x11_keysym,
};
use bastion_core::desktop::{
    DesktopConnectRequest, DesktopFrameSender, DesktopInputEvent, DesktopSessionRegistry,
    FRAME_TYPE_CLIPBOARD, FRAME_TYPE_RESIZE, FRAME_TYPE_RGBA_RECT, FRAME_TYPE_WS_URL,
};
use bastion_core::known_hosts::HostKeyCheckResult;
use bastion_core::ssh::{ConnectHooks, ConnectRequest, ConnectedSshSession, HostKeyPolicy};
use bastion_core::test_server::{start_test_server, TestServerConfig};
use bastion_core::vault::{load_vault_at, save_vault_at, validate_host, HostProfile, VaultData};
use russh::keys::ssh_key::LineEnding;
use russh::keys::{Algorithm, PrivateKey};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::mpsc;

fn make_temp_dir(label: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "bastion-desktop-itest-{label}-{}",
        uuid::Uuid::new_v4().simple()
    ));
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

#[derive(Default)]
struct VncServerLog {
    key_events: Vec<(bool, u32)>,
    pointer_events: Vec<(u8, u16, u16)>,
    clipboard_texts: Vec<String>,
}

/// Minimal real RFB 3.8 server (NoAuth + 64x48 32bpp RGBA Raw framebuffer + input & clipboard echo).
async fn start_test_vnc_server(
    width: u16,
    height: u16,
    fill_rgba: [u8; 4],
) -> (u16, Arc<Mutex<VncServerLog>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let log = Arc::new(Mutex::new(VncServerLog::default()));
    let log_srv = Arc::clone(&log);

    let handle = tokio::spawn(async move {
        loop {
            let Ok((mut sock, _)) = listener.accept().await else {
                break;
            };
            let log_conn = Arc::clone(&log_srv);
            tokio::spawn(async move {
                // 1. RFB 3.8 handshake
                if sock.write_all(b"RFB 003.008\n").await.is_err() {
                    return;
                }
                let mut client_ver = [0u8; 12];
                if sock.read_exact(&mut client_ver).await.is_err() {
                    return;
                }
                // Security types: 1 type -> NoAuth (1)
                if sock.write_all(&[1u8, 1u8]).await.is_err() {
                    return;
                }
                let mut chosen = [0u8; 1];
                if sock.read_exact(&mut chosen).await.is_err() {
                    return;
                }
                // SecurityResult: OK (0u32 BE)
                if sock.write_all(&0u32.to_be_bytes()).await.is_err() {
                    return;
                }
                // ClientInit (shared flag)
                let mut shared = [0u8; 1];
                if sock.read_exact(&mut shared).await.is_err() {
                    return;
                }

                // ServerInit: width, height, 16-byte PixelFormat (RGBA 32bpp LE), desktop name
                let name = b"bastion-vnc-test";
                let mut init = Vec::with_capacity(24 + name.len());
                init.extend_from_slice(&width.to_be_bytes());
                init.extend_from_slice(&height.to_be_bytes());
                // PixelFormat: bpp=32, depth=24, big_endian=0, true_color=1,
                // r/g/b max=255, r_shift=0, g_shift=8, b_shift=16, pad=0,0,0
                init.extend_from_slice(&[
                    32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 0, 8, 16, 0, 0, 0,
                ]);
                init.extend_from_slice(&(name.len() as u32).to_be_bytes());
                init.extend_from_slice(name);
                if sock.write_all(&init).await.is_err() {
                    return;
                }

                // Client-to-server message loop
                loop {
                    let mut msg_type = [0u8; 1];
                    if sock.read_exact(&mut msg_type).await.is_err() {
                        break;
                    }
                    match msg_type[0] {
                        0 => {
                            // SetPixelFormat: 3 pad + 16 pixel format
                            let mut buf = [0u8; 19];
                            if sock.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                        }
                        2 => {
                            // SetEncodings: 1 pad + u16 count + count*4 bytes
                            let mut hdr = [0u8; 3];
                            if sock.read_exact(&mut hdr).await.is_err() {
                                break;
                            }
                            let count = u16::from_be_bytes([hdr[1], hdr[2]]) as usize;
                            let mut encs = vec![0u8; count * 4];
                            if sock.read_exact(&mut encs).await.is_err() {
                                break;
                            }
                        }
                        3 => {
                            // FramebufferUpdateRequest: 9 bytes
                            let mut req = [0u8; 9];
                            if sock.read_exact(&mut req).await.is_err() {
                                break;
                            }
                            // Only send full framebuffer on non-incremental request (or first request)
                            let incremental = req[0] != 0;
                            if !incremental {
                                let pixel_count = usize::from(width) * usize::from(height);
                                let mut fbu = Vec::with_capacity(16 + pixel_count * 4);
                                fbu.extend_from_slice(&[0u8, 0u8]); // type=0, pad=0
                                fbu.extend_from_slice(&1u16.to_be_bytes()); // 1 rect
                                fbu.extend_from_slice(&0u16.to_be_bytes()); // x
                                fbu.extend_from_slice(&0u16.to_be_bytes()); // y
                                fbu.extend_from_slice(&width.to_be_bytes());
                                fbu.extend_from_slice(&height.to_be_bytes());
                                fbu.extend_from_slice(&0i32.to_be_bytes()); // Raw encoding
                                for _ in 0..pixel_count {
                                    fbu.extend_from_slice(&fill_rgba);
                                }
                                if sock.write_all(&fbu).await.is_err() {
                                    break;
                                }
                            }
                        }
                        4 => {
                            // KeyEvent: down(1), pad(2), keysym(4)
                            let mut buf = [0u8; 7];
                            if sock.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                            let down = buf[0] != 0;
                            let keysym = u32::from_be_bytes([buf[3], buf[4], buf[5], buf[6]]);
                            if let Ok(mut g) = log_conn.lock() {
                                g.key_events.push((down, keysym));
                            }
                        }
                        5 => {
                            // PointerEvent: mask(1), x(2), y(2)
                            let mut buf = [0u8; 5];
                            if sock.read_exact(&mut buf).await.is_err() {
                                break;
                            }
                            let mask = buf[0];
                            let x = u16::from_be_bytes([buf[1], buf[2]]);
                            let y = u16::from_be_bytes([buf[3], buf[4]]);
                            if let Ok(mut g) = log_conn.lock() {
                                g.pointer_events.push((mask, x, y));
                            }
                        }
                        6 => {
                            // ClientCutText: pad(3), len(4), text
                            let mut hdr = [0u8; 7];
                            if sock.read_exact(&mut hdr).await.is_err() {
                                break;
                            }
                            let len = u32::from_be_bytes([hdr[3], hdr[4], hdr[5], hdr[6]]) as usize;
                            let mut data = vec![0u8; len];
                            if sock.read_exact(&mut data).await.is_err() {
                                break;
                            }
                            let text = String::from_utf8_lossy(&data).to_string();
                            if let Ok(mut g) = log_conn.lock() {
                                g.clipboard_texts.push(text.clone());
                            }
                            // Echo back as ServerCutText (type=3)
                            let mut reply = Vec::with_capacity(8 + data.len());
                            reply.extend_from_slice(&[3u8, 0, 0, 0]);
                            reply.extend_from_slice(&(data.len() as u32).to_be_bytes());
                            reply.extend_from_slice(&data);
                            if sock.write_all(&reply).await.is_err() {
                                break;
                            }
                        }
                        _ => break,
                    }
                }
            });
        }
    });

    (port, log, handle)
}

#[tokio::test]
async fn real_vnc_direct_and_ssh_tunneled_desktop_end_to_end() {
    let fill = [0x12, 0x34, 0x56, 0xFF];
    let (vnc_port, vnc_log, vnc_task) = start_test_vnc_server(64, 48, fill).await;

    let reg = Arc::new(DesktopSessionRegistry::new());

    // 1. Direct VNC connect spawned on tokio::spawn (also compile-time verifies Send!)
    let (frame_tx, mut frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (exit_tx, mut exit_rx) = mpsc::unbounded_channel();
    let sender: DesktopFrameSender = Arc::new(move |bytes| frame_tx.send(bytes).is_ok());

    let req = DesktopConnectRequest {
        name: Some("direct-vnc".into()),
        protocol: "vnc".into(),
        hostname: "127.0.0.1".into(),
        port: vnc_port,
        username: String::new(),
        width: 64,
        height: 48,
        host_key_policy: HostKeyPolicy::AcceptOnce,
        ..Default::default()
    };

    let reg_spawn = Arc::clone(&reg);
    let summary = tokio::spawn(async move {
        reg_spawn
            .connect_with_hooks(req, sender, exit_tx, ConnectHooks::default())
            .await
    })
    .await
    .unwrap()
    .unwrap();

    assert_eq!(summary.kind, "vnc");
    assert_eq!(summary.desktop_width, Some(64));
    assert_eq!(summary.desktop_height, Some(48));

    // Receive WS bootstrap URL (0x0A) + resize + initial RGBA framebuffer
    let mut saw_ws_url = false;
    let mut saw_resize = false;
    let mut saw_rgba = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !(saw_ws_url && saw_resize && saw_rgba) {
        let frame = tokio::time::timeout_at(deadline, frame_rx.recv())
            .await
            .expect("timed out waiting for VNC frames")
            .expect("frame channel closed early");
        match frame[0] {
            FRAME_TYPE_WS_URL => {
                let url = String::from_utf8(frame[1..].to_vec()).unwrap();
                assert!(url.starts_with("ws://127.0.0.1:"), "{url}");
                assert!(url.contains("/?token="), "{url}");
                saw_ws_url = true;
            }
            FRAME_TYPE_RESIZE => {
                let w = u16::from_le_bytes([frame[1], frame[2]]);
                let h = u16::from_le_bytes([frame[3], frame[4]]);
                assert_eq!((w, h), (64, 48));
                saw_resize = true;
            }
            FRAME_TYPE_RGBA_RECT => {
                let w = u16::from_le_bytes([frame[5], frame[6]]);
                let h = u16::from_le_bytes([frame[7], frame[8]]);
                assert_eq!((w, h), (64, 48));
                assert_eq!(&frame[9..13], &fill);
                saw_rgba = true;
            }
            _ => {}
        }
    }

    // Send mouse, keyboard, Ctrl+Alt+Del, and clipboard input
    reg.send_input(
        &summary.session_id,
        DesktopInputEvent::MouseButton {
            x: 20,
            y: 15,
            button: 0,
            pressed: true,
        },
    )
    .await
    .unwrap();
    reg.send_input(
        &summary.session_id,
        DesktopInputEvent::Key {
            code: "KeyA".into(),
            key: "a".into(),
            pressed: true,
        },
    )
    .await
    .unwrap();
    reg.send_input(&summary.session_id, DesktopInputEvent::SendCtrlAltDel)
        .await
        .unwrap();
    reg.send_input(
        &summary.session_id,
        DesktopInputEvent::ClipboardText {
            text: "bastion-vnc-clip".into(),
        },
    )
    .await
    .unwrap();

    // Wait for clipboard echo frame back from VNC server
    let clip_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut echoed_clip = None;
    while echoed_clip.is_none() {
        let frame = tokio::time::timeout_at(clip_deadline, frame_rx.recv())
            .await
            .expect("timed out waiting for VNC clipboard echo")
            .expect("frame channel closed");
        if frame[0] == FRAME_TYPE_CLIPBOARD {
            echoed_clip = Some(String::from_utf8_lossy(&frame[1..]).to_string());
        }
    }
    assert_eq!(echoed_clip.as_deref(), Some("bastion-vnc-clip"));

    {
        let g = vnc_log.lock().unwrap();
        assert!(g.pointer_events.contains(&(1, 20, 15)));
        assert!(g.key_events.contains(&(true, b'a' as u32)));
        assert!(g.key_events.contains(&(true, 0xFFE3))); // Control_L
        assert!(g.key_events.contains(&(true, 0xFFE9))); // Alt_L
        assert!(g.key_events.contains(&(true, 0xFFFF))); // Delete
        assert!(g.clipboard_texts.contains(&"bastion-vnc-clip".to_string()));
    }

    reg.disconnect(&summary.session_id).await.unwrap();
    let exit_ev = tokio::time::timeout(Duration::from_secs(3), exit_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(exit_ev.session_id, summary.session_id);

    // 2. Zero-exposure VNC tunneled over a real in-process SSH server via direct-tcpip
    let tmp = make_temp_dir("ssh-tunneled-vnc");
    let ssh_dir = tmp.join(".ssh");
    std::fs::create_dir_all(&ssh_dir).unwrap();
    let client_key = PrivateKey::random(&mut rand::rng(), Algorithm::Ed25519).unwrap();
    let client_key_path = ssh_dir.join("id_ed25519");
    client_key
        .write_openssh_file(&client_key_path, LineEnding::LF)
        .unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&client_key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    let ssh_srv = start_test_server(
        "127.0.0.1:0",
        TestServerConfig {
            username: "jumpuser".into(),
            password: None,
            authorized_keys: vec![client_key.public_key().clone()],
            sftp_root: tmp.join("sftp"),
            host_key: None,
        },
    )
    .await
    .unwrap();

    let ssh_config_path = ssh_dir.join("config");
    std::fs::write(
        &ssh_config_path,
        format!(
            "Host vnc-jump-node\n  HostName 127.0.0.1\n  Port {}\n  User jumpuser\n  IdentityFile {}\n",
            ssh_srv.addr.port(),
            client_key_path.display()
        ),
    )
    .unwrap();

    let (t_frame_tx, mut t_frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (t_exit_tx, _t_exit_rx) = mpsc::unbounded_channel();
    let t_sender: DesktopFrameSender = Arc::new(move |bytes| t_frame_tx.send(bytes).is_ok());

    let tunneled_req = DesktopConnectRequest {
        name: Some("tunneled-vnc".into()),
        protocol: "vnc".into(),
        hostname: "127.0.0.1".into(),
        port: vnc_port,
        username: "jumpuser".into(),
        proxy_jump: Some("vnc-jump-node".into()),
        width: 64,
        height: 48,
        host_key_policy: HostKeyPolicy::AcceptOnce,
        known_hosts_path: Some(tmp.join("known_hosts")),
        ssh_config_path: Some(ssh_config_path),
        ..Default::default()
    };

    let tunneled_res = reg
        .connect_with_hooks(tunneled_req, t_sender, t_exit_tx, ConnectHooks::default())
        .await;

    let tunneled_summary = tunneled_res.expect("SSH-tunneled VNC connection failed");
    assert_eq!(tunneled_summary.kind, "vnc");

    let mut got_tunneled_rgba = false;
    let t_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !got_tunneled_rgba {
        let frame = tokio::time::timeout_at(t_deadline, t_frame_rx.recv())
            .await
            .expect("timed out waiting for tunneled VNC RGBA frame")
            .expect("tunneled frame channel closed");
        if frame[0] == FRAME_TYPE_RGBA_RECT {
            assert_eq!(&frame[9..13], &fill);
            got_tunneled_rgba = true;
        }
    }

    assert!(got_tunneled_rgba);
    reg.disconnect(&tunneled_summary.session_id).await.unwrap();

    // 3. Zero-handshake reuse of an already-authenticated live SSH session (`connect_with_hooks_and_tunnel`)
    let live_ssh = Arc::new(
        ConnectedSshSession::connect(&ConnectRequest {
            hostname: "127.0.0.1".into(),
            port: ssh_srv.addr.port(),
            username: "jumpuser".into(),
            auth_kind: "key".into(),
            identity_file: Some(client_key_path.to_string_lossy().to_string()),
            host_key_policy: HostKeyPolicy::AcceptOnce,
            known_hosts_path: Some(tmp.join("known_hosts")),
            ..Default::default()
        })
        .await
        .expect("live SSH connect failed"),
    );

    let (l_frame_tx, mut l_frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (l_exit_tx, _l_exit_rx) = mpsc::unbounded_channel();
    let l_sender: DesktopFrameSender = Arc::new(move |bytes| l_frame_tx.send(bytes).is_ok());

    let reuse_req = DesktopConnectRequest {
        name: Some("live-tunnel-vnc".into()),
        protocol: "vnc".into(),
        hostname: "127.0.0.1".into(),
        port: vnc_port,
        username: "jumpuser".into(),
        width: 64,
        height: 48,
        host_key_policy: HostKeyPolicy::AcceptOnce,
        ..Default::default()
    };

    let reuse_summary = reg
        .connect_with_hooks_and_tunnel(
            reuse_req,
            l_sender,
            l_exit_tx,
            ConnectHooks::default(),
            Some(Arc::clone(&live_ssh)),
        )
        .await
        .expect("live SSH session tunnel reuse failed");
    assert_eq!(reuse_summary.kind, "vnc");

    let mut got_reused_rgba = false;
    let r_deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while !got_reused_rgba {
        let frame = tokio::time::timeout_at(r_deadline, l_frame_rx.recv())
            .await
            .expect("timed out waiting for reused-tunnel VNC frame")
            .expect("reused frame channel closed");
        if frame[0] == FRAME_TYPE_RGBA_RECT {
            assert_eq!(&frame[9..13], &fill);
            got_reused_rgba = true;
        }
    }
    reg.disconnect(&reuse_summary.session_id).await.unwrap();
    live_ssh.disconnect().await.unwrap();

    // 4. Auto-removal from DesktopSessionRegistry when session closes via input Close / receiver drop
    let (drop_frame_tx, drop_frame_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let (drop_exit_tx, mut drop_exit_rx) = mpsc::unbounded_channel();
    let drop_sender: DesktopFrameSender = Arc::new(move |bytes| drop_frame_tx.send(bytes).is_ok());
    let auto_req = DesktopConnectRequest {
        name: Some("auto-cleanup-vnc".into()),
        protocol: "vnc".into(),
        hostname: "127.0.0.1".into(),
        port: vnc_port,
        username: String::new(),
        width: 64,
        height: 48,
        host_key_policy: HostKeyPolicy::AcceptOnce,
        ..Default::default()
    };
    let auto_summary = reg
        .connect_with_hooks(auto_req, drop_sender, drop_exit_tx, ConnectHooks::default())
        .await
        .unwrap();
    assert!(reg.has(&auto_summary.session_id).await);
    // Send Close directly via send_input without calling reg.disconnect()
    reg.send_input(&auto_summary.session_id, DesktopInputEvent::Close)
        .await
        .unwrap();
    let auto_exit = tokio::time::timeout(Duration::from_secs(3), drop_exit_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(auto_exit.session_id, auto_summary.session_id);
    assert!(
        !reg.has(&auto_summary.session_id).await,
        "exited desktop session must be auto-removed from DesktopSessionRegistry"
    );
    drop(drop_frame_rx);

    ssh_srv.shutdown().await;
    vnc_task.abort();
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn rdp_tofu_cert_store_keymap_and_vault_protocols() {
    let tmp = make_temp_dir("certs-vault");
    let certs_path = tmp.join("known_rdp_certs.json");
    let cert_a = b"mock-der-certificate-bytes-v1";
    let cert_b = b"mock-der-certificate-bytes-mitm-v2";

    // 1. Strict TOFU lifecycle: unknown -> trust -> verified -> MITM mismatch
    match verify_rdp_cert_at(&certs_path, "10.0.0.5", 3389, cert_a).unwrap() {
        HostKeyCheckResult::Unknown { key_type, fingerprint } => {
            assert_eq!(key_type, "TLS-X509");
            assert!(fingerprint.starts_with("SHA256:"));
        }
        other => panic!("expected Unknown, got {other:?}"),
    }

    trust_rdp_cert_at(&certs_path, "10.0.0.5", 3389, cert_a).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&certs_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    match verify_rdp_cert_at(&certs_path, "10.0.0.5", 3389, cert_a).unwrap() {
        HostKeyCheckResult::Verified { key_type, .. } => assert_eq!(key_type, "TLS-X509"),
        other => panic!("expected Verified, got {other:?}"),
    }

    match verify_rdp_cert_at(&certs_path, "10.0.0.5", 3389, cert_b).unwrap() {
        HostKeyCheckResult::Mismatch {
            expected_fingerprint,
            actual_fingerprint,
            ..
        } => {
            assert_ne!(expected_fingerprint, actual_fingerprint);
        }
        other => panic!("expected Mismatch, got {other:?}"),
    }

    // Symlink refusal on both read and write
    #[cfg(unix)]
    {
        let symlink_path = tmp.join("evil_certs_link.json");
        std::os::unix::fs::symlink(&certs_path, &symlink_path).unwrap();
        assert!(verify_rdp_cert_at(&symlink_path, "10.0.0.5", 3389, cert_a).is_err());
        assert!(trust_rdp_cert_at(&symlink_path, "10.0.0.9", 3389, cert_a).is_err());
    }

    // 2. Vault round-trip for RDP and VNC profiles with default port normalization
    let vault_path = tmp.join("vault.json");
    let mut rdp_host = HostProfile {
        id: "rdp-1".into(),
        name: "win-prod".into(),
        protocol: "RDP".into(),
        hostname: "10.20.0.5".into(),
        port: 0,
        username: "Administrator".into(),
        domain: Some("CORP".into()),
        desktop_width: Some(1920),
        desktop_height: Some(1080),
        ..Default::default()
    };
    validate_host(&mut rdp_host).unwrap();
    assert_eq!(rdp_host.protocol, "rdp");
    assert_eq!(rdp_host.port, 3389);
    assert_eq!(rdp_host.domain.as_deref(), Some("CORP"));
    assert_eq!(rdp_host.desktop_width, Some(1920));

    let mut vnc_host = HostProfile {
        id: "vnc-1".into(),
        name: "ubuntu-gui".into(),
        protocol: "vnc".into(),
        hostname: "117.161.16.45".into(),
        port: 0,
        username: "ubuntu22".into(),
        proxy_jump: Some("bastion-edge".into()),
        ..Default::default()
    };
    validate_host(&mut vnc_host).unwrap();
    assert_eq!(vnc_host.protocol, "vnc");
    assert_eq!(vnc_host.port, 5900);

    let vault_data = VaultData {
        hosts: vec![rdp_host, vnc_host],
        ..Default::default()
    };
    save_vault_at(&vault_path, &vault_data).unwrap();
    let reloaded = load_vault_at(&vault_path);
    assert_eq!(reloaded.hosts.len(), 2);
    assert_eq!(reloaded.hosts[0].protocol, "rdp");
    assert_eq!(reloaded.hosts[1].protocol, "vnc");

    // 3. Keymap conversions (RDP PS/2 Set-1 & VNC X11 Keysym + Unicode)
    assert!(dom_code_to_scancode("KeyA").is_some());
    assert!(dom_code_to_scancode("ArrowUp").is_some());
    assert!(dom_code_to_scancode("F12").is_some());
    assert_eq!(dom_key_to_x11_keysym("Enter", "Enter"), Some(0xFF0D));
    assert_eq!(dom_key_to_x11_keysym("KeyA", "A"), Some(b'A' as u32));
    assert_eq!(char_to_x11_keysym('中'), Some(0x0100_0000 | ('中' as u32)));

    let _ = std::fs::remove_dir_all(&tmp);
}

#[tokio::test]
async fn desktop_ws_bridge_public_pause_resume_and_reconnect_recovery() {
    use bastion_core::desktop::ws_bridge::{DesktopWsBridge, WS_CLIENT_PAUSE_TAG};
    use bastion_core::desktop::{
        encode_h264_chunk_frame, encode_h264_config_frame, encode_resize_frame,
        FRAME_TYPE_H264_CHUNK, FRAME_TYPE_H264_CONFIG,
    };
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::net::TcpStream;

    async fn read_ws_frame(sock: &mut TcpStream) -> (u8, Vec<u8>) {
        let mut hdr = [0u8; 2];
        sock.read_exact(&mut hdr).await.unwrap();
        let op = hdr[0] & 0x0f;
        let len7 = hdr[1] & 0x7f;
        let len = match len7 {
            0..=125 => usize::from(len7),
            126 => {
                let mut b = [0u8; 2];
                sock.read_exact(&mut b).await.unwrap();
                usize::from(u16::from_be_bytes(b))
            }
            127 => {
                let mut b = [0u8; 8];
                sock.read_exact(&mut b).await.unwrap();
                u64::from_be_bytes(b) as usize
            }
            _ => unreachable!(),
        };
        let mut payload = vec![0u8; len];
        sock.read_exact(&mut payload).await.unwrap();
        (op, payload)
    }

    async fn send_masked_binary(sock: &mut TcpStream, payload: &[u8]) {
        let mask = [0x12u8, 0x34, 0x56, 0x78];
        let mut out = Vec::with_capacity(6 + payload.len());
        out.push(0x82);
        out.push(0x80 | (payload.len() as u8));
        out.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            out.push(b ^ mask[i & 3]);
        }
        sock.write_all(&out).await.unwrap();
    }

    let (fb_tx, mut fb_rx) = mpsc::unbounded_channel::<Vec<u8>>();
    let fallback: DesktopFrameSender = Arc::new(move |b| fb_tx.send(b).is_ok());
    let keyframe_reqs = Arc::new(AtomicUsize::new(0));
    let kf_cb = Arc::clone(&keyframe_reqs);

    let (bridge, sender, _ack_bridge) = DesktopWsBridge::start(
        fallback,
        Some(Arc::new(move || {
            kf_cb.fetch_add(1, Ordering::SeqCst);
        })),
    )
    .await
    .unwrap();

    assert!((sender)(encode_resize_frame(1440, 900)));
    let ws_frame = fb_rx.recv().await.unwrap();
    assert_eq!(ws_frame[0], FRAME_TYPE_WS_URL);
    let url = String::from_utf8(ws_frame[1..].to_vec()).unwrap();
    let (addr, path_q) = url.strip_prefix("ws://").unwrap().split_once('/').unwrap();

    let mut sock = TcpStream::connect(addr).await.unwrap();
    let req = format!(
        "GET /{path_q} HTTP/1.1\r\nHost: {addr}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
    );
    sock.write_all(req.as_bytes()).await.unwrap();
    let mut hdr_buf = Vec::new();
    let mut b = [0u8; 1];
    while !hdr_buf.ends_with(b"\r\n\r\n") {
        sock.read_exact(&mut b).await.unwrap();
        hdr_buf.push(b[0]);
    }
    assert!(String::from_utf8_lossy(&hdr_buf).starts_with("HTTP/1.1 101"));
    let (_, init_resize) = read_ws_frame(&mut sock).await;
    assert_eq!(init_resize[0], FRAME_TYPE_RESIZE);
    assert_eq!(keyframe_reqs.load(Ordering::SeqCst), 1);

    // Pause, update config + drop deltas, then resume -> config replayed + recovery keyframe requested
    send_masked_binary(&mut sock, &[WS_CLIENT_PAUSE_TAG, 1]).await;
    tokio::time::sleep(Duration::from_millis(25)).await;
    assert!((sender)(encode_h264_config_frame(2880, 1800, &[1, 0x64, 0, 0x33])));
    assert!((sender)(encode_h264_chunk_frame(false, 1, &[0xAA; 64])));

    send_masked_binary(&mut sock, &[WS_CLIENT_PAUSE_TAG, 0]).await;
    let (_, cfg) = tokio::time::timeout(Duration::from_secs(2), read_ws_frame(&mut sock))
        .await
        .unwrap();
    assert_eq!(cfg[0], FRAME_TYPE_H264_CONFIG);
    assert_eq!(u16::from_le_bytes([cfg[1], cfg[2]]), 2880);
    assert_eq!(keyframe_reqs.load(Ordering::SeqCst), 2);

    assert!((sender)(encode_h264_chunk_frame(false, 2, &[0xBB; 64])));
    assert!((sender)(encode_h264_chunk_frame(true, 3, &[0xCC; 64])));
    let (_, kf) = tokio::time::timeout(Duration::from_secs(2), read_ws_frame(&mut sock))
        .await
        .unwrap();
    assert_eq!(kf[0], FRAME_TYPE_H264_CHUNK);
    assert_eq!(kf[1], 1);
    assert_eq!(u64::from_le_bytes(kf[2..10].try_into().unwrap()), 3);

    bridge.shutdown();
}
