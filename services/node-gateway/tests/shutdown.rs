//! Shutdown with live SSE streams (Task 013 required test 12).
//!
//! With three connected SSE clients, a SIGTERM completes within
//! `GATEWAY_SHUTDOWN_TIMEOUT_MS`, the streams end, and the bound port is free
//! afterwards. This test must fail if the graceful-shutdown deadline is removed
//! (an SSE response is an in-flight request forever, so a naive graceful
//! shutdown with a connected client never returns).
//!
//! Uses `std::process` (the frozen tokio feature list has no `process`), with
//! the blocking `wait` moved to the blocking pool.

mod common;

use common::SseClient;
use std::time::{Duration, Instant};

async fn free_port() -> u16 {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    drop(l);
    port
}

async fn port_open(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_ok()
}

fn spawn_gateway(port: u16, shutdown_ms: u64, dead_rpc: u16) -> std::process::Child {
    let bin = env!("CARGO_BIN_EXE_node-gateway");
    std::process::Command::new(bin)
        .env("VAULT_NETWORK", "regtest")
        .env("VAULT_BIND", "127.0.0.1")
        .env("VAULT_PORT", port.to_string())
        .env("GATEWAY_SHUTDOWN_TIMEOUT_MS", shutdown_ms.to_string())
        // No node: the observer's polls fail harmlessly.
        .env("GATEWAY_RPC_URL", format!("http://127.0.0.1:{dead_rpc}/"))
        .env("GATEWAY_RPC_TIMEOUT_MS", "500")
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("spawn gateway")
}

async fn wait_for_bind(port: u16) {
    for _ in 0..100 {
        if port_open(port).await {
            return;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    panic!("gateway did not bind port {port}");
}

async fn wait_for_exit(
    mut child: std::process::Child,
) -> (std::process::ExitStatus, std::time::Duration) {
    let start = Instant::now();
    // Move the blocking wait to the blocking pool.
    let status = tokio::task::spawn_blocking(move || child.wait())
        .await
        .expect("wait task")
        .expect("child wait");
    (status, start.elapsed())
}

#[tokio::test]
async fn sigterm_with_three_sse_clients_exits_within_deadline_and_frees_the_port() {
    let port = free_port().await;
    let dead_rpc = free_port().await;
    let shutdown_ms = 1500u64;
    let child = spawn_gateway(port, shutdown_ms, dead_rpc);
    wait_for_bind(port).await;

    // Attach three SSE clients and read the retry frame so each is streaming.
    let base = format!("http://127.0.0.1:{port}");
    let mut clients = Vec::new();
    for _ in 0..3 {
        let mut c = SseClient::connect(&base, "/v1/events", &[]).await.unwrap();
        assert_eq!(c.status(), 200);
        let _ = c.next_event(Duration::from_secs(2)).await.unwrap();
        clients.push(c);
    }

    // Send SIGTERM (POSIX userland `kill`; the lifecycle harness relies on the
    // same tool, so no libc/nix dependency here).
    let pid = child.id();
    let _ = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .expect("kill -TERM");

    let (status, elapsed) = wait_for_exit(child).await;
    let exit_ms = elapsed.as_millis();
    assert_eq!(
        status.code(),
        Some(0),
        "signal-initiated shutdown must exit 0 (not be killed by the signal)"
    );
    assert!(
        exit_ms < (shutdown_ms as u128) + 1000,
        "exit took {exit_ms}ms, expected within shutdown deadline {shutdown_ms}ms"
    );

    // The SSE streams must end (channels closed server-side).
    for c in clients.iter_mut() {
        let ended = matches!(
            c.next_event(Duration::from_secs(3)).await,
            Ok(None) | Err(_)
        );
        assert!(ended, "SSE stream must end on shutdown");
    }

    // The bound port must be free after the process exits.
    let mut free = false;
    for _ in 0..50 {
        if !port_open(port).await {
            free = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(free, "port {port} must be free after shutdown");
}

#[tokio::test]
async fn unsignalled_gateway_outlives_the_shutdown_deadline() {
    // Regression: the hard deadline must be armed only when a shutdown signal
    // arrives, NOT from process start. An unsignalled gateway must still be
    // serving after well past GATEWAY_SHUTDOWN_TIMEOUT_MS.
    let port = free_port().await;
    let dead_rpc = free_port().await;
    let shutdown_ms = 1200u64;
    let mut child = spawn_gateway(port, shutdown_ms, dead_rpc);
    wait_for_bind(port).await;

    // Wait far beyond the (short) shutdown deadline with no signal sent.
    tokio::time::sleep(Duration::from_millis(shutdown_ms * 3 + 800)).await;

    assert!(
        port_open(port).await,
        "unsignalled gateway must outlive the shutdown deadline"
    );
    assert_eq!(
        child.try_wait().unwrap(),
        None,
        "process must still be running"
    );

    // Then a SIGTERM still completes the frozen lifecycle.
    let pid = child.id();
    let _ = std::process::Command::new("kill")
        .arg("-TERM")
        .arg(pid.to_string())
        .status()
        .expect("kill -TERM");
    let (status, elapsed) = wait_for_exit(child).await;
    assert_eq!(status.code(), Some(0));
    assert!(
        elapsed.as_millis() < (shutdown_ms as u128) + 1000,
        "post-signal exit must still respect the deadline"
    );
}

#[tokio::test]
async fn sigkill_frees_the_port() {
    let port = free_port().await;
    let dead_rpc = free_port().await;
    let child = spawn_gateway(port, 5000, dead_rpc);
    wait_for_bind(port).await;
    let pid = child.id();
    let _ = std::process::Command::new("kill")
        .arg("-KILL")
        .arg(pid.to_string())
        .status();
    let _ = wait_for_exit(child).await;
    let mut free = false;
    for _ in 0..50 {
        if !port_open(port).await {
            free = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    assert!(free, "port {port} must be free after SIGKILL");
}
