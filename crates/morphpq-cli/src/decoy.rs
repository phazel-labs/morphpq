// Copyright (c) 2026 Phazel Labs.
// SPDX-License-Identifier: AGPL-3.0-or-later OR LicenseRef-MorphPQ-Commercial

//! Lightweight localhost HTTP/1.1 decoy server for Shell 2 Transparent Decoy Fallback tests & bench.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::{oneshot, Semaphore};
use tokio::task::JoinHandle;

pub const DEFAULT_DECOY_BODY: &str =
    "<!doctype html><html><head><title>Welcome</title></head><body><h1>200 OK - Static Decoy Origin</h1></body></html>\n";
/// Maximum concurrent client connections accepted by [`DecoyServerHandle`] (`DOS-07`).
pub const DEFAULT_DECOY_MAX_CONNS: usize = 256;
/// Read/write timeout per connection in [`DecoyServerHandle`] (`DOS-07`).
pub const DEFAULT_DECOY_IO_TIMEOUT: Duration = Duration::from_secs(5);

/// Handle to a running localhost decoy HTTP server; dropping or stopping shuts it down cleanly.
pub struct DecoyServerHandle {
    pub addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}

impl DecoyServerHandle {
    pub async fn spawn(bind_addr: SocketAddr) -> io::Result<Self> {
        Self::spawn_with_limits(bind_addr, DEFAULT_DECOY_MAX_CONNS, DEFAULT_DECOY_IO_TIMEOUT).await
    }

    /// Spawn a decoy server with explicit concurrency cap and per-I/O timeout (`DOS-07`).
    pub async fn spawn_with_limits(
        bind_addr: SocketAddr,
        max_conns: usize,
        io_timeout: Duration,
    ) -> io::Result<Self> {
        let listener = TcpListener::bind(bind_addr).await?;
        let addr = listener.local_addr()?;
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
        let conn_sem = Arc::new(Semaphore::new(max_conns.clamp(1, Semaphore::MAX_PERMITS)));

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut shutdown_rx => break,
                    accepted = listener.accept() => {
                        let Ok((mut stream, _peer)) = accepted else {
                            break;
                        };
                        let Ok(permit) = Arc::clone(&conn_sem).try_acquire_owned() else {
                            drop(stream);
                            continue;
                        };
                        tokio::spawn(async move {
                            let _permit = permit;
                            let mut req_buf = [0u8; 4096];
                            let Ok(Ok(n)) =
                                tokio::time::timeout(io_timeout, stream.read(&mut req_buf)).await
                            else {
                                return;
                            };
                            if n == 0 {
                                return;
                            }
                            let response = format!(
                                "HTTP/1.1 200 OK\r\n\
                                 Server: nginx/1.26.2\r\n\
                                 Content-Type: text/html; charset=utf-8\r\n\
                                 Content-Length: {}\r\n\
                                 Connection: close\r\n\r\n{}",
                                DEFAULT_DECOY_BODY.len(),
                                DEFAULT_DECOY_BODY
                            );
                            let _ = tokio::time::timeout(
                                io_timeout,
                                stream.write_all(response.as_bytes()),
                            )
                            .await;
                            let _ = tokio::time::timeout(io_timeout, stream.shutdown()).await;
                        });
                    }
                }
            }
        });

        Ok(Self {
            addr,
            shutdown_tx: Some(shutdown_tx),
            task: Some(task),
        })
    }

    pub async fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}

impl Drop for DecoyServerHandle {
    fn drop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::net::TcpStream;

    #[tokio::test]
    async fn decoy_enforces_concurrency_cap_and_io_timeout() {
        let decoy = DecoyServerHandle::spawn_with_limits(
            "127.0.0.1:0".parse().unwrap(),
            1,
            Duration::from_millis(120),
        )
        .await
        .unwrap();

        // 1st silent socket occupies the single concurrency permit.
        let slow = TcpStream::connect(decoy.addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(25)).await;

        // 2nd connection while permit is held must be dropped immediately.
        let mut excess = TcpStream::connect(decoy.addr).await.unwrap();
        let _ = excess.write_all(b"GET / HTTP/1.1\r\n\r\n").await;
        let mut buf = [0u8; 64];
        let res = tokio::time::timeout(Duration::from_millis(80), excess.read(&mut buf)).await;
        assert!(
            matches!(res, Ok(Ok(0)) | Ok(Err(_))),
            "connection exceeding DecoyServerHandle semaphore cap must be dropped"
        );

        // Wait past the 120ms I/O timeout so the stalled connection closes and releases the permit.
        tokio::time::sleep(Duration::from_millis(160)).await;
        drop(slow);

        // 3rd legitimate HTTP request succeeds cleanly after timeout recovery.
        let mut good = TcpStream::connect(decoy.addr).await.unwrap();
        good.write_all(b"GET / HTTP/1.1\r\nHost: decoy.local\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        let mut resp = Vec::new();
        good.read_to_end(&mut resp).await.unwrap();
        let text = String::from_utf8_lossy(&resp);
        assert!(text.starts_with("HTTP/1.1 200 OK"));
        assert!(text.contains(DEFAULT_DECOY_BODY));

        decoy.stop().await;
    }
}
