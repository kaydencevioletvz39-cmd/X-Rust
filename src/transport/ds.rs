//! DomainSocket transport (`network: "ds"` / `"domainsocket"`).
//!
//! On Unix this is an AF_UNIX stream socket. `abstract: true` uses the Linux
//! abstract namespace (the configured path is prefixed with a NUL byte). On
//! Windows the path is a named pipe (`\\.\pipe\...`).

use crate::config::{DsSettings, StreamSettings};
use crate::stream::{boxed, BoxStream};
use crate::transport::ConnHandler;
use anyhow::{bail, Context, Result};
use std::net::SocketAddr;
use tokio::sync::watch;
use tokio::task::JoinHandle;

fn ds_settings(settings: &StreamSettings) -> DsSettings {
    settings.ds_settings.clone().unwrap_or_default()
}

fn socket_path(ds: &DsSettings) -> String {
    if ds.abstract_ns && cfg!(target_os = "linux") {
        format!("\0{}", ds.path)
    } else {
        ds.path.clone()
    }
}

pub async fn connect(settings: &StreamSettings) -> Result<BoxStream> {
    let ds = ds_settings(settings);
    if ds.path.trim().is_empty() {
        bail!("transport \"ds\" requires dsSettings.path");
    }
    let path = socket_path(&ds);
    #[cfg(unix)]
    {
        let stream = tokio::net::UnixStream::connect(&path)
            .await
            .with_context(|| format!("connect domain socket {path:?}"))?;
        Ok(boxed(stream))
    }
    #[cfg(windows)]
    {
        let stream = tokio::net::windows::named_pipe::ClientOptions::new()
            .open(&path)
            .with_context(|| format!("connect named pipe {path}"))?;
        Ok(boxed(stream))
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        bail!("domain socket transport is not supported on this platform")
    }
}

/// Binds the domain socket and spawns the accept loop.
pub async fn listen(
    settings: &StreamSettings,
    mut shutdown: watch::Receiver<bool>,
    on_conn: ConnHandler,
) -> Result<JoinHandle<()>> {
    let ds = ds_settings(settings);
    if ds.path.trim().is_empty() {
        bail!("transport \"ds\" requires dsSettings.path");
    }
    let path = socket_path(&ds);
    #[cfg(unix)]
    {
        if !ds.abstract_ns {
            let _ = std::fs::remove_file(&path);
        }
        let listener = tokio::net::UnixListener::bind(&path)
            .with_context(|| format!("bind domain socket {path:?}"))?;
        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() { break; }
                    }
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((stream, _)) => on_conn(boxed(stream)),
                            Err(e) => {
                                tracing::warn!("accept on domain socket failed: {e}");
                                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
        });
        Ok(task)
    }
    #[cfg(windows)]
    {
        use tokio::net::windows::named_pipe::ServerOptions;
        let mut first = Some(
            ServerOptions::new()
                .first_pipe_instance(true)
                .create(&path)
                .with_context(|| format!("create named pipe {path}"))?,
        );
        let task = tokio::spawn(async move {
            loop {
                let server = match first.take() {
                    Some(s) => s,
                    None => match ServerOptions::new().create(&path) {
                        Ok(s) => s,
                        Err(e) => {
                            tracing::warn!("create named pipe instance failed: {e}");
                            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                            continue;
                        }
                    },
                };
                tokio::select! {
                    changed = shutdown.changed() => {
                        if changed.is_err() || *shutdown.borrow() { break; }
                    }
                    connected = server.connect() => {
                        if let Err(e) = connected {
                            tracing::warn!("named pipe connect failed: {e}");
                            continue;
                        }
                        on_conn(boxed(server));
                    }
                }
            }
        });
        Ok(task)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (shutdown, on_conn);
        bail!("domain socket transport is not supported on this platform")
    }
}

/// Domain sockets are not bound to a TCP address.
pub fn placeholder_addr() -> SocketAddr {
    SocketAddr::from(([0, 0, 0, 0], 0))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[cfg(windows)]
    fn unique_path() -> String {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!(r"\\.\pipe\xrust-ds-test-{}-{n}", std::process::id())
    }

    #[cfg(unix)]
    fn unique_path() -> String {
        let n = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        format!("/tmp/xrust-ds-test-{}-{n}.sock", std::process::id())
    }

    #[cfg(any(unix, windows))]
    #[tokio::test]
    async fn domain_socket_roundtrip() {
        let path = unique_path();
        let settings: StreamSettings = serde_json::from_str(&format!(
            r#"{{"network":"ds","dsSettings":{{"path":{}}}}}"#,
            serde_json::to_string(&path).unwrap()
        ))
        .unwrap();
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<BoxStream>();
        let (shutdown_tx, shutdown_rx) = watch::channel(false);
        let task = listen(
            &settings,
            shutdown_rx,
            Box::new(move |s| {
                let _ = tx.send(s);
            }),
        )
        .await
        .expect("bind domain socket");
        let mut client = connect(&settings).await.expect("connect domain socket");
        let mut server = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("accept timed out")
            .expect("accept channel closed");
        client.write_all(b"hello domain socket").await.unwrap();
        client.flush().await.unwrap();
        let mut buf = [0u8; 19];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"hello domain socket");
        server.write_all(b"reply").await.unwrap();
        server.flush().await.unwrap();
        let mut reply = [0u8; 5];
        client.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"reply");
        drop(client);
        drop(server);
        let _ = shutdown_tx.send(true);
        let _ = task.await;
    }
}
