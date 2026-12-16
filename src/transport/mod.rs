pub mod ech;
pub mod fingerprint;
pub mod grpc;
pub mod httpupgrade;
pub mod reality;
pub mod tls;
pub mod vision;
pub mod ws;

use crate::address::Target;
use crate::config::StreamSettings;
use crate::stream::{boxed, BoxStream};
use anyhow::{bail, Context, Result};
use std::sync::Arc;
use tokio::net::TcpStream;

fn alpn_for(network: &str) -> &'static [&'static str] {
    match network {
        "grpc" => &["h2"],
        "ws" | "httpupgrade" => &["http/1.1"],
        _ => &[],
    }
}

pub async fn connect(server: &Target, settings: Option<&StreamSettings>) -> Result<BoxStream> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    let network = s.network();
    let security = s.security();

    if security == "reality" {
        let reality_settings = s
            .reality_settings
            .as_ref()
            .context("stream security \"reality\" requires realitySettings")?;
        let stream = reality::connect(server, reality_settings).await?;
        let tls_sni = if reality_settings.server_name.is_empty() {
            server.address.to_string()
        } else {
            reality_settings.server_name.clone()
        };
        let server_host = server.address.to_string();
        return match network {
            "tcp" | "raw" => Ok(stream),
            "ws" => ws::connect(stream, s.ws_settings.as_ref(), &tls_sni, &server_host).await,
            "httpupgrade" => {
                httpupgrade::connect(
                    stream,
                    s.httpupgrade_settings.as_ref(),
                    &tls_sni,
                    &server_host,
                )
                .await
            }
            "grpc" => {
                grpc::connect(
                    stream,
                    s.grpc_settings.as_ref(),
                    &tls_sni,
                    &server_host,
                    true,
                )
                .await
            }
            other => bail!("transport network \"{other}\" is not supported by this build"),
        };
    }

    let addr = server.resolve().await?;
    let tcp = TcpStream::connect(addr)
        .await
        .with_context(|| format!("TCP connect to {server} ({addr}) failed"))?;
    let _ = tcp.set_nodelay(true);
    let mut stream: BoxStream = boxed(tcp);

    let mut tls_sni = String::new();
    if security == "tls" {
        let tls = s.tls_settings.clone().unwrap_or_default();
        tls_sni = if !tls.server_name.is_empty() {
            tls.server_name.clone()
        } else {
            server.address.to_string()
        };
        stream = tls::connect(stream, &tls_sni, &tls, alpn_for(network)).await?;
    } else if security != "none" && !security.is_empty() {
        bail!("security \"{security}\" is not supported by this build (TLS only)");
    }

    let server_host = server.address.to_string();
    match network {
        "tcp" | "raw" => Ok(stream),
        "ws" => ws::connect(stream, s.ws_settings.as_ref(), &tls_sni, &server_host).await,
        "httpupgrade" => {
            httpupgrade::connect(
                stream,
                s.httpupgrade_settings.as_ref(),
                &tls_sni,
                &server_host,
            )
            .await
        }
        "grpc" => {
            grpc::connect(
                stream,
                s.grpc_settings.as_ref(),
                &tls_sni,
                &server_host,
                security == "tls",
            )
            .await
        }
        other => bail!("transport network \"{other}\" is not supported by this build"),
    }
}

pub async fn accept(stream: BoxStream, settings: Option<&StreamSettings>) -> Result<BoxStream> {
    let defaults = StreamSettings::default();
    let s = settings.unwrap_or(&defaults);
    let network = s.network();
    let security = s.security();
    let mut stream = stream;
    if security == "reality" {
        let reality_settings = s
            .reality_settings
            .as_ref()
            .context("stream security \"reality\" requires realitySettings")?;
        stream = reality::accept(stream, reality_settings).await?;
    } else if security == "tls" {
        let tls = s.tls_settings.clone().unwrap_or_default();
        let config = tls::build_server_config(&tls, alpn_for(network))?;
        stream = tls::accept(stream, Arc::new(config)).await?;
    } else if security != "none" && !security.is_empty() {
        bail!("server security \"{security}\" is not supported by this build (TLS only)");
    }
    match network {
        "tcp" | "raw" => Ok(stream),
        "ws" => ws::accept(stream, s.ws_settings.as_ref()).await,
        "httpupgrade" => httpupgrade::accept(stream, s.httpupgrade_settings.as_ref()).await,
        "grpc" => grpc::accept(stream, s.grpc_settings.as_ref()).await,
        other => bail!("transport network \"{other}\" is not supported by this build"),
    }
}
