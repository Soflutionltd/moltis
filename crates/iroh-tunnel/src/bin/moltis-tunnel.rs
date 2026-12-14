//! Standalone gateway side of the iroh tunnel.
//!
//! `moltis-tunnel serve` forwards paired devices to the local gateway port;
//! `moltis-tunnel pair` shows a one-time QR code for the mobile app.

use std::{net::SocketAddr, path::PathBuf, time::Duration};

use {
    anyhow::{Context, Result, bail},
    clap::{Parser, Subcommand},
    moltis_iroh_tunnel::server::{DEFAULT_PAIRING_TTL, KeyIssuer, ServerFiles, serve},
    qrcode::{QrCode, render::svg},
};

#[derive(Parser)]
#[command(
    name = "moltis-tunnel",
    about = "Peer-to-peer tunnel for the Moltis mobile apps"
)]
struct Cli {
    /// Directory holding the tunnel identity and the paired devices.
    #[arg(long, env = "MOLTIS_TUNNEL_DIR", global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Forward paired devices to the gateway port.
    Serve {
        /// Local gateway address, for example 127.0.0.1:57791.
        #[arg(long)]
        target: SocketAddr,
        /// Moltis executable used to give each new device its own API key,
        /// so the phone needs no password. Without it, the phone logs in.
        #[arg(long)]
        moltis_bin: Option<PathBuf>,
    },
    /// Create a one-time pairing code and print it as a QR code.
    Pair {
        /// Name shown on the phone.
        #[arg(long, default_value = "Moltis")]
        name: String,
        /// Gateway CA certificate (PEM) the app should trust. Omit for plain HTTP.
        #[arg(long)]
        ca: Option<PathBuf>,
        /// Also write the QR code as an SVG file.
        #[arg(long)]
        svg: Option<PathBuf>,
        /// Validity of the code, in minutes.
        #[arg(long, default_value_t = DEFAULT_PAIRING_TTL.as_secs() / 60)]
        minutes: u64,
    },
    /// List paired devices.
    Devices,
    /// Remove a paired device.
    Revoke {
        id: String,
        #[arg(long, env = "MOLTIS_BIN")]
        moltis_bin: Option<PathBuf>,
    },
}

fn default_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME").context("HOME is not set")?;
    Ok(PathBuf::from(home).join(".moltis").join("tunnel"))
}

fn read_ca(path: &PathBuf) -> Result<Vec<u8>> {
    let pem = std::fs::read(path).with_context(|| format!("reading {}", path.display()))?;
    let mut reader = std::io::Cursor::new(pem);
    let cert = rustls_pemfile::certs(&mut reader)
        .next()
        .context("no certificate in the CA file")?
        .context("unreadable CA certificate")?;
    Ok(cert.to_vec())
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "info,iroh=warn,noq=warn".into()),
        )
        .init();
    let cli = Cli::parse();
    let files = ServerFiles::new(match cli.data_dir {
        Some(dir) => dir,
        None => default_dir()?,
    });

    match cli.command {
        Command::Serve { target, moltis_bin } => {
            serve(
                files,
                target,
                moltis_bin.map(|moltis_bin| KeyIssuer { moltis_bin }),
            )
            .await?
        },
        Command::Pair {
            name,
            ca,
            svg: svg_path,
            minutes,
        } => {
            let ca_der = ca.as_ref().map(read_ca).transpose()?;
            let scheme = if ca_der.is_some() {
                "https"
            } else {
                "http"
            };
            let payload = files.create_pairing(
                &name,
                scheme,
                ca_der.as_deref(),
                Duration::from_secs(minutes.saturating_mul(60)),
            )?;
            let code = QrCode::new(payload.to_json()?.as_bytes()).context("QR code too large")?;
            println!(
                "{}",
                code.render::<qrcode::render::unicode::Dense1x2>()
                    .quiet_zone(true)
                    .build()
            );
            if let Some(path) = svg_path {
                let image = code
                    .render::<svg::Color<'_>>()
                    .min_dimensions(480, 480)
                    .build();
                std::fs::write(&path, image)
                    .with_context(|| format!("writing {}", path.display()))?;
                println!("QR code saved to {}", path.display());
            }
            println!("Scan it in the Moltis app within {minutes} minutes. It works once.");
        },
        Command::Devices => {
            let devices = files.devices_list()?;
            if devices.is_empty() {
                println!("No paired device.");
            }
            for device in devices {
                println!("{}  {}", device.id, device.name);
            }
        },
        Command::Revoke { id, moltis_bin } => {
            let issuer = moltis_bin.map(|moltis_bin| KeyIssuer { moltis_bin });
            if !files.revoke_with_key(&id, issuer.as_ref()).await? {
                bail!("no paired device with id {id}");
            }
            println!("Device {id} removed.");
        },
    }
    Ok(())
}
