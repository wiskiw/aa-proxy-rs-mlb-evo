//! `--tls-bench`: measure the per-MiB cost of each MITM TLS suite on this CPU.
//!
//! For every backend and suite, a server (HU side) and a client (MD side) are
//! built with the real `ssl_builder` and the real certificates, handshaken in
//! memory, and then 16 KiB records are pushed one way. This is the same code
//! path the proxy uses per packet: record framing, `SslMemBuf` copies and the
//! crypto library linked into this binary.

use crate::mitm::ProxyType;
use crate::ssl::{ssl_builder, AaConnection, SslMemBuf, TlsBackend};
use std::time::{Duration, Instant};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error + Send + Sync>>;

pub const SUITES: [&str; 3] = [
    "ECDHE-RSA-AES128-GCM-SHA256",
    "ECDHE-RSA-AES256-GCM-SHA384",
    "ECDHE-RSA-CHACHA20-POLY1305",
];

pub struct BenchResult {
    pub backend: &'static str,
    pub negotiated: String,
    pub mib: f64,
    pub encrypt: Duration,
    pub decrypt: Duration,
}

impl std::fmt::Display for BenchResult {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ms = |d: Duration| d.as_secs_f64() * 1000.0 / self.mib;
        let rate = |d: Duration| self.mib / d.as_secs_f64();
        write!(
            f,
            "{:8} {:45} enc {:7.2} MiB/s ({:6.1} ms/MiB)  dec {:7.2} MiB/s ({:6.1} ms/MiB)  enc+dec {:6.1} ms/MiB",
            self.backend,
            self.negotiated,
            rate(self.encrypt),
            ms(self.encrypt),
            rate(self.decrypt),
            ms(self.decrypt),
            ms(self.encrypt) + ms(self.decrypt),
        )
    }
}

fn handshake(
    cli: &mut AaConnection,
    cli_buf: &mut SslMemBuf,
    srv: &mut AaConnection,
    srv_buf: &mut SslMemBuf,
) -> Result<()> {
    for _ in 0..32 {
        let c_hs = cli.process(cli_buf)?;
        let out = cli_buf.drain_outgoing();
        if !out.is_empty() {
            srv_buf.feed_incoming(&out);
        }
        let s_hs = srv.process(srv_buf)?;
        let out = srv_buf.drain_outgoing();
        if !out.is_empty() {
            cli_buf.feed_incoming(&out);
        }
        if !c_hs && !s_hs {
            return Ok(());
        }
    }
    Err("handshake did not finish".into())
}

/// Benchmark one backend/suite pair with `mib` MiB of 16 KiB records.
pub fn bench_one(
    backend: TlsBackend,
    suite: &str,
    keys_path: &str,
    mib: usize,
) -> Result<BenchResult> {
    let (mut srv, mut srv_buf) = ssl_builder(backend, ProxyType::HeadUnit, keys_path, suite)?;
    let (mut cli, mut cli_buf) = ssl_builder(backend, ProxyType::MobileDevice, keys_path, suite)?;
    handshake(&mut cli, &mut cli_buf, &mut srv, &mut srv_buf)?;

    let payload = vec![0xA5u8; 16 * 1024];
    let records = mib * 64;
    let mut encrypt = Duration::ZERO;
    let mut decrypt = Duration::ZERO;
    for _ in 0..records {
        let t = Instant::now();
        cli.encrypt(&payload, &mut cli_buf)?;
        let wire = cli_buf.drain_outgoing();
        encrypt += t.elapsed();

        let t = Instant::now();
        let plain = srv.decrypt(&wire, &mut srv_buf)?;
        decrypt += t.elapsed();
        if plain.len() != payload.len() {
            return Err(format!("decrypted {} of {} bytes", plain.len(), payload.len()).into());
        }
    }
    Ok(BenchResult {
        backend: backend.as_str(),
        negotiated: cli.cipher_suite().to_string(),
        mib: mib as f64,
        encrypt,
        decrypt,
    })
}

/// Run every backend × suite and print one line each.
pub fn run(keys_path: &str, mib: usize) {
    let backends = [
        #[cfg(feature = "openssl-backend")]
        TlsBackend::OpenSsl,
        TlsBackend::Rustls,
    ];
    println!("tls-bench: {mib} MiB per case, 16 KiB records, keys in {keys_path}");
    for backend in backends {
        for suite in SUITES {
            match bench_one(backend, suite, keys_path, mib) {
                Ok(r) => println!("{r}"),
                Err(e) => println!("{:8} {:45} FAILED: {e}", backend.as_str(), suite),
            }
        }
    }
}
