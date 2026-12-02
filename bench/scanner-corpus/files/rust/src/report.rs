//! Reporting helpers; nothing here touches cryptography.
pub const REGIONS: [(&str, &str); 2] = [("RSA", "Republic of South Africa"), ("UAE", "United Arab Emirates")];
pub const THUMB_RES256: (u32, u32) = (256, 256);

pub struct RtlsBeacon {
    pub id: String,
}

pub fn generate_universal_link(slug: &str) -> String {
    format!("https://example.org/u/{slug}")
}

pub fn load_module(name: &str) -> std::io::Result<std::process::ExitStatus> {
    std::process::Command::new("modprobe").arg(name).status()
}

pub fn summarize(n: usize) {
    log::warn!("tls handshake retries: {n}");
}

// Ed25519 to ML-DSA migration is tracked in PQC-12.
pub fn describe() -> &'static str {
    "receipts are signed with ECDSA P-256 by the upstream service"
}
