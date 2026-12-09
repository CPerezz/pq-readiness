//! Ed25519 signatures over the exact bytes of `manifest.json`. The key file holds the 32-byte seed in hex; the
//! public key is what clients pin.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::io::Read;
use std::path::Path;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Result<Vec<u8>, String> {
    let s = s.trim().trim_start_matches("0x");
    if s.len() % 2 != 0 || !s.is_ascii() {
        return Err("not hex".into());
    }
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).map_err(|_| "not hex".to_string())).collect()
}

fn signing_key(path: &Path) -> Result<SigningKey, String> {
    let seed = unhex(&std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?)?;
    let seed: [u8; 32] = seed.try_into().map_err(|_| "a signing key is 32 bytes of hex")?;
    Ok(SigningKey::from_bytes(&seed))
}

/// Writes a new key (mode 0600) and returns its public key in hex.
pub fn keygen(path: &Path) -> Result<String, String> {
    if path.exists() {
        return Err(format!("{} exists; not overwriting a key", path.display()));
    }
    let mut seed = [0u8; 32];
    std::fs::File::open("/dev/urandom").and_then(|mut f| f.read_exact(&mut seed)).map_err(|e| e.to_string())?;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(|e| e.to_string())?;
    std::io::Write::write_all(&mut f, hex(&seed).as_bytes()).map_err(|e| e.to_string())?;
    Ok(hex(SigningKey::from_bytes(&seed).verifying_key().as_bytes()))
}

pub fn public_key(path: &Path) -> Result<String, String> {
    Ok(hex(signing_key(path)?.verifying_key().as_bytes()))
}

/// The signature of `msg`, as 128 hex characters.
pub fn sign(path: &Path, msg: &[u8]) -> Result<Vec<u8>, String> {
    Ok(hex(&signing_key(path)?.sign(msg).to_bytes()).into_bytes())
}

pub fn verify(pubkey_hex: &str, msg: &[u8], sig_hex: &[u8]) -> Result<(), String> {
    let pk: [u8; 32] = unhex(pubkey_hex)?.try_into().map_err(|_| "a public key is 32 bytes")?;
    let sig: [u8; 64] = unhex(std::str::from_utf8(sig_hex).map_err(|_| "signature is not text")?)?.try_into().map_err(|_| "a signature is 64 bytes")?;
    VerifyingKey::from_bytes(&pk)
        .map_err(|e| e.to_string())?
        .verify(msg, &Signature::from_bytes(&sig))
        .map_err(|_| "manifest signature does not verify".to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn signs_and_refuses_tampering() {
        let dir = std::env::temp_dir().join(format!("pqready-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let k = dir.join("key");
        let _ = std::fs::remove_file(&k);
        let pk = super::keygen(&k).unwrap();
        let sig = super::sign(&k, b"manifest").unwrap();
        assert!(super::verify(&pk, b"manifest", &sig).is_ok());
        assert!(super::verify(&pk, b"manifest!", &sig).is_err());
        assert!(super::keygen(&k).is_err());
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
