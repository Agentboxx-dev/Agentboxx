use agentbox_verifier_core::{decode_hex_32, sha256_hex, GENESIS};
use anyhow::{anyhow, ensure, Result};
use ed25519_dalek::{Signer, SigningKey};
use hmac::{Hmac, Mac};
use serde_json::{json, Value};
use sha2::Sha256;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}
fn random<const N: usize>() -> Result<[u8; N]> {
    let mut bytes = [0; N];
    File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}
fn create(path: &Path) -> Result<File> {
    Ok(OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?)
}
fn read_key(path: &Path) -> Result<[u8; 32]> {
    decode_hex_32(&fs::read_to_string(path)?).map_err(|_| anyhow!("invalid signing key"))
}
pub struct Log {
    pub id: String,
    file: File,
    path: PathBuf,
    key: [u8; 32],
    signer: Option<SigningKey>,
    seq: u64,
    prev: String,
    start: u64,
}
impl Log {
    pub fn open(args: &crate::Args) -> Result<Self> {
        let home = PathBuf::from(std::env::var_os("HOME").ok_or(anyhow!("HOME missing"))?)
            .join(".agentbox");
        let key = if let Some(p) = &args.key_file {
            read_key(p)?
        } else {
            let p = home.join("key");
            if !p.try_exists()? {
                fs::create_dir_all(&home)?;
                let k = random::<32>()?;
                create(&p)?.write_all(hex::encode(k).as_bytes())?;
            }
            read_key(&p)?
        };
        let signer = args
            .receipt_key
            .as_deref()
            .map(read_key)
            .transpose()?
            .map(|b| SigningKey::from_bytes(&b));
        let id = hex::encode(random::<16>()?);
        let path = args
            .log
            .clone()
            .unwrap_or_else(|| home.join("runs").join(format!("{id}.ndjson")));
        ensure!(
            path.extension().is_some_and(|s| s == "ndjson"),
            "expected .ndjson"
        );
        for ext in ["manifest.json", "receipt.json"] {
            ensure!(!path.with_extension(ext).try_exists()?, "sidecar exists");
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = create(&path)?;
        eprintln!("agentbox-run log: {}", path.display());
        let mut log = Self {
            id,
            file,
            path,
            key,
            signer,
            seq: 0,
            prev: GENESIS.into(),
            start: now(),
        };
        log.event("session.start",json!({"session_id":log.id,"isolation":{"backend":"local","proxy_requested":!args.allow_host.is_empty()}}))?;
        Ok(log)
    }
    fn mac(&self, bytes: &[u8]) -> String {
        let mut h = Hmac::<Sha256>::new_from_slice(&self.key).expect("fixed key length");
        h.update(bytes);
        hex::encode(h.finalize().into_bytes())
    }
    // serde_json sorts object keys by default. Use integer seconds to avoid float round-trip differences.
    pub fn event(&mut self, kind: &str, data: Value) -> Result<()> {
        let seq = self.seq + 1;
        let event = json!({"schema_version":"0.1","event_id":format!("{}-{seq}",self.id),"seq":seq,"ts":now(),"event_type":kind,"data":data});
        let hash = sha256_hex(
            format!("{}{}", self.prev, sha256_hex(&serde_json::to_vec(&event)?)).as_bytes(),
        );
        let record = json!({"event":event,"prev_hash":self.prev,"hash":hash,"sig":self.mac(hash.as_bytes())});
        writeln!(self.file, "{record}")?;
        self.file.sync_data()?;
        self.prev = hash;
        self.seq = seq;
        Ok(())
    }
    pub fn close(mut self, reason: &str) -> Result<()> {
        let mut end = json!({"reason":reason,"steps":1});
        if self.signer.is_none() {
            end["receipt_created"] = json!(false);
            end["receipt_skipped_reason"] = json!("no_ed25519_key");
        }
        self.event("session.end", end)?;
        let name = self.path.file_name().unwrap().to_string_lossy();
        let payload = json!({"log":name,"records":self.seq,"final_hash":self.prev});
        let manifest = json!({"sig":self.mac(&serde_json::to_vec(&payload)?),"payload":payload});
        writeln!(
            create(&self.path.with_extension("manifest.json"))?,
            "{manifest}"
        )?;
        if let Some(sk) = self.signer {
            let pk = sk.verifying_key().to_bytes();
            let payload = json!({"version":1,"session_id":self.id,"log":name,"record_count":self.seq,"final_hash":self.prev,"key_id":format!("sha256:{}",&sha256_hex(&pk)[..16]),"public_key":hex::encode(pk),"started_at":self.start,"closed_at":now()});
            let signature = hex::encode(sk.sign(&serde_json::to_vec(&payload)?).to_bytes());
            writeln!(
                create(&self.path.with_extension("receipt.json"))?,
                "{}",
                json!({"payload":payload,"signature":signature})
            )?;
        }
        Ok(())
    }
}
