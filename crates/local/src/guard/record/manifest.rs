//! The only admitted components in v1 are the two G2 pins with built-in
//! rules. A supplier may renew or revoke these pins, never substitute an
//! arbitrary executable, URL, local config, or alternate rule set.
use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use concierge_core::{
    digest::{digest, valid_digest},
    read_json,
};
use ed25519_dalek::{Signature, Signer, VerifyingKey};
use serde_json::{Value, json};

const DOMAIN: &[u8] = b"osv-concierge/guard-approval/v1\0";
const SIGNATURE: Issue = Error("approval_signature");
const LIMIT: usize = 8192;

impl Tool {
    // G2, extracted executables for this platform. The corresponding release
    // publication and asset creation timestamps below are UTC Unix seconds.
    pub(in crate::guard) fn size(self) -> u64 {
        match self {
            Self::Secret if crate::guard::LINUX => 21_958_840,
            Self::Docker if crate::guard::LINUX => 177_332_384,
            Self::Secret => 21_324_882,
            Self::Docker => 169_453_970,
        }
    }

    fn published(self) -> u64 {
        match self {
            Self::Secret => 1_774_059_478,
            Self::Docker => 1_796_122_481,
        }
    }

    fn manifest(self, approval: Approval) -> Result<Value> {
        let (version, asset, created, rules) = match self {
            Self::Secret => (
                "8.30.1",
                if crate::guard::LINUX {
                    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
                } else {
                    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_darwin_arm64.tar.gz"
                },
                1_774_059_223,
                json!({"policy":concierge_core::guard::GITLEAKS_POLICY,"config_sha256":digest(super::super::STANDARD)}),
            ),
            Self::Docker => (
                "0.77.0",
                if crate::guard::LINUX {
                    "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
                } else {
                    "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_macOS-ARM64.tar.gz"
                },
                if crate::guard::LINUX {
                    1_796_122_458
                } else {
                    1_796_122_453
                },
                json!({"policy":"trivy-0.77.0-embedded","scanner":"dockerfile"}),
            ),
        };
        Ok(json!({
            "version": version, "source": asset, "asset_created_at": created,
            "published_at": self.published(), "bytes": self.size(), "sha256": self.pin()?,
            "binary": approval.binary.json(), "rules": approval.rules.json(),
            "embedded_rules": rules, "revoked_at": approval.revoked,
        }))
    }
}

impl Review {
    fn json(self) -> Value {
        json!({"checked_at": self.checked, "expires_at": self.expires})
    }

    fn parse(value: &Value, published: u64, issued: u64) -> Result<Self> {
        let checked = value["checked_at"].as_u64().ok_or(INVALID)?;
        let expires = value["expires_at"].as_u64().ok_or(INVALID)?;
        if checked < published
            || checked > issued
            || expires <= checked
            || expires - checked > PERIOD
        {
            return Err(INVALID);
        }
        Ok(Self { checked, expires })
    }
}

impl Approval {
    fn parse(tool: Tool, value: &Value, issued: u64) -> Result<Self> {
        let binary = Review::parse(&value["binary"], tool.published(), issued)?;
        let rules = Review::parse(&value["rules"], tool.published(), issued)?;
        let revoked = value["revoked_at"].as_u64();
        if revoked.is_some_and(|at| at > issued || at < binary.checked.max(rules.checked)) {
            return Err(INVALID);
        }
        Ok(Self {
            binary,
            rules,
            revoked,
        })
    }
}

fn message(payload: &Value) -> Vec<u8> {
    [DOMAIN, payload.to_string().as_bytes()].concat()
}

fn decode<const N: usize>(value: &Value) -> Result<[u8; N]> {
    STANDARD
        .decode(value.as_str().ok_or(SIGNATURE)?)
        .map_err(|_| SIGNATURE)?
        .try_into()
        .map_err(|_| SIGNATURE)
}

impl Record {
    fn payload(&self) -> Result<Value> {
        let mut payload = json!({
            "schema": "osv-concierge/guard-approval/v1",
            "os": std::env::consts::OS, "arch": std::env::consts::ARCH,
            "key": STANDARD.encode(self.key), "key_revoked_at": self.key_revoked,
            "seq": self.seq, "previous": self.previous, "issued_at": self.issued,
            "action": self.action(),
            "gitleaks": Tool::Secret.manifest(self.gitleaks)?,
            "trivy": Tool::Docker.manifest(self.trivy)?,
        });
        if let Some(lifecycle) = self.lifecycle.payload() {
            payload["lifecycle"] = lifecycle;
        }
        Ok(payload)
    }

    pub(in crate::guard) fn sign(&self, key: &SigningKey) -> Result<Vec<u8>> {
        let payload = self.payload()?;
        let signature = key.sign(&message(&payload));
        Ok(
            json!({"payload": payload, "signature": STANDARD.encode(signature.to_bytes())})
                .to_string()
                .into_bytes(),
        )
    }

    pub fn decode(bytes: &[u8], now: u64) -> Result<Self> {
        if bytes.len() > LIMIT {
            return Err(INVALID);
        }
        let envelope = read_json(bytes).map_err(|_| INVALID)?;
        // Require one encoding even for the unsigned wrapper. Reformatting
        // must not produce an equivalent signature with a different head ID.
        if envelope.as_object().is_none_or(|o| o.len() != 2)
            || envelope.to_string().as_bytes() != bytes
        {
            return Err(INVALID);
        }
        let payload = &envelope["payload"];
        let key = decode(&payload["key"])?;
        let public = VerifyingKey::from_bytes(&key).map_err(|_| SIGNATURE)?;
        let signature = Signature::from_bytes(&decode(&envelope["signature"])?);
        public
            .verify_strict(&message(payload), &signature)
            .map_err(|_| SIGNATURE)?;

        let issued = payload["issued_at"].as_u64().ok_or(INVALID)?;
        if issued > now {
            return Err(Error("clock_error"));
        }
        let seq = payload["seq"].as_u64().ok_or(INVALID)?;
        let previous = payload["previous"].as_str().map(str::to_owned);
        let key_revoked = payload["key_revoked_at"].as_u64();
        let action = parse_action(payload["action"].as_str().ok_or(INVALID)?)?;
        let gitleaks = Approval::parse(Tool::Secret, &payload["gitleaks"], issued)?;
        let trivy = Approval::parse(Tool::Docker, &payload["trivy"], issued)?;
        let lifecycle = Lifecycle::parse(payload.get("lifecycle"), issued)?;
        if seq == 0
            || (seq == 1) != previous.is_none()
            || previous.as_deref().is_some_and(|id| !valid_digest(id))
            || key_revoked != (action == "revoke-key").then_some(issued)
            || (seq == 1
                && (action != "all"
                    || gitleaks.revoked.is_some()
                    || trivy.revoked.is_some()
                    || lifecycle != Lifecycle::default()))
        {
            return Err(INVALID);
        }
        let record = Self {
            seq,
            id: digest(bytes),
            key,
            issued,
            previous,
            lifecycle,
            key_revoked,
            action,
            gitleaks,
            trivy,
        };
        // Reconstruct the complete manifest, including every pin, URL, size,
        // timestamp, rule identifier and nullable field. Reject unknown fields.
        if record.payload()? != *payload {
            return Err(INVALID);
        }
        Ok(record)
    }
}
