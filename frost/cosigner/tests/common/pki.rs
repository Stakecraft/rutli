// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! Test PKI: a cluster CA and per-node mTLS certificates, as `scripts/gen-frost-certs.sh` issues
//! them (ECDSA P-256 by default), to sign split-ceremony recipient requests in tests. Shared by the
//! crate's unit tests (`request_auth::test_pki`) and the integration tests (`#[path]` include).

#![allow(dead_code)]

use rutli_cosigner::request_auth::NodeSigner;

pub struct TestPki {
    pub ca_pem: String,
    ca_key: rcgen::KeyPair,
    ca: rcgen::Certificate,
}

/// One test cluster CA per test binary, for tests that need several nodes of the same cluster.
pub fn shared() -> &'static TestPki {
    static PKI: std::sync::OnceLock<TestPki> = std::sync::OnceLock::new();
    PKI.get_or_init(TestPki::new)
}

impl TestPki {
    pub fn new() -> Self {
        Self::with_alg(&rcgen::PKCS_ECDSA_P256_SHA256)
    }

    pub fn with_alg(alg: &'static rcgen::SignatureAlgorithm) -> Self {
        Self::with_ca(alg, |_| {})
    }

    /// A CA whose parameters `f` may change after the defaults (CN, CA=true) are set.
    pub fn with_ca(
        alg: &'static rcgen::SignatureAlgorithm,
        f: impl FnOnce(&mut rcgen::CertificateParams),
    ) -> Self {
        let ca_key = rcgen::KeyPair::generate_for(alg).unwrap();
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "rutli-frost-cluster-ca");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        f(&mut params);
        let ca = params.self_signed(&ca_key).unwrap();
        Self {
            ca_pem: ca.pem(),
            ca_key,
            ca,
        }
    }

    /// (certificate PEM, key PEM) for a P-256 leaf whose parameters `f` sets entirely (subject
    /// included) — for the edge cases.
    pub fn leaf_custom(&self, f: impl FnOnce(&mut rcgen::CertificateParams)) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["rutli-cosigner".to_string()]).unwrap();
        f(&mut params);
        let cert = params.signed_by(&key, &self.ca, &self.ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// A leaf with subject CN `cn` (P-256), signed by this CA, and its signer.
    pub fn signer(&self, cn: &str) -> NodeSigner {
        self.signer_with(cn, &rcgen::PKCS_ECDSA_P256_SHA256, false)
    }

    pub fn signer_with(
        &self,
        cn: &str,
        alg: &'static rcgen::SignatureAlgorithm,
        expired: bool,
    ) -> NodeSigner {
        let (cert, key) = self.leaf_pem(cn, alg, expired);
        NodeSigner::from_pem(cert.as_bytes(), key.as_bytes()).unwrap()
    }

    /// (certificate PEM, PKCS#8 key PEM) for a leaf with subject CN `cn`.
    pub fn leaf_pem(
        &self,
        cn: &str,
        alg: &'static rcgen::SignatureAlgorithm,
        expired: bool,
    ) -> (String, String) {
        let key = rcgen::KeyPair::generate_for(alg).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["rutli-cosigner".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        if expired {
            params.not_before = rcgen::date_time_ymd(2001, 1, 1);
            params.not_after = rcgen::date_time_ymd(2002, 1, 1);
        }
        let cert = params.signed_by(&key, &self.ca, &self.ca_key).unwrap();
        (cert.pem(), key.serialize_pem())
    }

    /// (certificate PEM, PKCS#8 key PEM) for a leaf with subject CN `cn` and an RSA-2048 key. rcgen's
    /// ring backend cannot generate RSA keys, so the key is made here with aws-lc-rs, at run time and
    /// only in memory, and imported.
    pub fn rsa_leaf_pem(&self, cn: &str) -> (String, String) {
        use aws_lc_rs::encoding::AsDer;
        use base64::Engine;
        let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let der = rsa.as_der().unwrap();
        let b64 = base64::engine::general_purpose::STANDARD.encode(der.as_ref());
        let body: Vec<&str> = b64
            .as_bytes()
            .chunks(64)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        let key_pem = format!(
            "-----BEGIN PRIVATE KEY-----\n{}\n-----END PRIVATE KEY-----\n",
            body.join("\n")
        );
        let key =
            rcgen::KeyPair::from_pem_and_sign_algo(&key_pem, &rcgen::PKCS_RSA_SHA256).unwrap();
        let mut params = rcgen::CertificateParams::new(vec!["rutli-cosigner".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, cn);
        let cert = params.signed_by(&key, &self.ca, &self.ca_key).unwrap();
        (cert.pem(), key_pem)
    }

    pub fn cluster_id(&self) -> String {
        rutli_cosigner::wrap::cluster_id_from_ca(self.ca_pem.as_bytes())
    }
}

/// A CA-rotation trust bundle: the CA certificates of `pkis`, concatenated in order — what
/// `tls.ca_cert` holds during the overlap (`cat old/ca.crt new/ca.crt`).
pub fn bundle(pkis: &[&TestPki]) -> String {
    let mut out = String::new();
    for p in pkis {
        out.push_str(&p.ca_pem);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out
}
