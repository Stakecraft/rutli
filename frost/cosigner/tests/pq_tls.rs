// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

//! Spike (#407): the hybrid post-quantum key exchange X25519MLKEM768 on the cosigner's TLS links,
//! with the `pq-tls` build (`cargo test -p rutli-cosigner --features pq-tls --test pq_tls`). Over an
//! in-memory network (no TCP port), the node's own TLS material: tonic's server from `tls::load`
//! (the listener the driver and the peers both call) and the mesh dial (`PeerDial`). The negotiated
//! group is read from the dial's rustls session. A side without the hybrid group (a cosigner built
//! as today, on `ring`) still connects, on X25519.

#![cfg(feature = "pq-tls")]
#![allow(clippy::result_large_err)]

#[path = "common/memnet.rs"]
mod memnet;

use std::collections::HashSet;
use std::path::Path;
use std::sync::Arc;

use frost_ed25519::Identifier;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};
use rutli_cosigner::config::TlsConfig;
use rutli_cosigner::keystore::KeyStore;
use rutli_cosigner::node::Node;
use rutli_cosigner::pb::peer_server::PeerServer;
use rutli_cosigner::peer::{GrpcPeer, PeerApi};
use rutli_cosigner::service::PeerSvc;
use rutli_cosigner::tls::{PeerDial, Tls};
use tokio_rustls::rustls::{self, NamedGroup, ProtocolVersion};
use tonic::codegen::Service;

use memnet::MemNet;

const N: u16 = 3;
const T: u16 = 2;

struct Ca(rcgen::Certificate, KeyPair);

fn ca() -> Ca {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    params
        .distinguished_name
        .push(DnType::CommonName, "rutli test CA");
    Ca(params.self_signed(&key).unwrap(), key)
}

/// A leaf for `cn` (SAN `cn`, a fresh key) under `ca`, written to `dir/<cn>.{pem,key}`.
fn leaf(dir: &Path, ca: &Ca, cn: &str) -> TlsConfig {
    let key = KeyPair::generate().unwrap();
    let mut params = CertificateParams::new(vec![cn.to_string()]).unwrap();
    params.distinguished_name.push(DnType::CommonName, cn);
    let cert = params.signed_by(&key, &ca.0, &ca.1).unwrap();
    let (cert_path, key_path, ca_path) = (
        dir.join(format!("{cn}.pem")),
        dir.join(format!("{cn}.key")),
        dir.join("ca.pem"),
    );
    std::fs::write(&cert_path, cert.pem()).unwrap();
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::write(&ca_path, ca.0.pem()).unwrap();
    TlsConfig {
        ca_cert: ca_path,
        cert: cert_path,
        key: key_path,
        domain: None,
        allow_expired_ca: false,
        require_peer_pins: None,
    }
}

fn authority(id: u16) -> String {
    format!("cosigner{id}:{}", 9100 + id)
}

/// The `pq-tls` binary installs the provider first thing (main.rs); each test does the same.
fn setup() -> (tempfile::TempDir, Ca) {
    rutli_cosigner::tls::install_post_quantum_provider();
    (tempfile::tempdir().unwrap(), ca())
}

/// Node 2's Peer API at its address on `net`, behind tonic's TLS server from `tls`.
fn serve(net: &MemNet, dir: &Path, tls: &Tls) -> tokio::task::JoinHandle<()> {
    let ks = KeyStore::open(dir.join("node-2")).unwrap();
    let node = Arc::new(Node::new(Identifier::try_from(2).unwrap(), N, T, ks));
    let peer = PeerSvc {
        node,
        allowed_cns: Some(Arc::new(
            (1..=N)
                .map(|i| format!("cosigner{i}"))
                .collect::<HashSet<_>>(),
        )),
        peer_ids: Some(Arc::new(
            (1..=N).map(|i| (format!("cosigner{i}"), i)).collect(),
        )),
        peer_pins: None,
    };
    let server = tonic::transport::Server::builder()
        .tls_config(tls.server.clone())
        .unwrap()
        .add_service(PeerServer::new(peer))
        .serve_with_incoming(net.listen(&authority(2)));
    tokio::spawn(async move {
        let _ = server.await;
    })
}

/// A rustls server as a cosigner built today serves: `ring`, so X25519 and no hybrid group.
fn serve_classical(net: &MemNet, cfg: &TlsConfig) -> tokio::task::JoinHandle<()> {
    let certs = rustls_pemfile::certs(&mut std::fs::read(&cfg.cert).unwrap().as_slice())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut std::fs::read(&cfg.key).unwrap().as_slice())
        .unwrap()
        .unwrap();
    let mut server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    server.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server));
    let mut incoming = net.listen(&authority(2));
    tokio::spawn(async move {
        use tokio_stream::StreamExt;
        while let Some(Ok(io)) = incoming.next().await {
            if let Ok(mut tls) = acceptor.accept(io).await {
                let mut buf = [0u8; 16];
                let _ = tokio::io::AsyncReadExt::read(&mut tls, &mut buf).await;
            }
        }
    })
}

/// A dial as a cosigner built today makes it: the `ring` provider, the cluster CA, its own
/// certificate, ALPN h2.
fn classical_dial(cfg: &TlsConfig) -> PeerDial {
    let mut roots = rustls::RootCertStore::empty();
    for c in rustls_pemfile::certs(&mut std::fs::read(&cfg.ca_cert).unwrap().as_slice()) {
        roots.add(c.unwrap()).unwrap();
    }
    let certs = rustls_pemfile::certs(&mut std::fs::read(&cfg.cert).unwrap().as_slice())
        .collect::<Result<Vec<_>, _>>()
        .unwrap();
    let key = rustls_pemfile::private_key(&mut std::fs::read(&cfg.key).unwrap().as_slice())
        .unwrap()
        .unwrap();
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_client_auth_cert(certs, key)
    .unwrap();
    config.alpn_protocols = vec![b"h2".to_vec()];
    PeerDial::new(Arc::new(config), "cosigner2", None, 2).unwrap()
}

/// One TLS handshake with node 2 through `dial`: the negotiated protocol version and group.
async fn handshake(net: &MemNet, dial: &PeerDial) -> (ProtocolVersion, NamedGroup) {
    let uri: tonic::codegen::http::Uri = format!("https://{}", authority(2)).parse().unwrap();
    let io = net.dialer().call(uri).await.unwrap().into_inner();
    let tls = dial.handshake(io).await.expect("handshake");
    let (_, session) = tls.get_ref();
    (
        session.protocol_version().unwrap(),
        session.negotiated_key_exchange_group().unwrap().name(),
    )
}

#[tokio::test]
async fn the_mesh_dial_and_the_cosigner_server_negotiate_x25519mlkem768() {
    let (tmp, ca) = setup();
    let (c1, c2) = (
        leaf(tmp.path(), &ca, "cosigner1"),
        leaf(tmp.path(), &ca, "cosigner2"),
    );
    let (t1, t2) = (
        rutli_cosigner::tls::load(&c1).unwrap(),
        rutli_cosigner::tls::load(&c2).unwrap(),
    );
    let net = MemNet::new();
    let server = serve(&net, tmp.path(), &t2);

    let dial = t1.dial_as("cosigner2", None, 2).unwrap();
    let (version, group) = handshake(&net, &dial).await;
    eprintln!("cosigner1 -> cosigner2 (both pq-tls): {version:?}, {group:?}");
    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert_eq!(group, NamedGroup::X25519MLKEM768);

    // And a whole RPC over the same dial and server: tonic's HTTP/2 on top of it is unchanged.
    let peer = GrpcPeer::connect_lazy_over(
        Identifier::try_from(2).unwrap(),
        &format!("https://{}", authority(2)),
        &dial,
        dial.connector_over(net.dialer()),
    )
    .unwrap();
    peer.hosted_specs()
        .await
        .expect("an RPC over the hybrid handshake");
    server.abort();
}

#[tokio::test]
async fn a_pq_dial_falls_back_to_x25519_against_a_classical_cosigner() {
    // Rolling upgrade: this node has the hybrid group, the peer is still on ring.
    let (tmp, ca) = setup();
    let (c1, c2) = (
        leaf(tmp.path(), &ca, "cosigner1"),
        leaf(tmp.path(), &ca, "cosigner2"),
    );
    let t1 = rutli_cosigner::tls::load(&c1).unwrap();
    let net = MemNet::new();
    let server = serve_classical(&net, &c2);

    let (version, group) = handshake(&net, &t1.dial_as("cosigner2", None, 2).unwrap()).await;
    eprintln!("cosigner1 (pq-tls) -> cosigner2 (ring): {version:?}, {group:?}");
    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert_eq!(group, NamedGroup::X25519);
    server.abort();
}

#[tokio::test]
async fn a_classical_dial_gets_x25519_from_a_pq_cosigner() {
    // The other way round: a caller without the hybrid group (a cosigner on ring, or a driver that
    // offers only X25519) still reaches a pq-tls cosigner.
    let (tmp, ca) = setup();
    let (c1, c2) = (
        leaf(tmp.path(), &ca, "cosigner1"),
        leaf(tmp.path(), &ca, "cosigner2"),
    );
    let t2 = rutli_cosigner::tls::load(&c2).unwrap();
    let net = MemNet::new();
    let server = serve(&net, tmp.path(), &t2);

    let (version, group) = handshake(&net, &classical_dial(&c1)).await;
    eprintln!("cosigner1 (ring) -> cosigner2 (pq-tls): {version:?}, {group:?}");
    assert_eq!(version, ProtocolVersion::TLSv1_3);
    assert_eq!(group, NamedGroup::X25519);
    server.abort();
}
