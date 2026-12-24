// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

package com.stakecraft.rutli

import com.google.protobuf.ByteString
import com.stakecraft.rutli.grpc._
import io.grpc.netty.shaded.io.grpc.netty.{GrpcSslContexts, NettyChannelBuilder, NettyServerBuilder}
import io.grpc.netty.shaded.io.netty.handler.ssl.{ClientAuth, OpenSsl, OpenSslContextOption, SslContextBuilder, SslProvider}
import io.grpc.stub.StreamObserver
import io.grpc.{ManagedChannel, Server, Status, StatusRuntimeException}
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509._
import org.bouncycastle.cert.jcajce.{JcaX509CertificateConverter, JcaX509v3CertificateBuilder}
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.scalatest.BeforeAndAfterAll
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.slf4j.LoggerFactory
import FrostTlsTrustBundleSpec.{Leaf, pemOf}

import java.io.File
import java.math.BigInteger
import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.{Files, Path}
import java.security.spec.ECGenParameterSpec
import java.security.{KeyPair, KeyPairGenerator, SecureRandom}
import java.util.Date
import java.util.concurrent.TimeUnit

/** Spike (#407): the hybrid post-quantum key exchange X25519MLKEM768 on the driver's TLS channel.
  *
  * The driver's channels run on the BoringSSL that grpc-netty-shaded bundles (netty-tcnative), not on
  * the JDK's TLS. Its key-exchange groups are set with Netty's `OpenSslContextOption.GROUPS` on the
  * client context `FrostBackend.buildChannel` builds (`GrpcSslContexts.forClient()...`); without the
  * option Netty 4.1 offers x25519 and the NIST curves only. Netty exposes no negotiated group, so the
  * server here accepts one group only: a handshake that completes against a server limited to
  * X25519MLKEM768 negotiated X25519MLKEM768. Real mutual TLS on localhost.
  */
class FrostPqTlsGroupsSpec extends AnyWordSpec with Matchers with BeforeAndAfterAll {

  private val logger = LoggerFactory.getLogger(classOf[FrostPqTlsGroupsSpec])
  private val Domain = "rutli-cosigner"
  private val Hybrid = "X25519MLKEM768"
  private val Classical = "X25519"
  private val GroupKey = Array.fill(32)(9.toByte)

  private val dir: Path = Files.createTempDirectory("rutli-pq-tls")
  private var servers: List[Server] = Nil

  override protected def afterAll(): Unit = {
    servers.foreach(_.shutdownNow())
    scala.util.Try {
      Files.walk(dir).sorted(java.util.Comparator.reverseOrder[Path]()).forEach(p => { Files.deleteIfExists(p); () })
    }
    super.afterAll()
  }

  // --- certificate material: one CA, a cosigner server leaf, a driver client leaf ---------------

  private def ecKeys(): KeyPair = {
    val g = KeyPairGenerator.getInstance("EC")
    g.initialize(new ECGenParameterSpec("secp256r1"))
    g.generateKeyPair()
  }

  private val notBefore = new Date(System.currentTimeMillis() - 3600 * 1000L)
  private val notAfter = new Date(System.currentTimeMillis() + 24 * 3600 * 1000L)
  private val caName = new X500Name("CN=rutli-pq-test-ca")
  private val caKeys = ecKeys()
  private val caPem: String = {
    val b = new JcaX509v3CertificateBuilder(
      caName, new BigInteger(64, new SecureRandom()), notBefore, notAfter, caName, caKeys.getPublic
    )
    b.addExtension(Extension.basicConstraints, true, new BasicConstraints(true))
    b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.keyCertSign | KeyUsage.cRLSign))
    pemOf("CERTIFICATE", b.build(new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate)).getEncoded)
  }

  private def issue(cn: String, sanDns: Option[String]): Leaf = {
    val keys = ecKeys()
    val b = new JcaX509v3CertificateBuilder(
      caName, new BigInteger(64, new SecureRandom()), notBefore, notAfter, new X500Name(s"CN=$cn"), keys.getPublic
    )
    b.addExtension(Extension.basicConstraints, true, new BasicConstraints(false))
    b.addExtension(Extension.keyUsage, true, new KeyUsage(KeyUsage.digitalSignature))
    b.addExtension(
      Extension.extendedKeyUsage, false,
      new ExtendedKeyUsage(Array(KeyPurposeId.id_kp_serverAuth, KeyPurposeId.id_kp_clientAuth)),
    )
    sanDns.foreach { d =>
      b.addExtension(
        Extension.subjectAlternativeName, false, new GeneralNames(new GeneralName(GeneralName.dNSName, d))
      )
    }
    val signer = new JcaContentSignerBuilder("SHA256withECDSA").build(caKeys.getPrivate)
    val cert = new JcaX509CertificateConverter().getCertificate(b.build(signer))
    Leaf(pemOf("CERTIFICATE", cert.getEncoded), pemOf("PRIVATE KEY", keys.getPrivate.getEncoded))
  }

  private def write(name: String, content: String): File = {
    val p = dir.resolve(name)
    Files.write(p, content.getBytes(US_ASCII))
    p.toFile
  }

  private lazy val caFile = write("ca.crt", caPem)
  private lazy val server = issue("cosigner1", Some(Domain))
  private lazy val client = issue("driver", None)

  // --- a fake cosigner behind a TLS listener limited to `groups` ---------------------------------

  private final class Signer extends SignerGrpc.SignerImplBase {
    override def groupKey(req: GroupKeyRequest, obs: StreamObserver[GroupKeyReply]): Unit = {
      obs.onNext(GroupKeyReply.newBuilder().setGroupVerifyingKey(ByteString.copyFrom(GroupKey)).build())
      obs.onCompleted()
    }
  }

  private def startServer(tag: String, groups: Array[String]): Int = {
    val ssl = GrpcSslContexts
      .configure(
        SslContextBuilder
          .forServer(write(s"$tag-server.crt", server.certPem), write(s"$tag-server.key", server.keyPem))
          .trustManager(caFile)
          .clientAuth(ClientAuth.REQUIRE)
      )
      .option(OpenSslContextOption.GROUPS, groups)
      .build()
    val s = NettyServerBuilder.forPort(0).sslContext(ssl).addService(new Signer).build().start()
    servers ::= s
    s.getPort
  }

  /** The client context `FrostBackend.buildChannel` builds, with `groups` set when given. */
  private def channel(tag: String, port: Int, groups: Option[Array[String]]): ManagedChannel = {
    val b = GrpcSslContexts
      .forClient()
      .trustManager(caFile)
      .keyManager(write(s"$tag-client.crt", client.certPem), write(s"$tag-client.key", client.keyPem))
    groups.foreach(g => b.option(OpenSslContextOption.GROUPS, g))
    NettyChannelBuilder.forTarget(s"localhost:$port").sslContext(b.build()).overrideAuthority(Domain).build()
  }

  private def groupKey(tag: String, port: Int, groups: Option[Array[String]]): Array[Byte] = {
    val ch = channel(tag, port, groups)
    try
      SignerGrpc
        .newBlockingStub(ch)
        .withDeadlineAfter(10, TimeUnit.SECONDS)
        .groupKey(GroupKeyRequest.newBuilder().setKeyId("pq").build())
        .getGroupVerifyingKey
        .toByteArray
    finally { ch.shutdownNow(); () }
  }

  private val PqFirst = Some(Array(Hybrid, Classical))

  "The driver's TLS channel (bundled BoringSSL)" should {

    "run on BoringSSL with TLS 1.3" in {
      logger.info(s"PQ spike: OpenSsl ${OpenSsl.versionString()} (available ${OpenSsl.isAvailable})")
      OpenSsl.isAvailable shouldBe true
      OpenSsl.versionString() should include("BoringSSL")
      SslProvider.isTlsv13Supported(SslProvider.OPENSSL) shouldBe true
      SslProvider.isOptionSupported(SslProvider.OPENSSL, OpenSslContextOption.GROUPS) shouldBe true
    }

    "negotiate X25519MLKEM768 with GROUPS = X25519MLKEM768, X25519 (server limited to X25519MLKEM768)" in {
      val port = startServer("pq", Array(Hybrid))
      groupKey("pq", port, PqFirst) shouldBe GroupKey
    }

    "fall back to X25519 with the same GROUPS against a server without the hybrid group" in {
      val port = startServer("fallback", Array(Classical))
      groupKey("fallback", port, PqFirst) shouldBe GroupKey
    }

    "not offer X25519MLKEM768 as built today, without GROUPS (negative control)" in {
      val port = startServer("today", Array(Hybrid))
      val err = intercept[StatusRuntimeException](groupKey("today", port, None))
      err.getStatus.getCode shouldBe Status.Code.UNAVAILABLE
      // The same client context reaches a classical server.
      groupKey("today-ok", startServer("today-ok", Array(Classical)), None) shouldBe GroupKey
    }
  }
}
