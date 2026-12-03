// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

package com.stakecraft.rutli.backend

import com.digitalasset.canton.crypto.kms.driver.api.v1._
import com.stakecraft.rutli.CryptoFakeCluster
import com.stakecraft.rutli.grpc._
import io.grpc.inprocess.{InProcessChannelBuilder, InProcessServerBuilder}
import io.grpc.stub.StreamObserver
import io.grpc.{Server, Status, StatusRuntimeException}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.slf4j.LoggerFactory

import java.security.spec.ECGenParameterSpec
import java.security.KeyPairGenerator
import java.util.concurrent.atomic.AtomicInteger
import scala.concurrent.duration._
import scala.concurrent.{Await, ExecutionContext, Future}

/** Run-time failover for EC hosted keys (2026-10-09 decision on review M1): a silent cosigner no
  * longer stops the driver advertising ECIES, so a node that turns out to predate `ec-p256-ecies`
  * (or to lack the key) must not be able to answer for an EC key. Its tell-tale answers —
  * UNIMPLEMENTED/NOT_FOUND from EcdhDerive, NOT_FOUND from PublicKey, `exists = false` from KeyInfo —
  * move the request to the next cosigner and do not make that node the preferred leader. For any
  * other key type nothing changes.
  *
  * The roster is [old, current]: `old` is listed first, so it leads every first attempt.
  */
class FrostEcFailoverSpec extends AnyWordSpec with Matchers {

  private implicit val ec: ExecutionContext = ExecutionContext.global
  private val logger = LoggerFactory.getLogger(classOf[FrostEcFailoverSpec])
  private def await[T](f: Future[T]): T = Await.result(f, 30.seconds)
  private val Ecies = EncryptionAlgoSpec.EciesHkdfHmacSha256Aes128Cbc

  /** The up-to-date cosigner: real crypto, with call counters. */
  private final class Current extends CryptoFakeCluster {
    val publicKeyCalls = new AtomicInteger
    val keyInfoCalls = new AtomicInteger
    override def publicKey(req: PublicKeyRequest, obs: StreamObserver[PublicKeyReply]): Unit = {
      publicKeyCalls.incrementAndGet(); super.publicKey(req, obs)
    }
    override def keyInfo(req: KeyInfoRequest, obs: StreamObserver[KeyInfoReply]): Unit = {
      keyInfoCalls.incrementAndGet(); super.keyInfo(req, obs)
    }
  }

  /** A cosigner from before `ec-p256-ecies`, in front of the same key material: it serves RSA as
    * usual, cannot see EC keys (NOT_FOUND / exists=false), and has no EcdhDerive (UNIMPLEMENTED).
    * `missingEverything` makes it answer NOT_FOUND for every PublicKey, `ecdhNotFound` NOT_FOUND
    * instead of UNIMPLEMENTED. */
  private final class Old(real: CryptoFakeCluster) extends SignerGrpc.SignerImplBase {
    val publicKeyCalls, keyInfoCalls, ecdhCalls = new AtomicInteger
    @volatile var missingEverything = false
    @volatile var ecdhNotFound = false
    private def isEc(id: String) = real.specOf(id).contains("ec-p256-ecies")
    override def capabilities(req: CapabilitiesRequest, obs: StreamObserver[CapabilitiesReply]): Unit = {
      obs.onNext(
        CapabilitiesReply.newBuilder().setHostedKeysEnabled(true).addHostedKeySpecs("rsa-2048-oaep-sha256")
          .addHostedKeySpecs("aes-256-gcm").build()
      )
      obs.onCompleted()
    }
    override def generateKey(req: GenerateKeyRequest, obs: StreamObserver[GenerateKeyReply]): Unit =
      real.generateKey(req, obs)
    override def publicKey(req: PublicKeyRequest, obs: StreamObserver[PublicKeyReply]): Unit = {
      publicKeyCalls.incrementAndGet()
      if (missingEverything || isEc(req.getKeyId)) obs.onError(Status.NOT_FOUND.asRuntimeException())
      else real.publicKey(req, obs)
    }
    override def keyInfo(req: KeyInfoRequest, obs: StreamObserver[KeyInfoReply]): Unit = {
      keyInfoCalls.incrementAndGet()
      if (isEc(req.getKeyId)) { obs.onNext(KeyInfoReply.newBuilder().setExists(false).build()); obs.onCompleted() }
      else real.keyInfo(req, obs)
    }
    override def ecdhDerive(req: EcdhDeriveRequest, obs: StreamObserver[EcdhDeriveReply]): Unit = {
      ecdhCalls.incrementAndGet()
      obs.onError((if (ecdhNotFound) Status.NOT_FOUND else Status.UNIMPLEMENTED).asRuntimeException())
    }
    override def decrypt(req: DecryptRequest, obs: StreamObserver[DecryptReply]): Unit = real.decrypt(req, obs)
  }

  private final class Rig extends AutoCloseable {
    val current = new Current
    val old = new Old(current)
    private val names = Seq(InProcessServerBuilder.generateName(), InProcessServerBuilder.generateName())
    private val servers: Seq[Server] = names.zip(Seq[io.grpc.BindableService](old, current)).map { case (n, s) =>
      InProcessServerBuilder.forName(n).directExecutor().addService(s).build().start()
    }
    private var backends = List.empty[FrostBackend]
    /** A fresh backend (no learned specs, `old` preferred). */
    def backend(): FrostBackend = {
      val b = new FrostBackend(names, new NoDelegateBackend, logger, None, 10.seconds, hostedKeys = true) {
        override protected def buildChannel(endpoint: String): io.grpc.ManagedChannel =
          InProcessChannelBuilder.forName(endpoint).directExecutor().build()
      }
      backends ::= b
      b
    }
    def ecKey(id: String): java.security.KeyPair = {
      val g = KeyPairGenerator.getInstance("EC")
      g.initialize(new ECGenParameterSpec("secp256r1"))
      val kp = g.generateKeyPair()
      current.putEcKey(id, kp)
      kp
    }
    override def close(): Unit = { backends.foreach(_.close()); servers.foreach(_.shutdownNow()) }
  }

  private def withRig[A](body: Rig => A): A = { val r = new Rig; try body(r) finally r.close() }

  private def cantonEncrypt(pub: java.security.PublicKey, msg: Array[Byte]): Array[Byte] =
    CryptoFakeCluster.cantonEncrypt(pub, msg)

  private def code(t: => Any): Status.Code =
    (the[StatusRuntimeException] thrownBy t).getStatus.getCode

  "an EC hosted key behind an old cosigner" should {

    "fail over on EcdhDerive UNIMPLEMENTED and on NOT_FOUND" in withRig { r =>
      val kp = r.ecKey("rutli-enc-ec")
      val b = r.backend()
      val msg = "through the current node".getBytes
      await(b.decryptAsymmetric(cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec", Ecies)) shouldBe msg
      r.old.ecdhCalls.get shouldBe 1
      r.current.ecdhCalls.get shouldBe 1

      r.old.ecdhNotFound = true
      val b2 = r.backend()
      await(b2.decryptAsymmetric(cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec", Ecies)) shouldBe msg
      r.old.ecdhCalls.get shouldBe 2
    }

    "fail over on PublicKey NOT_FOUND, learn the spec, and not make the old node preferred" in withRig { r =>
      r.ecKey("rutli-enc-ec")
      val b = r.backend()
      await(b.getPublicKey("rutli-enc-ec")).spec shouldBe EncryptionKeySpec.EcP256
      r.old.publicKeyCalls.get shouldBe 1
      // The current node led successfully and is now preferred: the old one is not asked again.
      await(b.keyExistsAndIsActive("rutli-enc-ec"))
      await(b.getPublicKey("rutli-enc-ec"))
      r.old.publicKeyCalls.get shouldBe 1
      r.old.keyInfoCalls.get shouldBe 0
    }

    "fail over on KeyInfo exists=false" in withRig { r =>
      r.ecKey("rutli-enc-ec")
      val b = r.backend()
      await(b.keyExistsAndIsActive("rutli-enc-ec"))
      r.old.keyInfoCalls.get shouldBe 1
      r.current.keyInfoCalls.get shouldBe 1
    }

    "still report a key that no cosigner has as missing" in withRig { r =>
      val b = r.backend()
      code(await(b.getPublicKey("rutli-enc-nowhere"))) shouldBe Status.Code.NOT_FOUND
      an[NoSuchElementException] should be thrownBy await(b.keyExistsAndIsActive("rutli-enc-nowhere"))
    }
  }

  /** A cosigner whose decryption budget for every key is spent. */
  private final class RateLimited extends CryptoFakeCluster {
    override def ecdhDerive(req: EcdhDeriveRequest, obs: StreamObserver[EcdhDeriveReply]): Unit = {
      ecdhCalls.incrementAndGet()
      obs.onError(Status.RESOURCE_EXHAUSTED.withDescription("hosted-key decryption rate limit").asRuntimeException())
    }
  }

  /** A cosigner that holds the key and does not answer `EcdhDerive` at all: only the driver's
    * deadline ends the attempt. It records the deadline each call arrived with. */
  private final class Silent extends CryptoFakeCluster {
    /** What was left of each call's deadline when it arrived. */
    val deadlines = new java.util.concurrent.ConcurrentLinkedQueue[FiniteDuration]()
    override def ecdhDerive(req: EcdhDeriveRequest, obs: StreamObserver[EcdhDeriveReply]): Unit = {
      ecdhCalls.incrementAndGet()
      Option(io.grpc.Context.current().getDeadline).foreach(d => deadlines.add(d.timeRemaining(NANOSECONDS).nanos))
      ()
    }
  }

  /** Backends over an arbitrary roster, in the order given (the first one leads a fresh backend);
    * `budget` and `attempt` are the driver's `request-timeout` and `attempt-timeout`. */
  private final class Roster(
      services: Seq[io.grpc.BindableService],
      budget: FiniteDuration = 10.seconds,
      attempt: FiniteDuration = 10.seconds,
  ) extends AutoCloseable {
    private val names = services.map(_ => InProcessServerBuilder.generateName())
    private val servers = names.zip(services).map { case (n, s) =>
      InProcessServerBuilder.forName(n).directExecutor().addService(s).build().start()
    }
    val backend: FrostBackend =
      new FrostBackend(names, new NoDelegateBackend, logger, None, budget, hostedKeys = true, attemptTimeout = attempt) {
        override protected def buildChannel(endpoint: String): io.grpc.ManagedChannel =
          InProcessChannelBuilder.forName(endpoint).directExecutor().build()
      }
    override def close(): Unit = { backend.close(); servers.foreach(_.shutdownNow()) }
  }
  private def withRoster[A](services: io.grpc.BindableService*)(body: Roster => A): A = {
    val r = new Roster(services); try body(r) finally r.close()
  }
  private def withTimedRoster[A](budget: FiniteDuration, attempt: FiniteDuration)(services: io.grpc.BindableService*)(
      body: Roster => A
  ): A = {
    val r = new Roster(services, budget, attempt); try body(r) finally r.close()
  }

  private def p256(): java.security.KeyPair = {
    val g = KeyPairGenerator.getInstance("EC")
    g.initialize(new ECGenParameterSpec("secp256r1"))
    g.generateKeyPair()
  }

  /** `count` cosigners that hold `id`; those listed in `wrong` hold a different P-256 key under it
    * (stale or corrupt material): they answer EcdhDerive with a well-formed, wrong Z. */
  private def replicas(id: String, kp: java.security.KeyPair, count: Int, wrong: Set[Int]): Seq[CryptoFakeCluster] =
    (0 until count).map { i =>
      val c = new CryptoFakeCluster; c.putEcKey(id, if (wrong(i)) p256() else kp); c
    }

  private def decryptWithNotes(b: FrostBackend, blob: Array[Byte], id: String): (scala.util.Try[Array[Byte]], String) = {
    val notes = new com.stakecraft.rutli.audit.AuditNotes()
    val out = scala.util.Try(await(b.withAuditNotes(notes)(b.decryptAsymmetric(blob, id, Ecies))))
    (out, notes.render)
  }

  "an EC hosted key behind a cosigner with the wrong key material" should {

    "fail over past a wrong Z, and not make that cosigner the preferred leader" in {
      val kp = p256()
      val Seq(bad, good) = replicas("rutli-enc-ec", kp, 2, wrong = Set(0))
      withRoster(bad, good) { r =>
        val msg = "past the stale replica".getBytes
        val (out, notes) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec")
        out.get shouldBe msg
        notes should include("reason=ECIES_AFTER_ECDH")
        notes should include("ec-failover=")
        notes should not include "ecies-failure="
        bad.ecdhCalls.get shouldBe 1
        good.ecdhCalls.get shouldBe 1

        // Later decrypts lead from the node that opened the blob: the bad one is not asked again.
        (1 to 3).foreach { _ =>
          await(r.backend.decryptAsymmetric(cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec", Ecies)) shouldBe msg
        }
        bad.ecdhCalls.get shouldBe 1
        good.ecdhCalls.get shouldBe 4
      }
    }

    "fail with the ECIES error once every cosigner's Z fails, asking each exactly once" in {
      val kp = p256()
      val all = replicas("rutli-enc-ec", kp, 3, wrong = Set(0, 1, 2))
      withRoster(all: _*) { r =>
        val (out, notes) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, "x".getBytes), "rutli-enc-ec")
        an[CantonEcies.EciesException] should be thrownBy out.get
        notes should include("ecies-failure=after-ecdh")
        "reason=ECIES_AFTER_ECDH".r.findAllMatchIn(notes).size shouldBe 2
        all.map(_.ecdhCalls.get) shouldBe Seq(1, 1, 1)
      }
    }

    "bound a forged ciphertext on a healthy cluster to one EcdhDerive per cosigner" in {
      val kp = p256()
      val all = replicas("rutli-enc-ec", kp, 3, wrong = Set.empty)
      withRoster(all: _*) { r =>
        val blob = cantonEncrypt(kp.getPublic, "x".getBytes)
        blob(blob.length - 1) = (blob(blob.length - 1) ^ 1).toByte // tag
        val (out, notes) = decryptWithNotes(r.backend, blob, "rutli-enc-ec")
        an[CantonEcies.EciesException] should be thrownBy out.get
        notes should include("ecies-failure=after-ecdh")
        all.map(_.ecdhCalls.get) shouldBe Seq(1, 1, 1)
      }
    }

    "surface a rate limit at once, with no failover" in {
      val kp = p256()
      val limited = new RateLimited; limited.putEcKey("rutli-enc-ec", kp)
      val good = new CryptoFakeCluster; good.putEcKey("rutli-enc-ec", kp)
      withRoster(limited, good) { r =>
        val (out, notes) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, "x".getBytes), "rutli-enc-ec")
        code(out.get) shouldBe Status.Code.RESOURCE_EXHAUSTED
        notes should not include "failover="
        limited.ecdhCalls.get shouldBe 1
        good.ecdhCalls.get shouldBe 0

        // ...and the next decrypt goes to the same node: a node's decrypt budget must not become
        // n times the budget by moving to the next cosigner.
        val (again, _) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, "y".getBytes), "rutli-enc-ec")
        code(again.get) shouldBe Status.Code.RESOURCE_EXHAUSTED
        limited.ecdhCalls.get shouldBe 2
        good.ecdhCalls.get shouldBe 0
      }
    }

    "surface a rate limit met after a wrong Z, not route around it" in {
      val kp = p256()
      val bad = new CryptoFakeCluster; bad.putEcKey("rutli-enc-ec", p256())
      val limited = new RateLimited; limited.putEcKey("rutli-enc-ec", kp)
      val good = new CryptoFakeCluster; good.putEcKey("rutli-enc-ec", kp)
      withRoster(bad, limited, good) { r =>
        val (out, _) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, "x".getBytes), "rutli-enc-ec")
        code(out.get) shouldBe Status.Code.RESOURCE_EXHAUSTED
        good.ecdhCalls.get shouldBe 0
      }
    }
  }

  "an ECIES decrypt at cosigners that do not answer" should {

    "end retryable when the request timeout is spent, with no hop noted to a cosigner that was not asked" in {
      val kp = p256()
      val first = new Silent
      val second = new Silent
      val good = new CryptoFakeCluster; good.putEcKey("rutli-enc-ec", kp)
      // Room for one whole attempt and a third of a second one.
      withTimedRoster(budget = 2.seconds, attempt = 1500.millis)(first, second, good) { r =>
        val (out, notes) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, "x".getBytes), "rutli-enc-ec")

        withClue(s"notes: $notes; ") {
          code(out.get) shouldBe Status.Code.DEADLINE_EXCEEDED
          out.failed.get.getMessage should include("request-timeout")
          notes should include("request-timeout=spent")
          // The hop to the second cosigner, which was asked; none to the third, which was not.
          "failover=".r.findAllIn(notes).size shouldBe 1
        }
        Seq(first, second, good).map(_.ecdhCalls.get) shouldBe Seq(1, 1, 0)
        // The second attempt got what was left of the budget (500 ms), not an attempt deadline of
        // its own (1.5 s).
        second.deadlines.peek() should be < 1.second
      }
    }

    "be served by the next cosigner within the request timeout" in {
      val kp = p256()
      val first = new Silent
      val good = new CryptoFakeCluster; good.putEcKey("rutli-enc-ec", kp)
      withTimedRoster(budget = 2.seconds, attempt = 500.millis)(first, good) { r =>
        val msg = "past the silent one".getBytes
        val (out, notes) = decryptWithNotes(r.backend, cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec")
        withClue(s"notes: $notes; ")(out.get shouldBe msg)
        notes should include("reason=DEADLINE_EXCEEDED")
        notes should not include "request-timeout=spent"
        // The silent cosigner lost the lead: the next decrypt does not wait for it.
        await(r.backend.decryptAsymmetric(cantonEncrypt(kp.getPublic, msg), "rutli-enc-ec", Ecies)) shouldBe msg
        Seq(first, good).map(_.ecdhCalls.get) shouldBe Seq(1, 2)
      }
    }
  }

  "a forged ciphertext behind an old cosigner" should {
    "still fail as ECIES, not as the old node's UNIMPLEMENTED" in withRig { r =>
      val kp = r.ecKey("rutli-enc-ec")
      val b = r.backend()
      val blob = cantonEncrypt(kp.getPublic, "x".getBytes)
      blob(blob.length - 1) = (blob(blob.length - 1) ^ 1).toByte
      // Roster [old, current]: old says UNIMPLEMENTED, current's Z fails the MAC; that is the answer.
      an[CantonEcies.EciesException] should be thrownBy await(b.decryptAsymmetric(blob, "rutli-enc-ec", Ecies))
      r.old.ecdhCalls.get shouldBe 1
      r.current.ecdhCalls.get shouldBe 1
    }
  }

  "an RSA hosted key" should {

    "be served by the next cosigner when the first answers NOT_FOUND, once the driver knows the key is RSA" in withRig { r =>
      val b = r.backend()
      val rsa = await(b.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)) // spec learned
      r.old.missingEverything = true
      val (oldBefore, currentBefore) = (r.old.publicKeyCalls.get, r.current.publicKeyCalls.get)
      await(b.getPublicKey(rsa)).spec shouldBe EncryptionKeySpec.Rsa2048
      r.old.publicKeyCalls.get shouldBe oldBefore + 1
      r.current.publicKeyCalls.get shouldBe currentBefore + 1
      // The cosigner that lacks the key lost the lead: it is not asked again.
      await(b.getPublicKey(rsa)).spec shouldBe EncryptionKeySpec.Rsa2048
      r.old.publicKeyCalls.get shouldBe oldBefore + 1
    }

    "be served by the next cosigner when the first answers NOT_FOUND and the driver has not seen the key yet" in withRig { r =>
      val rsa = await(r.backend().generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None))
      r.old.missingEverything = true
      val fresh = r.backend() // has not learned the spec
      await(fresh.getPublicKey(rsa)).spec shouldBe EncryptionKeySpec.Rsa2048
    }

    "still be reported as missing when no cosigner has it any more" in withRig { r =>
      val b = r.backend()
      val rsa = await(b.generateEncryptionKeyPair(EncryptionKeySpec.Rsa2048, None)) // spec learned
      r.old.missingEverything = true
      r.current.forget(rsa)
      val (oldBefore, currentBefore) = (r.old.publicKeyCalls.get, r.current.publicKeyCalls.get)
      // The same id, so the read takes the path for a key known to be RSA: every cosigner is
      // asked once before "not found" stands.
      code(await(b.getPublicKey(rsa))) shouldBe Status.Code.NOT_FOUND
      r.old.publicKeyCalls.get shouldBe oldBefore + 1
      r.current.publicKeyCalls.get shouldBe currentBefore + 1
    }
  }
}
