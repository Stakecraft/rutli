// Copyright 2026 StakeCraft LLC
// SPDX-License-Identifier: Apache-2.0

package com.stakecraft.rutli.backend

import com.digitalasset.canton.crypto.kms.driver.api.v1._
import com.google.protobuf.ByteString
import com.stakecraft.rutli.FrostTlsConfig
import com.stakecraft.rutli.audit.AuditNotes
import com.stakecraft.rutli.grpc._
import io.grpc.inprocess.{InProcessChannelBuilder, InProcessServerBuilder}
import io.grpc.stub.StreamObserver
import io.grpc.{ManagedChannel, Server, Status, StatusRuntimeException}
import org.scalatest.matchers.should.Matchers
import org.scalatest.wordspec.AnyWordSpec
import org.slf4j.LoggerFactory

import java.nio.charset.StandardCharsets.US_ASCII
import java.nio.file.{Files, Path}
import java.security.{KeyPair, KeyPairGenerator, Signature}
import java.util.concurrent.atomic.AtomicInteger
import scala.concurrent.duration._
import scala.concurrent.{Await, ExecutionContext, Future}
import scala.util.Try

/** A sign whose intent a cosigner refuses for its cluster id learns the id again and is repeated
  * once. The lookup and the repeated walk come out of the call's `request-timeout` like everything
  * else: a refusal that arrives late in the call must not keep it open past the budget, and must
  * not turn into a sign without an intent because the lookup had no time.
  *
  * The cosigners are in-process gRPC servers; the driver has a TLS identity, so its signs carry
  * intents, and its channels are replaced by in-process ones.
  */
class FrostRelearnBudgetSpec extends AnyWordSpec with Matchers {

  import FrostRelearnBudgetSpec._

  private implicit val ec: ExecutionContext = ExecutionContext.global
  private val logger = LoggerFactory.getLogger(classOf[FrostRelearnBudgetSpec])
  private def await[T](f: Future[T]): T = Await.result(f, 20.seconds)

  private val Key = "frost-participant1-namespace"
  private val Digest: Array[Byte] = Array[Byte](0x12, 0x20) ++ Array.fill(32)(0x5a.toByte)
  private val Budget = 3.seconds

  private val dir: Path = Files.createTempDirectory("rutli-relearn")
  private def write(name: String, content: String): String = {
    val p = dir.resolve(name); Files.write(p, content.getBytes(US_ASCII)); p.toString
  }
  private val tls: FrostTlsConfig = {
    val ca = FrostSigningIntentSpec.newCa()
    val driver = FrostSigningIntentSpec.issue(ca, "driver", None)
    FrostTlsConfig(
      write("ca.crt", FrostSigningIntentSpec.pemOf("CERTIFICATE", ca.cert.getEncoded)),
      write("driver.crt", driver.certPem),
      write("driver.key", driver.keyPem),
    )
  }

  /** Two cosigners that report `OldCluster`, a backend with a request timeout of [[Budget]], and
    * one sign served by the first cosigner, with an intent for that cluster. */
  private def withCluster[A](body: (FrostBackend, IndexedSeq[Cosigner]) => A): A = {
    val cosigners = (0 until 2).map(_ => new Cosigner(OldCluster))
    val servers: Seq[Server] =
      cosigners.map(c => InProcessServerBuilder.forName(c.name).addService(c).build().start())
    val backend =
      new FrostBackend(cosigners.map(_.name), new NoDelegateBackend, logger, Some(tls), Budget, signAttemptTimeout = Budget) {
        override protected def buildChannel(endpoint: String): ManagedChannel = InProcessChannelBuilder.forName(endpoint).build()
      }
    try {
      await(backend.sign(Digest, Key, SigningAlgoSpec.Ed25519))
      cosigners.map(_.clusters) shouldBe Seq(Seq(OldCluster), Seq.empty)
      body(backend, cosigners)
    } finally
      try backend.close()
      finally servers.foreach(_.shutdownNow())
  }

  /** One sign: its outcome, its audit notes and how long it took. */
  private def sign(backend: FrostBackend): (Try[Array[Byte]], String, FiniteDuration) = {
    val notes = new AuditNotes
    val started = System.nanoTime()
    val result = Try(await(backend.withAuditNotes(notes)(backend.sign(Digest, Key, SigningAlgoSpec.Ed25519))))
    (result, notes.render, (System.nanoTime() - started).nanos)
  }

  private def verifies(signature: Array[Byte]): Boolean = {
    val v = Signature.getInstance("Ed25519")
    v.initVerify(Group.getPublic)
    v.update(Digest)
    v.verify(signature)
  }

  "a sign that a cosigner refuses for its cluster id late in the call" should {

    "be repeated with the id learned again when the lookup and an attempt fit in what is left" in {
      withCluster { (backend, cosigners) =>
        // The cluster's id changes; the leader takes a quarter of the budget to say so.
        cosigners.foreach(_.becomes(NewCluster))
        cosigners(0).refusesAfter = Budget / 4

        val (result, notes, took) = sign(backend)

        withClue(s"notes: $notes; ") {
          result.isSuccess shouldBe true
          verifies(result.get) shouldBe true
          notes should include("intent-cluster=relearned")
          notes should not include "request-timeout=spent"
        }
        // The refused sign and its repeat, both at the cosigner that refused.
        cosigners.map(_.clusters) shouldBe Seq(Seq(OldCluster, OldCluster, NewCluster), Seq.empty)
        took should be < Budget
      }
    }

    "end with the refusal, within the request timeout, when no cosigner answers the lookup in what is left" in {
      withCluster { (backend, cosigners) =>
        // The cluster's id changes, the leader takes a third of the budget to refuse the old
        // one, and then no cosigner answers `Capabilities`.
        cosigners.foreach(_.becomes(NewCluster))
        cosigners(0).refusesAfter = Budget / 3
        cosigners.foreach(_.silentAboutItself = true)

        val (result, notes, took) = sign(backend)

        val thrown = result.failed.get
        withClue(s"notes: $notes; ") {
          thrown shouldBe a[StatusRuntimeException]
          thrown.asInstanceOf[StatusRuntimeException].getStatus.getCode shouldBe Status.Code.PERMISSION_DENIED
          thrown.getMessage should include("intent is for cluster")
          notes should include("intent-cluster=not-relearned")
          // No sign went out without an intent because the lookup ran out of time.
          notes should not include "intent=none"
        }
        // The lookup took what was left of the budget and no more: its calls arrived with a
        // deadline inside it. Before, they had their usual deadline (here the whole request
        // timeout once more), and the call ended that much later.
        cosigners.foreach(_.lookupDeadlines.last should be < Budget * 2 / 3)
        took should be >= Budget / 3
        took should be < Budget + 900.millis
        // The sign was not repeated: the leader saw the refused request and nothing after it.
        cosigners.map(_.clusters) shouldBe Seq(Seq(OldCluster, OldCluster), Seq.empty)
        cosigners.map(_.asked.get) shouldBe Seq(2, 2)

        // A lookup the budget cut short does not make the next sign wait a minute before it
        // asks again: with the cosigners answering, the next sign learns the id and is served.
        cosigners.foreach(_.silentAboutItself = false)
        cosigners(0).refusesAfter = Duration.Zero
        val (next, nextNotes, _) = sign(backend)
        withClue(s"notes: $nextNotes; ") {
          next.isSuccess shouldBe true
          nextNotes should not include "intent=none"
        }
        cosigners.map(_.asked.get) shouldBe Seq(3, 3)
        cosigners(0).clusters.last shouldBe NewCluster
      }
    }

    "be repeated without an intent, as before, when every cosigner answers the lookup and none reports an id" in {
      withCluster { (backend, cosigners) =>
        // The leader refuses the old id late in the call; asked for theirs, the cosigners then
        // all answer at once and report none.
        cosigners(0).refusesAfter = Budget / 3
        cosigners(0).refusesOnce(OldCluster)
        cosigners.foreach(_.becomes(""))

        val (result, notes, _) = sign(backend)

        // Every cosigner was heard, so the answer is the cluster's although the lookup had less
        // than its usual time: no id, and the sign goes without an intent.
        withClue(s"notes: $notes; ") {
          result.isSuccess shouldBe true
          notes should include("intent-cluster=relearned")
          notes should include("intent=none")
          notes should not include "intent-cluster=not-relearned"
        }
        cosigners.map(_.clusters) shouldBe Seq(Seq(OldCluster, OldCluster, ""), Seq.empty)
        // And that answer stands for the next sign: the cosigners are not asked again.
        val asked = cosigners.map(_.asked.get)
        sign(backend)._1.isSuccess shouldBe true
        cosigners.map(_.asked.get) shouldBe asked
      }
    }
  }
}

object FrostRelearnBudgetSpec {

  private val OldCluster = "oldcluster000000"
  private val NewCluster = "newcluster000000"
  private val Group: KeyPair = KeyPairGenerator.getInstance("Ed25519").generateKeyPair()

  /** A cosigner stand-in: it reports its cluster id, refuses a sign whose intent names another
    * one, as a cosigner does, and signs with the group key otherwise. */
  final class Cosigner(@volatile private var cluster: String) extends SignerGrpc.SignerImplBase {
    val name: String = InProcessServerBuilder.generateName()

    /** How long it takes to refuse an intent for another cluster. */
    @volatile var refusesAfter: FiniteDuration = Duration.Zero

    /** It does not answer `Capabilities` at all: the driver's deadline ends the call. */
    @volatile var silentAboutItself = false

    /** `Capabilities` calls received. */
    val asked = new AtomicInteger

    private val deadlines = new java.util.concurrent.ConcurrentLinkedQueue[FiniteDuration]()

    /** What was left of each `Capabilities` call's deadline when it arrived, in the order received. */
    def lookupDeadlines: Seq[FiniteDuration] = deadlines.toArray(Array.empty[FiniteDuration]).toSeq

    private val named = new java.util.concurrent.ConcurrentLinkedQueue[String]()

    /** The cluster id of every sign request's intent, in the order received ("" without one). */
    def clusters: Seq[String] = named.toArray(Array.empty[String]).toSeq

    def becomes(id: String): Unit = cluster = id

    /** Refuse the next sign whose intent names `id`, whatever this cosigner's own id is then. */
    def refusesOnce(id: String): Unit = refusedOnce = Some(id)
    @volatile private var refusedOnce: Option[String] = None

    override def capabilities(req: CapabilitiesRequest, obs: StreamObserver[CapabilitiesReply]): Unit = {
      asked.incrementAndGet()
      Option(io.grpc.Context.current().getDeadline).foreach(d => deadlines.add(d.timeRemaining(NANOSECONDS).nanos))
      if (!silentAboutItself) {
        obs.onNext(CapabilitiesReply.newBuilder().setClusterId(cluster).build())
        obs.onCompleted()
      }
    }
    override def groupKey(req: GroupKeyRequest, obs: StreamObserver[GroupKeyReply]): Unit = {
      val raw = Group.getPublic.getEncoded.takeRight(32)
      obs.onNext(GroupKeyReply.newBuilder().setGroupVerifyingKey(ByteString.copyFrom(raw)).build())
      obs.onCompleted()
    }
    override def sign(req: SignRequest, obs: StreamObserver[SignReply]): Unit = {
      val intentFor = if (req.hasIntent) SignIntent.parseFrom(req.getIntent.getIntent).getClusterId else ""
      named.add(intentFor)
      val refuseThis = refusedOnce.contains(intentFor)
      if (refuseThis) refusedOnce = None
      if (intentFor.nonEmpty && (refuseThis || intentFor != cluster)) {
        Thread.sleep(refusesAfter.toMillis)
        obs.onError(
          Status.PERMISSION_DENIED
            .withDescription(s"signing intent refused: intent is for cluster \"$intentFor\", this is $cluster")
            .asRuntimeException()
        )
      } else {
        val s = Signature.getInstance("Ed25519")
        s.initSign(Group.getPrivate)
        s.update(req.getMessage.toByteArray)
        obs.onNext(SignReply.newBuilder().setSignature(ByteString.copyFrom(s.sign())).build())
        obs.onCompleted()
      }
    }
  }
}
