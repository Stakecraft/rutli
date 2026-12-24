// rutli — Canton KMS Driver (Phase 0 spike)
//
// Canton community artifacts (kms-driver-api, kms-driver-testing) are NOT on Maven Central.
// Resolve them one of two ways (see docs/phase-0-spike.md):
//   (a) Build them locally from a Canton checkout at the pinned tag and `publishLocal`
//       (resolved via Resolver.mavenLocal / the ivy local repo below). This is the reliable path.
//   (b) Digital Asset's JFrog Artifactory, if you have access — set CANTON_ARTIFACTORY to the
//       exact repo URL from the KMS Driver guide.

// Must be >= the scala-library Canton's artifacts were built with (SIP-51, backwards-only binary
// compatibility). Canton v3.6.1 builds on 2.13.18.
ThisBuild / scalaVersion := "2.13.18"
ThisBuild / organization := "com.stakecraft"
ThisBuild / version      := "0.5.0-rc.2"

// Canton nodes run on Java 17. Pin the bytecode target so the driver jar loads there even when the
// build machine's default JDK is newer (class-file version skew otherwise breaks at runtime).
ThisBuild / javacOptions  ++= Seq("--release", "17")
ThisBuild / scalacOptions ++= Seq("-release", "17")

// Pin to the Canton release the target nodes run. Splice DevNet bundles Canton 3.6.1 for
// validators (2026-10), so the conformance target is tag v3.6.1. The driver SPI (kms-driver-api)
// is byte-identical between v3.5.6 and v3.6.1, so the driver itself works on both lines.
// NOTE on coordinates: building the v3.6.1 tag locally publishes the artifacts as
//   com.daml %% kms-driver-api % 3.7.0-SNAPSHOT
// (the in-repo fallback version string; Digital Asset injects real release versions only in CI via
// RELEASE_SUFFIX). The artifacts ARE from the v3.6.1 tag. DA's Artifactory publishes the same
// modules under release versions — adjust cantonOrg/cantonVersion if resolving from there.
val cantonOrg       = "com.daml"
// CANTON_KIT_VERSION names the version another tag publishes (v3.7.5 publishes 3.9.0-SNAPSHOT). It
// sets cantonVersion for both kms-driver-api (Compile) and kms-driver-testing (Test): the conformance
// job compiles the same driver source against the second tag's API and runs that tag's kit.
val cantonVersion   = sys.env.getOrElse("CANTON_KIT_VERSION", "3.7.0-SNAPSHOT")
// The BouncyCastle Canton 3.6.1 ships (shared_dependencies.json). The release launcher puts
// Canton's jar ahead of the driver's (bin/canton: `-cp canton.jar:$EXTRA_CLASSPATH`), so at runtime
// the driver runs on Canton's BouncyCastle whatever version it bundles; testing against the same
// one matters for the ECIES path, which completes decryption in BouncyCastle's own IESEngine.
val bouncyCastleVer = "1.85"
val grpcVersion     = "1.82.1"
val protobufVersion = "4.29.3"
// Two bundled libraries are held at versions with the fixes for three advisories (#372). This does
// not change the copies a participant runs: Canton's jar is ahead of the driver's on the classpath
// (see above), so classes both jars hold are loaded from Canton's. Canton 3.6.1, 3.7.2 and 3.7.5
// are built with guava 33.3.0-jre; 3.6.1 with opentelemetry-api 1.60.1, 3.7.2 and 3.7.5 with
// 1.67.0. The bundled copies are on the classpath of the tools run as
// `java -cp rutli-driver.jar …` and are what a scan of the jar reads.
// - guava comes in through gRPC, which asks for 33.5.0-android up to 1.82.4; 33.7.2 is the first
//   release with the fix for CVE-2026-102554. Same flavour as gRPC asks for.
// - opentelemetry-api: the driver refers to one OpenTelemetry type,
//   `io.opentelemetry.context.Context` (in opentelemetry-context, which opentelemetry-api brings),
//   as a parameter the SPI hands over. 1.67.0 is what Canton 3.7.2 and 3.7.5 are built with and
//   has the fixes for CVE-2026-45292 and CVE-2026-118259.
// When CONFORMANCE is set (to any value) both resolve as before this change: opentelemetry-api
// 1.60.1 (unless CONFORMANCE_OTEL_VERSION, below, names another) and no guava override. By default (the v3.6.1 leg) that run puts Canton's test modules of
// the pinned tag (v3.6.1) on the test classpath, with their OpenTelemetry SDK 1.60.1, and they get
// the API version they were built with; the v3.7.5 leg sets CONFORMANCE_OTEL_VERSION for its tag. It runs weekly and by hand, not on pull requests. Leave CONFORMANCE unset for
// `driver/assembly`: it refuses to run while it, CANTON_KIT_VERSION or CONFORMANCE_OTEL_VERSION is set.
val conformanceRun       = sys.env.contains("CONFORMANCE")
val guavaVersion         = "33.7.2-android"
// CONFORMANCE_OTEL_VERSION: the OpenTelemetry API the test modules of the tag under test are built
// with (1.67.0 for v3.7.5).
val openTelemetryVersion =
  sys.env.getOrElse("CONFORMANCE_OTEL_VERSION", if (conformanceRun) "1.60.1" else "1.67.0")
// The three conformance-job variables: each can change what a jar would bundle, and `driver/assembly`
// refuses while one is set, even to an empty value.
val conformanceVarsSet =
  Seq("CONFORMANCE", "CANTON_KIT_VERSION", "CONFORMANCE_OTEL_VERSION").filter(sys.env.contains)
// The two versions, exported but empty or blank, are values to `getOrElse` above and the build cannot load
// with them ("Revision cannot be empty"), so no task runs: that case is refused while loading, by name,
// wherever one of the two versions is used.
val emptyVersionVars =
  conformanceVarsSet.filter(name => name != "CONFORMANCE" && sys.env(name).trim.isEmpty)
def refusingEmpty(version: String): String = {
  if (emptyVersionVars.nonEmpty)
    throw new MessageOnlyException(
      s"build refused: ${emptyVersionVars.mkString(", ")} set but empty; give a version or unset (conformance job only)"
    )
  version
}

lazy val driver = (project in file("driver"))
  .settings(
    name := "rutli-driver",
    resolvers ++= Seq(
      Resolver.mavenLocal,
      Resolver.defaultLocal, // ivy local — where `publishLocal` puts the Canton API jars
    ) ++ sys.env
      .get("CANTON_ARTIFACTORY")
      .map(url => ("DigitalAsset" at url))
      .toSeq,
    libraryDependencies ++= Seq(
      cantonOrg %% "kms-driver-api" % refusingEmpty(cantonVersion),
      // pureconfig aligned to what kms-driver-api (v3.6.1) was built against — see its ivy.xml:
      // pureconfig-core 0.14.0. The umbrella pureconfig artifact adds pureconfig-generic, needed
      // for the semiauto config derivation in the factory. opentelemetry-api: see
      // openTelemetryVersion above (kms-driver-api itself asks for 1.60.1).
      "io.opentelemetry"       % "opentelemetry-api" % refusingEmpty(openTelemetryVersion),
      "com.github.pureconfig" %% "pureconfig"        % "0.14.0",
      "org.slf4j"              % "slf4j-api"         % "2.0.13",
      // Crypto for the Phase 0 SoftwareBackend (never for production).
      "org.bouncycastle"       % "bcprov-jdk18on"    % bouncyCastleVer,
      "org.bouncycastle"       % "bcpkix-jdk18on"    % bouncyCastleVer,
      "org.scalatest" %% "scalatest" % "3.2.19" % Test,
    ),
    // The upstream conformance suite (kms-driver-testing) transitively drags in a large slice of
    // Canton (community-base, daml-lf, ...), whose local publishing requires the `dpm` toolchain.
    // Gate it behind CONFORMANCE=1 so plain `sbt driver/test` runs the self-contained unit specs.
    // With CONFORMANCE=1 (and the full module set publishLocal'd), the conformance suite compiles
    // and runs too.
    libraryDependencies ++= (
      if (conformanceRun)
        Seq(cantonOrg %% "kms-driver-testing" % refusingEmpty(cantonVersion) % Test)
      else Seq.empty
    ),
    Test / unmanagedSources / excludeFilter := (
      if (conformanceRun) NothingFilter: FileFilter
      else ("*ConformanceTest.scala": FileFilter)
    ),
    // gRPC client for the FROST cosigner cluster. The Java stubs are generated ONCE from the shared
    // proto (frost/cosigner/proto/cosigner.proto) with native protoc + protoc-gen-grpc-java and
    // checked in under driver/src/main/java (regenerate with scripts/gen-grpc-java.sh). We do NOT
    // use the sbt-protoc/scalapb bridge — its socket-based codegen plugin hangs in some sandboxes.
    libraryDependencies ++= Seq(
      "io.grpc"             % "grpc-netty-shaded" % grpcVersion,
      "io.grpc"             % "grpc-protobuf"     % grpcVersion,
      "io.grpc"             % "grpc-stub"         % grpcVersion,
      // In-process transport: lets the driver tests drive a fake cosigner without a TLS listener.
      "io.grpc"             % "grpc-inprocess"    % grpcVersion % Test,
      "com.google.protobuf" % "protobuf-java"     % protobufVersion,
      // javax.annotation.Generated referenced by the generated grpc stubs (compile-time only).
      "org.apache.tomcat"   % "annotations-api"   % "6.0.53" % Provided,
    ),
    // gRPC's guava, moved to the release with the fix (guavaVersion above).
    dependencyOverrides ++= (
      if (conformanceRun) Seq.empty
      else Seq("com.google.guava" % "guava" % guavaVersion)
    ),
    // Rütli's own LICENSE and NOTICE plus the bundled dependencies' licenses, under META-INF/rutli/
    // in the jar. driver/THIRD-PARTY-LICENSES.txt is generated by scripts/third-party-licenses.sh.
    Compile / resourceGenerators += Def.task {
      val out  = (Compile / resourceManaged).value / "META-INF" / "rutli"
      val root = (ThisBuild / baseDirectory).value
      Seq(
        root / "LICENSE"                               -> out / "LICENSE",
        root / "NOTICE"                                -> out / "NOTICE",
        baseDirectory.value / "THIRD-PARTY-LICENSES.txt" -> out / "THIRD-PARTY-LICENSES.txt",
      ).map { case (from, to) => IO.copyFile(from, to); to }
    }.taskValue,
    // Every driver jar is made by this task (release script, CI, by hand), so the refusal is here.
    // Under taskIf nothing is resolved or compiled when it refuses.
    assembly := Def.taskIf {
      if (conformanceVarsSet.nonEmpty)
        throw new MessageOnlyException(
          s"assembly refused: ${conformanceVarsSet.mkString(", ")} set (conformance job only); unset to build the jar"
        )
      else assembly.value
    }.value,
    // Fat jar so the driver + BouncyCastle land on the Canton classpath as one artifact.
    assembly / assemblyJarName := "rutli-driver.jar",
    assembly / assemblyMergeStrategy := {
      case PathList("META-INF", "rutli", _*)    => MergeStrategy.first
      case PathList("META-INF", "services", _*) => MergeStrategy.concat
      // pom.properties of each bundled dependency: what SBOM and vulnerability scanners read to
      // identify the jar's contents (the release SBOM, scripts/release-assets.sh).
      case PathList("META-INF", "maven", _*)    => MergeStrategy.first
      // Dependencies' license and notice files are reproduced in META-INF/rutli/THIRD-PARTY-LICENSES.txt.
      case PathList("META-INF", _*)             => MergeStrategy.discard
      // scala-library's root LICENSE and NOTICE would otherwise read as this jar's own.
      case "LICENSE" | "NOTICE"                 => MergeStrategy.discard
      case "reference.conf"                     => MergeStrategy.concat
      case _                                    => MergeStrategy.first
    },
  )
