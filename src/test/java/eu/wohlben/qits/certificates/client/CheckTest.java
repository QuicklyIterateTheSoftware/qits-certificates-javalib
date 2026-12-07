package eu.wohlben.qits.certificates.client;

import static eu.wohlben.qits.certificates.client.TestPki.DOMAIN;
import static eu.wohlben.qits.certificates.client.TestPki.PLATFORM_CA;
import static eu.wohlben.qits.certificates.client.TestPki.PUBLIC_INTERMEDIATE;
import static eu.wohlben.qits.certificates.client.TestPki.PUBLIC_ROOT;
import static eu.wohlben.qits.certificates.client.TestPki.STRANGER;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.HeldCertificate.Origin;
import eu.wohlben.qits.certificates.client.HeldCertificate.Refused;
import eu.wohlben.qits.certificates.client.TestPki.Issued;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.cert.X509Certificate;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Every acceptance and refusal rule of {@link HeldCertificate#check}, on generated CAs. */
class CheckTest {

  private static final Instant NOW = Instant.now();

  private static HeldCertificate check(Issued issued, String serial, boolean temporary, Origin origin, Set<String> served)
      throws Refused {
    return HeldCertificate.check(
        issued.chainPem(), issued.keyPem(), serial, temporary, origin,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, served, NOW);
  }

  private static HeldCertificate answer(Issued issued, boolean temporary) throws Refused {
    return check(issued, issued.serial(), temporary, Origin.ANSWER, Set.of());
  }

  private static String refusal(Issued issued, boolean temporary) {
    return assertThrows(Refused.class, () -> answer(issued, temporary)).getMessage();
  }

  @Test
  void aLetsEncryptChainIsPublic() throws Exception {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(0x0abcL, Duration.ofDays(60));
    HeldCertificate held = answer(issued, false);
    assertEquals(CertificateKind.PUBLIC, held.kind());
    assertEquals("abc", held.serial());
    assertEquals(Set.copyOf(TestPki.NAMES), held.names());
    assertEquals(2, held.chain().size());
  }

  @Test
  void theTemporaryFlagMakesEvenAPublicChainTemporary() throws Exception {
    assertEquals(CertificateKind.TEMPORARY, answer(PUBLIC_INTERMEDIATE.leaf(2, Duration.ofDays(60)), true).kind());
  }

  @Test
  void aPlatformCaChainIsTemporaryWhateverTheFlagSays() throws Exception {
    Issued issued = PLATFORM_CA.leaf(3, Duration.ofDays(30));
    assertEquals(CertificateKind.TEMPORARY, answer(issued, true).kind());
    assertEquals(CertificateKind.TEMPORARY, answer(issued, false).kind());
  }

  @Test
  void anAnswerThatChainsToNoKnownRootIsRefused() {
    assertEquals(
        "it chains to neither a public root nor a platform anchor",
        refusal(STRANGER.leaf(4, Duration.ofDays(30)), false));
    assertEquals(
        "it chains to neither a public root nor a platform anchor",
        refusal(TestPki.selfSigned(5), false));
  }

  @Test
  void theDeployersFilesMayBeUntrustedAndAreServedAsSuch() throws Exception {
    assertEquals(CertificateKind.UNTRUSTED, check(TestPki.selfSigned(6), null, false, Origin.FILES, Set.of()).kind());
    assertEquals(CertificateKind.PUBLIC, check(PUBLIC_INTERMEDIATE.leaf(7, Duration.ofDays(30)), null, false, Origin.FILES, Set.of()).kind());
  }

  @Test
  void aKeyOfAnotherCertificateIsRefused() {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(8, Duration.ofDays(30));
    Issued other = PUBLIC_INTERMEDIATE.leaf(9, Duration.ofDays(30));
    Refused refused =
        assertThrows(Refused.class, () -> HeldCertificate.check(
            issued.chainPem(), other.keyPem(), issued.serial(), false, Origin.ANSWER,
            PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW));
    assertEquals("the key does not belong to the certificate", refused.getMessage());
  }

  @Test
  void anRsaKeyForAnEcCertificateIsRefused() {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(10, Duration.ofDays(30));
    String rsa = Pem.pkcs8(TestPki.rsa().getPrivate());
    assertThrows(Refused.class, () -> HeldCertificate.check(
        issued.chainPem(), rsa, null, false, Origin.ANSWER,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW));
  }

  @Test
  void aSerialThatIsNotTheLeafsIsRefused_caseAndLeadingZerosDoNotMatter() throws Exception {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(0xabcdL, Duration.ofDays(30));
    assertEquals("abcd", check(issued, "\"00ABCD\"", false, Origin.ANSWER, Set.of()).serial());
    Refused refused = assertThrows(Refused.class, () -> check(issued, "abce", false, Origin.ANSWER, Set.of()));
    assertEquals("the answer names serial abce and the certificate is abcd", refused.getMessage());
  }

  @Test
  void anExpiredOrNotYetValidCertificateIsRefused() {
    Instant now = Instant.now();
    Issued expired = PUBLIC_INTERMEDIATE.leaf(11, now.minus(Duration.ofDays(90)), now.minus(Duration.ofDays(1)), TestPki.NAMES);
    Issued early = PUBLIC_INTERMEDIATE.leaf(12, now.plus(Duration.ofDays(1)), now.plus(Duration.ofDays(90)), TestPki.NAMES);
    assertTrue(refusal(expired, false).startsWith("it is not valid now"));
    assertTrue(refusal(early, false).startsWith("it is not valid now"));
  }

  @Test
  void aNameOutsideTheDomainIsRefused() {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(13, Duration.ofDays(30), List.of(DOMAIN, "*." + DOMAIN, "evil.example.org"));
    assertEquals("it carries evil.example.org, which is outside example.test", refusal(issued, false));
  }

  @Test
  void withoutADomainTheNamesAreNotBoundToOne() throws Exception {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(14, Duration.ofDays(30), List.of("anything.example.org"));
    assertEquals(CertificateKind.PUBLIC, HeldCertificate.check(
        issued.chainPem(), issued.keyPem(), null, false, Origin.ANSWER,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), null, Set.of(), NOW).kind());
  }

  @Test
  void aCertificateThatCoversNoServedNameIsRefused() throws Exception {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(15, Duration.ofDays(30), List.of(DOMAIN, "*." + DOMAIN));
    Refused refused = assertThrows(Refused.class, () -> check(issued, null, false, Origin.ANSWER, Set.of("svc.qits." + DOMAIN)));
    assertEquals("it covers none of the names this service serves", refused.getMessage());
    assertEquals(CertificateKind.PUBLIC, check(issued, null, false, Origin.ANSWER, Set.of("svc." + DOMAIN, "svc.qits." + DOMAIN)).kind());
  }

  @Test
  void aCertificateWithoutDnsNamesIsRefused() {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(16, Duration.ofDays(30), List.of());
    assertEquals("it carries no DNS name", refusal(issued, false));
  }

  @Test
  void acme4jsSec1KeyAndAPkcs1RsaKeyAreRead() throws Exception {
    // acme4j writes a Bouncy Castle key as SEC1, with the curve named in [0].
    java.security.KeyPairGenerator generator =
        java.security.KeyPairGenerator.getInstance("EC", new org.bouncycastle.jce.provider.BouncyCastleProvider());
    generator.initialize(new java.security.spec.ECGenParameterSpec("secp256r1"));
    KeyPair bc = generator.generateKeyPair();
    X509Certificate ecLeaf = TestPki.sign("CN=" + DOMAIN, PUBLIC_INTERMEDIATE.certificate().getSubjectX500Principal().getName(), bc,
        PUBLIC_INTERMEDIATE.keys(), BigInteger.valueOf(17), false, NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofDays(30)), TestPki.NAMES);
    String sec1 = TestPki.pem(bc.getPrivate());
    assertTrue(sec1.contains("BEGIN EC PRIVATE KEY"), sec1.substring(0, 40));
    assertEquals("11", HeldCertificate.check(
        Pem.chain(List.of(ecLeaf, PUBLIC_INTERMEDIATE.certificate())), sec1, null, false, Origin.FILES,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW).serial());

    KeyPair rsa = TestPki.rsa();
    X509Certificate leaf = TestPki.sign("CN=" + DOMAIN, PUBLIC_INTERMEDIATE.certificate().getSubjectX500Principal().getName(), rsa,
        PUBLIC_INTERMEDIATE.keys(), BigInteger.valueOf(18), false, NOW.minus(Duration.ofHours(1)), NOW.plus(Duration.ofDays(30)), TestPki.NAMES);
    String pkcs1 = TestPki.pem(rsa.getPrivate());
    assertTrue(pkcs1.contains("BEGIN RSA PRIVATE KEY"), pkcs1.substring(0, 40));
    HeldCertificate held = HeldCertificate.check(
        Pem.chain(List.of(leaf, PUBLIC_INTERMEDIATE.certificate())), pkcs1, null, false, Origin.FILES,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW);
    assertEquals(CertificateKind.PUBLIC, held.kind());
    assertTrue(held.keyPem().startsWith("-----BEGIN PRIVATE KEY-----"));
  }

  @Test
  void noRefusalQuotesTheKey() {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(19, Duration.ofDays(30));
    String key = issued.keyPem();
    String body = key.lines().filter(line -> !line.startsWith("-----")).findFirst().orElseThrow();
    String broken = key.replace(body, body.substring(0, body.length() - 8) + "!!!!!!!!");
    Refused refused = assertThrows(Refused.class, () -> HeldCertificate.check(
        issued.chainPem(), broken, null, false, Origin.ANSWER,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW));
    assertFalse(refused.getMessage().contains(body.substring(0, 16)), refused.getMessage());
    Refused garbage = assertThrows(Refused.class, () -> HeldCertificate.check(
        issued.chainPem(), "-----BEGIN PRIVATE KEY-----\nQUJD\n-----END PRIVATE KEY-----\n", null, false, Origin.ANSWER,
        PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW));
    assertEquals("the key is not a usable PRIVATE KEY", garbage.getMessage());
  }

  @Test
  void toStringNeverPrintsTheKey() throws Exception {
    Issued issued = PUBLIC_INTERMEDIATE.leaf(20, Duration.ofDays(30));
    String body = issued.keyPem().lines().filter(line -> !line.startsWith("-----")).findFirst().orElseThrow();
    assertFalse(answer(issued, false).toString().contains(body));
    assertFalse(issued.parsed(false).toString().contains(body));
  }
}
