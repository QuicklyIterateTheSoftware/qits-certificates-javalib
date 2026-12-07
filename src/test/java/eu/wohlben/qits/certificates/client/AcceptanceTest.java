package eu.wohlben.qits.certificates.client;

import static eu.wohlben.qits.certificates.client.TestPki.DOMAIN;
import static eu.wohlben.qits.certificates.client.TestPki.PLATFORM_CA;
import static eu.wohlben.qits.certificates.client.TestPki.PUBLIC_INTERMEDIATE;
import static org.junit.jupiter.api.Assertions.assertEquals;

import eu.wohlben.qits.certificates.client.Acceptance.Verdict;
import eu.wohlben.qits.certificates.client.TestPki.Issued;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;

/** Every replacement rule of {@link Acceptance#decide}. */
class AcceptanceTest {

  private static final Instant NOW = Instant.now();

  private static final Set<String> SERVED = Set.of("svc.qits." + DOMAIN);

  private static HeldCertificate held(Issued issued, boolean temporary) throws Exception {
    return HeldCertificate.check(
        issued.chainPem(), issued.keyPem(), null, temporary, HeldCertificate.Origin.FILES,
        TestPki.PUBLIC_ROOT.anchors(), PLATFORM_CA.anchors(), DOMAIN, Set.of(), NOW);
  }

  private static HeldCertificate publicFor(long serial, Duration life) throws Exception {
    return held(PUBLIC_INTERMEDIATE.leaf(serial, life), false);
  }

  private static HeldCertificate publicFor(long serial, Duration life, List<String> names) throws Exception {
    return held(PUBLIC_INTERMEDIATE.leaf(serial, life, names), false);
  }

  private static HeldCertificate temporaryFor(long serial, Duration life) throws Exception {
    return held(PLATFORM_CA.leaf(serial, life), true);
  }

  private static Verdict decide(HeldCertificate held, HeldCertificate candidate, Set<String> served, boolean renew) {
    return Acceptance.decide(held, candidate, served, NOW, renew).verdict();
  }

  @Test
  void theSameSerialIsSame() throws Exception {
    HeldCertificate held = publicFor(1, Duration.ofDays(60));
    assertEquals(Verdict.SAME, decide(held, held, SERVED, true));
  }

  @Test
  void anyCheckedCertificateReplacesThePlaceholder_aTemporaryOneToo() throws Exception {
    HeldCertificate placeholder = Placeholder.create(SERVED, NOW);
    assertEquals(Verdict.TAKE, decide(placeholder, temporaryFor(2, Duration.ofDays(30)), SERVED, false));
    assertEquals(Verdict.TAKE, decide(placeholder, publicFor(3, Duration.ofDays(30)), SERVED, false));
  }

  @Test
  void anyCheckedCertificateReplacesAnUntrustedFile() throws Exception {
    HeldCertificate untrusted = held(TestPki.selfSigned(4), false);
    assertEquals(CertificateKind.UNTRUSTED, untrusted.kind());
    assertEquals(Verdict.TAKE, decide(untrusted, temporaryFor(5, Duration.ofDays(1)), SERVED, false));
  }

  @Test
  void aTemporaryOneIsTakenWhenThePublicOneHeldHasExpired() throws Exception {
    Issued old = PUBLIC_INTERMEDIATE.leaf(6, NOW.minus(Duration.ofDays(90)), NOW.plus(Duration.ofMinutes(1)), TestPki.NAMES);
    HeldCertificate held = held(old, false);
    HeldCertificate temporary = temporaryFor(7, Duration.ofDays(30));
    assertEquals(Verdict.REFUSE, Acceptance.decide(held, temporary, SERVED, NOW, false).verdict());
    assertEquals(Verdict.TAKE, Acceptance.decide(held, temporary, SERVED, NOW.plus(Duration.ofMinutes(2)), false).verdict());
  }

  @Test
  void aPublicOneReplacesATemporaryOneAtOnce_evenIfItEndsEarlierAndAddsNoName() throws Exception {
    HeldCertificate temporary = temporaryFor(8, Duration.ofDays(80));
    assertEquals(Verdict.TAKE, decide(temporary, publicFor(9, Duration.ofDays(30)), SERVED, false));
  }

  @Test
  void aTemporaryOneReplacesATemporaryOneOnlyWhenItEndsLater() throws Exception {
    HeldCertificate held = temporaryFor(10, Duration.ofDays(30));
    assertEquals(Verdict.TAKE, decide(held, temporaryFor(11, Duration.ofDays(31)), SERVED, false));
    assertEquals(Verdict.REFUSE, decide(held, temporaryFor(12, Duration.ofDays(29)), SERVED, true));
  }

  @Test
  void aTemporaryOneNeverReplacesAPublicOne_notEvenWhenAskedOrDue() throws Exception {
    HeldCertificate held = publicFor(13, Duration.ofDays(3));
    assertEquals(Verdict.REFUSE, decide(held, temporaryFor(14, Duration.ofDays(30)), SERVED, true));
  }

  @Test
  void aPublicOneThatEndsNoLaterIsRefused() throws Exception {
    HeldCertificate held = publicFor(15, Duration.ofDays(60));
    assertEquals(Verdict.REFUSE, decide(held, publicFor(16, Duration.ofDays(59)), SERVED, true));
  }

  @Test
  void aNewerPublicOneThatAddsNoServedNameIsIgnored() throws Exception {
    HeldCertificate held = publicFor(17, Duration.ofDays(60));
    assertEquals(Verdict.IGNORE, decide(held, publicFor(18, Duration.ofDays(90)), SERVED, false));
  }

  @Test
  void aNewerPublicOneThatAddsAServedNameIsTaken() throws Exception {
    HeldCertificate held = publicFor(19, Duration.ofDays(60), List.of(DOMAIN, "*." + DOMAIN, "*.qits." + DOMAIN));
    HeldCertificate wider =
        publicFor(20, Duration.ofDays(90), List.of(DOMAIN, "*." + DOMAIN, "*.qits." + DOMAIN, "*.dev.acme." + DOMAIN));
    Set<String> served = Set.of("svc.qits." + DOMAIN, "svc.dev.acme." + DOMAIN);
    assertEquals(Verdict.TAKE, decide(held, wider, served, false));
  }

  @Test
  void withoutServedNamesEveryNewerPublicOneIsTaken() throws Exception {
    assertEquals(Verdict.TAKE, decide(publicFor(21, Duration.ofDays(60)), publicFor(22, Duration.ofDays(90)), Set.of(), false));
  }

  @Test
  void aNewerPublicOneIsTakenWhenAskedFor() throws Exception {
    assertEquals(Verdict.TAKE, decide(publicFor(23, Duration.ofDays(60)), publicFor(24, Duration.ofDays(90)), SERVED, true));
  }

  @Test
  void aNewerPublicOneIsTakenOnceTheHeldOneEndsWithinSevenDays() throws Exception {
    HeldCertificate held = publicFor(25, Duration.ofDays(10));
    HeldCertificate newer = publicFor(26, Duration.ofDays(90));
    assertEquals(Verdict.IGNORE, Acceptance.decide(held, newer, SERVED, NOW, false).verdict());
    assertEquals(Verdict.TAKE, Acceptance.decide(held, newer, SERVED, NOW.plus(Duration.ofDays(3).plusHours(1)), false).verdict());
  }
}
