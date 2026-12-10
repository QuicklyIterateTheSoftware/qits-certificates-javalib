package eu.wohlben.qits.certificates.client;

import static eu.wohlben.qits.certificates.client.TestPki.DOMAIN;
import static eu.wohlben.qits.certificates.client.TestPki.PLATFORM_CA;
import static eu.wohlben.qits.certificates.client.TestPki.PUBLIC_INTERMEDIATE;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import eu.wohlben.qits.certificates.client.CertificatesApi.Reply;
import eu.wohlben.qits.certificates.client.Keeper.Outcome;
import eu.wohlben.qits.certificates.client.TestPki.FixedAccess;
import eu.wohlben.qits.certificates.client.TestPki.Issued;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

/** The holder's loop against a scripted qits-certificates and a clock. */
class KeeperTest {

  private static final Set<String> SERVED = Set.of("svc.qits." + DOMAIN, "svc.dev.acme." + DOMAIN);

  private static final List<String> WIDER =
      List.of(DOMAIN, "*." + DOMAIN, "*.qits." + DOMAIN, "*.dev.acme." + DOMAIN);

  /** A scripted A1: serves {@link #serving}, 304 for a tag that names it, 503 without one. */
  static final class FakeApi implements Keeper.Fetcher {
    volatile Issued serving;
    volatile boolean temporary;
    volatile String override;
    volatile int status;
    final List<String> ifNoneMatch = new CopyOnWriteArrayList<>();
    final List<Boolean> fresh = new CopyOnWriteArrayList<>();
    final AtomicInteger calls = new AtomicInteger();

    void serve(Issued issued, boolean temporary) {
      this.serving = issued;
      this.temporary = temporary;
      this.override = null;
    }

    @Override
    public Reply fetch(String tags, boolean freshBearer) throws Exception {
      calls.incrementAndGet();
      ifNoneMatch.add(String.valueOf(tags));
      fresh.add(freshBearer);
      if (status == 401 && !freshBearer) {
        return new Reply(401, null);
      }
      if (status == -1) {
        throw new java.net.ConnectException("Connection refused");
      }
      if (status != 0 && status != 401) {
        return new Reply(status, null);
      }
      if (serving == null) {
        return new Reply(503, null);
      }
      if (tags != null && tags.contains("\"" + serving.serial() + "\"")) {
        return new Reply(304, null);
      }
      return new Reply(200, CertificatesApi.parse(override != null ? override : serving.answer(temporary)));
    }
  }

  private final FakeApi api = new FakeApi();

  private final FixedAccess access = (FixedAccess) TestPki.access();

  private final AtomicReference<Instant> clock = new AtomicReference<>(Instant.now());

  private final AtomicInteger swaps = new AtomicInteger();

  private Keeper keeper;

  @AfterEach
  void stop() {
    if (keeper != null) {
      keeper.stop();
    }
  }

  private Keeper keeper(HeldCertificate initial, Set<String> served, Duration poll) {
    keeper = new Keeper(initial, api, access, clock::get, served, DOMAIN, poll);
    keeper.listen(swaps::incrementAndGet);
    return keeper;
  }

  private Keeper keeper(HeldCertificate initial) {
    return keeper(initial, SERVED, Duration.ofMinutes(10));
  }

  private HeldCertificate file(Issued issued) throws Exception {
    return HeldCertificate.check(
        issued.chainPem(), issued.keyPem(), null, false, HeldCertificate.Origin.FILES,
        access.publicRoots(), access.platformAnchors(), DOMAIN, Set.of(), clock.get());
  }

  private static Issued publicLeaf(long serial, Duration life) {
    return PUBLIC_INTERMEDIATE.leaf(serial, life);
  }

  @Test
  void atBootATemporaryOneIsTakenAndAPublicOneReplacesItAtOnce() {
    Keeper keeper = keeper(Placeholder.create(SERVED, clock.get()));
    api.serve(PLATFORM_CA.leaf(1, Duration.ofDays(80)), true);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals(CertificateKind.TEMPORARY, keeper.held().kind());
    assertEquals("null", api.ifNoneMatch.getFirst(), "nothing usable is held, so no If-None-Match");

    Issued letsEncrypt = publicLeaf(2, Duration.ofDays(30));
    api.serve(letsEncrypt, false);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals(CertificateKind.PUBLIC, keeper.held().kind());
    assertEquals(letsEncrypt.serial(), keeper.held().serial());
    assertEquals(2, swaps.get());
  }

  @Test
  void aHolderOfAPublicOneNeverTakesTheTemporaryOne_andStopsAskingForIt() throws Exception {
    Issued held = publicLeaf(3, Duration.ofDays(60));
    Keeper keeper = keeper(file(held));
    Issued temporary = PLATFORM_CA.leaf(4, Duration.ofDays(90));
    api.serve(temporary, true);
    assertEquals(Outcome.REFUSED, keeper.pass(false));
    assertEquals(held.serial(), keeper.held().serial());
    assertEquals(Outcome.SAME, keeper.pass(false));
    assertEquals("\"3\", \"4\"", api.ifNoneMatch.getLast());
    assertEquals(0, swaps.get());
  }

  @Test
  void aNewerOneThatAddsNoServedNameIsIgnored_untilAskedFor() throws Exception {
    Issued held = publicLeaf(5, Duration.ofDays(60));
    Keeper keeper = keeper(file(held));
    Issued newer = publicLeaf(6, Duration.ofDays(90));
    api.serve(newer, false);
    assertEquals(Outcome.IGNORED, keeper.pass(false));
    assertEquals(Outcome.SAME, keeper.pass(false));
    assertEquals("\"5\", \"6\"", api.ifNoneMatch.getLast());
    assertEquals(0, swaps.get());

    assertEquals(Outcome.TAKEN, keeper.pass(true));
    assertEquals("\"5\"", api.ifNoneMatch.getLast());
    assertEquals(newer.serial(), keeper.held().serial());
    assertEquals(1, swaps.get());
  }

  @Test
  void aNewerOneThatAddsAServedNameIsTakenAtOnce() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(7, Duration.ofDays(60))));
    api.serve(PUBLIC_INTERMEDIATE.leaf(8, Duration.ofDays(90), WIDER), false);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals("8", keeper.held().serial());
  }

  @Test
  void atTheDeadlineTheNewerOneIsTaken() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(9, Duration.ofDays(10))));
    api.serve(publicLeaf(10, Duration.ofDays(90)), false);
    assertEquals(Outcome.IGNORED, keeper.pass(false));
    clock.set(clock.get().plus(Duration.ofDays(3).plusHours(1)));
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals("\"9\"", api.ifNoneMatch.getLast(), "once due, the ignored serial is not sent");
    assertEquals("a", keeper.held().serial());
  }

  @Test
  void anOlderOneIsRefused() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(11, Duration.ofDays(60))));
    api.serve(publicLeaf(12, Duration.ofDays(30)), false);
    assertEquals(Outcome.REFUSED, keeper.pass(true));
    assertEquals("b", keeper.held().serial());
  }

  @Test
  void a401IsAskedOnceMoreWithAFreshBearer() {
    Keeper keeper = keeper(Placeholder.create(SERVED, clock.get()));
    api.serve(publicLeaf(13, Duration.ofDays(30)), false);
    api.status = 401;
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals(List.of(false, true), api.fresh);
  }

  @Test
  void noAnswerKeepsWhatIsHeld() throws Exception {
    HeldCertificate held = file(publicLeaf(14, Duration.ofDays(30)));
    Keeper keeper = keeper(held);
    assertEquals(Outcome.FAILED, keeper.pass(false), "503: no certificate yet");
    api.serve(publicLeaf(15, Duration.ofDays(60)), false);
    api.status = -1;
    assertEquals(Outcome.FAILED, keeper.pass(false));
    api.status = 403;
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertEquals(held, keeper.held());
  }

  @Test
  void aStagingOrNonPublicAnswerIsRefused() throws Exception {
    Keeper keeper = keeper(Placeholder.create(SERVED, clock.get()));
    Issued issued = publicLeaf(16, Duration.ofDays(30));
    api.serve(issued, false);
    api.override = new JsonObject(issued.answer(false)).put("staging", true).encode();
    assertEquals(Outcome.REFUSED, keeper.pass(false));
    api.override = new JsonObject(issued.answer(false)).put("kind", "workload").encode();
    assertEquals(Outcome.REFUSED, keeper.pass(false));
    assertEquals(CertificateKind.PLACEHOLDER, keeper.held().kind());
  }

  @Test
  void anAnswerWhoseChainNobodyTrustsIsRefused() {
    Keeper keeper = keeper(Placeholder.create(SERVED, clock.get()));
    api.serve(TestPki.STRANGER.leaf(17, Duration.ofDays(30)), false);
    assertEquals(Outcome.REFUSED, keeper.pass(false));
    assertEquals(CertificateKind.PLACEHOLDER, keeper.held().kind());
  }

  @Test
  void anUntrustedFileBecomesTemporaryOnceTheAnchorsAreKnown() throws Exception {
    access.anchors = Set.of();
    Issued temporary = PLATFORM_CA.leaf(18, Duration.ofDays(30));
    HeldCertificate held = file(temporary);
    assertEquals(CertificateKind.UNTRUSTED, held.kind());
    Keeper keeper = keeper(held);
    access.anchors = PLATFORM_CA.anchors();
    api.serve(temporary, true);
    assertEquals(Outcome.SAME, keeper.pass(false));
    assertEquals(CertificateKind.TEMPORARY, keeper.held().kind());
    assertEquals(0, swaps.get());
  }

  @Test
  void afterASwapTheLoopAsksAgainAtOnceWithTheNewSerial() throws Exception {
    Issued fetched = publicLeaf(0x30, Duration.ofDays(60));
    keeper(Placeholder.create(SERVED, clock.get()), SERVED, Duration.ofHours(1));
    api.serve(fetched, false);
    keeper.start("keeper-test");
    String acknowledgement = "\"" + fetched.serial() + "\"";
    long until = System.nanoTime() + Duration.ofSeconds(5).toNanos();
    while (!api.ifNoneMatch.contains(acknowledgement) && System.nanoTime() < until) {
      Thread.sleep(5);
    }
    assertEquals(List.of("null", acknowledgement), api.ifNoneMatch, "the 304 acknowledges the swap");
    Thread.sleep(50);
    assertEquals(2, api.calls.get(), "then it waits for the poll");
  }

  @Test
  void theWaitIsThePollButNeverPastTheDeadline() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(19, Duration.ofDays(7).plusMinutes(5))));
    Duration wait = keeper.nextWait();
    assertTrue(wait.compareTo(Duration.ofMinutes(5)) <= 0 && wait.compareTo(Duration.ofMinutes(4)) > 0, wait.toString());
    clock.set(clock.get().plus(Duration.ofMinutes(10)));
    assertEquals(Duration.ofMinutes(10), keeper.nextWait());
    Keeper noPoll = new Keeper(keeper.held(), api, access, clock::get, SERVED, DOMAIN, Duration.ZERO);
    assertEquals(Keeper.AFTER_DEADLINE, noPoll.nextWait());
  }

  // --- events ------------------------------------------------------------------------------------

  private static String issued(String serial, List<String> names, boolean temporary, boolean staging, Instant notAfter) {
    return new JsonObject()
        .put("kind", "public")
        .put("serial", serial)
        .put("previousSerial", "1")
        .put("names", new JsonArray(names))
        .put("addedNames", new JsonArray())
        .put("removedNames", new JsonArray())
        .put("notBefore", Instant.now().toString())
        .put("notAfter", notAfter.toString())
        .put("staging", staging)
        .put("source", "ORDERED")
        .put("temporary", temporary)
        .encode();
  }

  private static String expiring(String serial, String current) {
    return new JsonObject()
        .put("kind", "public")
        .put("holder", "application:qits-mirror")
        .put("serial", serial)
        .put("notAfter", Instant.now().toString())
        .put("currentSerial", current)
        .encode();
  }

  private Keeper running(HeldCertificate held) {
    Keeper keeper = keeper(held);
    api.serve(null, false);
    api.serving = null;
    keeper.start("keeper-test");
    return keeper;
  }

  @Test
  void issuedAsksOnlyWhenItAddsAServedName() throws Exception {
    Keeper keeper = running(file(publicLeaf(0x20, Duration.ofDays(60))));
    Instant later = Instant.now().plus(Duration.ofDays(90));
    assertFalse(keeper.handleEvent("CertificateIssued", issued("20", TestPki.NAMES, false, false, later)), "same serial");
    assertFalse(keeper.handleEvent("CertificateIssued", issued("21", TestPki.NAMES, false, false, later)), "covered");
    assertTrue(keeper.handleEvent("CertificateIssued", issued("22", WIDER, false, false, later)), "adds a name");
    assertFalse(keeper.handleEvent("CertificateIssued", issued("23", WIDER, true, false, later)), "temporary");
    assertFalse(keeper.handleEvent("CertificateIssued", issued("24", WIDER, false, true, later)), "staging");
    assertFalse(keeper.handleEvent(
        "CertificateIssued", new JsonObject(issued("25", WIDER, false, false, later)).put("kind", "workload").encode()));
    assertFalse(keeper.handleEvent("ProjectCreated", "{}"));
    assertThrows(IllegalArgumentException.class, () -> keeper.handleEvent("CertificateIssued", "not json"));
  }

  @Test
  void issuedAsksWhileATemporaryOneIsHeld() throws Exception {
    Keeper keeper = running(file(PLATFORM_CA.leaf(0x30, Duration.ofDays(30))));
    Instant end = keeper.held().notAfter();
    assertTrue(keeper.handleEvent("CertificateIssued", issued("31", TestPki.NAMES, false, false, end.minusSeconds(60))));
    assertTrue(keeper.handleEvent("CertificateIssued", issued("32", TestPki.NAMES, true, false, end.plusSeconds(60))));
    assertFalse(keeper.handleEvent("CertificateIssued", issued("33", TestPki.NAMES, true, false, end.minusSeconds(60))));
  }

  @Test
  void expiringAsksWhenItNamesTheHeldSerialAndANewerOneIsCurrent() throws Exception {
    Keeper keeper = running(file(publicLeaf(0x40, Duration.ofDays(60))));
    assertTrue(keeper.handleEvent("CertificateExpiring", expiring("40", "41")));
    assertTrue(keeper.handleEvent("CertificateExpiring", expiring("0040", "41")));
    assertFalse(keeper.handleEvent("CertificateExpiring", expiring("39", "41")), "another holder's serial");
    assertFalse(keeper.handleEvent("CertificateExpiring", expiring("40", "40")), "no newer one yet");
  }

  @Test
  void eventsDoNothingWhileTheLoopIsNotRunning() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(0x50, Duration.ofDays(60))));
    assertFalse(keeper.handleEvent("CertificateExpiring", expiring("50", "51")));
  }

  @Test
  void anExpiringEventFetchesAndSwapsOnTheLoopsThread() throws Exception {
    Keeper keeper = running(file(publicLeaf(0x60, Duration.ofDays(60))));
    Issued newer = publicLeaf(0x61, Duration.ofDays(90));
    awaitCalls(1);
    api.serve(newer, false);
    assertTrue(keeper.handleEvent("CertificateExpiring", expiring("60", "61")));
    long deadline = System.currentTimeMillis() + 5000;
    while (!"61".equals(keeper.held().serial()) && System.currentTimeMillis() < deadline) {
      Thread.sleep(20);
    }
    assertEquals("61", keeper.held().serial());
    assertEquals(1, swaps.get());
  }

  @Test
  void theLoopRetriesFromOneSecondWhileNothingAnswers() throws Exception {
    Keeper keeper = running(Placeholder.create(SERVED, clock.get()));
    awaitCalls(2);
    assertEquals(Outcome.FAILED, keeper.last());
    api.serve(publicLeaf(0x70, Duration.ofDays(30)), false);
    long deadline = System.currentTimeMillis() + 10_000;
    while (keeper.held().kind() != CertificateKind.PUBLIC && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    assertEquals(CertificateKind.PUBLIC, keeper.held().kind());
  }

  @Test
  void aPassThatThrowsAnErrorIsAFailure_notTheEndOfTheLoop() throws Exception {
    AtomicInteger thrown = new AtomicInteger();
    Issued letsEncrypt = publicLeaf(0x80, Duration.ofDays(30));
    Keeper.Fetcher throwing =
        (tags, fresh) -> {
          if (thrown.getAndIncrement() < 2) {
            throw thrown.get() == 1 ? new StackOverflowError() : new OutOfMemoryError("crafted");
          }
          return api.fetch(tags, fresh);
        };
    keeper = new Keeper(Placeholder.create(SERVED, clock.get()), throwing, access, clock::get, SERVED, DOMAIN, Duration.ofMinutes(10));
    assertEquals(Outcome.FAILED, keeper.passSafely(false));
    api.serve(letsEncrypt, false);
    keeper.start("keeper-test");
    long deadline = System.currentTimeMillis() + 10_000;
    while (keeper.held().kind() != CertificateKind.PUBLIC && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    assertEquals(CertificateKind.PUBLIC, keeper.held().kind());
    assertTrue(thrown.get() >= 3, "the loop ran after the second throw: " + thrown.get());
  }

  @Test
  void anExpiredOrUntrustedFileFromTheDeployerIsReplacedByTheFirstGoodAnswer() throws Exception {
    // qits-idp starts with any pair the deployer hands it (any-deployer-pair); the first checked
    // answer replaces it, a temporary one too.
    Instant now = clock.get();
    Issued expired = PUBLIC_INTERMEDIATE.leaf(0xB0, now.minus(Duration.ofDays(90)), now.minus(Duration.ofDays(1)), List.copyOf(WIDER));
    HeldCertificate held =
        new HeldCertificate(
            CertificateKind.UNTRUSTED,
            Pem.serial(expired.leaf()),
            expired.chain(),
            expired.keys().getPrivate(),
            Pem.dnsNames(expired.leaf()),
            expired.leaf().getNotBefore().toInstant(),
            expired.leaf().getNotAfter().toInstant());
    Keeper keeper = keeper(held);
    api.serve(PLATFORM_CA.leaf(0xB1, Duration.ofDays(30)), true);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals(CertificateKind.TEMPORARY, keeper.held().kind());
    api.serve(publicLeaf(0xB2, Duration.ofDays(60)), false);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertEquals(CertificateKind.PUBLIC, keeper.held().kind());
  }

  // --- a fetch that keeps failing stays visible (qits-3258) ---------------------------------------

  @Test
  void aFetchThatKeepsFailingIsSaidAgainEveryTenMinutes() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(0xA0, Duration.ofDays(60))));
    api.status = -1;
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertEquals(1, keeper.failuresSaid(), "the first failure is said");
    assertEquals(org.jboss.logging.Logger.Level.WARN, keeper.lastSaidLevel());

    clock.set(clock.get().plus(Duration.ofMinutes(9)));
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertEquals(1, keeper.failuresSaid(), "not again within ten minutes");

    clock.set(clock.get().plus(Duration.ofMinutes(1)));
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertEquals(2, keeper.failuresSaid(), "again after ten minutes");
    assertEquals(org.jboss.logging.Logger.Level.WARN, keeper.lastSaidLevel());
    assertFalse(keeper.renewalAtRisk(clock.get()), "60 days left: no risk yet");
  }

  @Test
  void aFetchThatFailsWithinSevenDaysOfTheEndIsAnErrorAndARisk() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(0xA1, Duration.ofDays(10))));
    api.status = 503;
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertFalse(keeper.renewalAtRisk(clock.get()));

    clock.set(clock.get().plus(Duration.ofDays(4)));
    assertEquals(Outcome.FAILED, keeper.pass(false));
    assertEquals(2, keeper.failuresSaid());
    assertEquals(org.jboss.logging.Logger.Level.ERROR, keeper.lastSaidLevel(), "6 days left");
    assertTrue(keeper.renewalAtRisk(clock.get()));

    api.status = 0;
    api.serve(publicLeaf(0xA2, Duration.ofDays(60)), false);
    assertEquals(Outcome.TAKEN, keeper.pass(false));
    assertFalse(keeper.renewalAtRisk(clock.get()), "renewed");
  }

  @Test
  void aDueCertificateIsNoRiskWhileTheFetchWorks() throws Exception {
    Keeper keeper = keeper(file(publicLeaf(0xA3, Duration.ofDays(5))));
    api.serve(publicLeaf(0xA3, Duration.ofDays(5)), false);
    assertEquals(Outcome.SAME, keeper.pass(false));
    assertFalse(keeper.renewalAtRisk(clock.get()), "qits-certificates answers; it renews in time");
  }

  @Test
  void theLoopLivesOnWhileNoBearerCanBeMinted() throws Exception {
    // What the MCP service did live: no oidc client, so every fetch failed before the request.
    AtomicInteger asked = new AtomicInteger();
    Keeper.Fetcher noBearer =
        (tags, fresh) -> {
          asked.incrementAndGet();
          throw new java.io.IOException("no bearer: no oidc client named 'qits' is configured");
        };
    keeper =
        new Keeper(
            file(publicLeaf(0xA4, Duration.ofDays(60))), noBearer, access, clock::get, SERVED, DOMAIN,
            Duration.ofMinutes(10));
    keeper.start("keeper-test");
    long deadline = System.currentTimeMillis() + 10_000;
    while (asked.get() < 3 && System.currentTimeMillis() < deadline) {
      Thread.sleep(50);
    }
    assertTrue(asked.get() >= 3, "the loop retried after each failure: " + asked.get());
    assertTrue(keeper.running());
    assertEquals(Outcome.FAILED, keeper.last());
  }

  @Test
  void anOversizedEventPayloadIsRefused() throws Exception {
    Keeper keeper = running(file(publicLeaf(0x90, Duration.ofDays(60))));
    String big = "{\"kind\":\"public\",\"pad\":\"" + " ".repeat(CertificatesApi.MAX_BODY) + "\"}";
    assertThrows(IllegalArgumentException.class, () -> keeper.handleEvent("CertificateIssued", big));
  }

  private void awaitCalls(int count) throws InterruptedException {
    long deadline = System.currentTimeMillis() + 5000;
    while (api.calls.get() < count && System.currentTimeMillis() < deadline) {
      Thread.sleep(20);
    }
    assertTrue(api.calls.get() >= count, "calls: " + api.calls.get());
  }
}
