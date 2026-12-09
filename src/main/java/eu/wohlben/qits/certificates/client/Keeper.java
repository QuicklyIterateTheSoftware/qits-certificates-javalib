package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.certificates.client.Acceptance.Decision;
import eu.wohlben.qits.certificates.client.CertificatesApi.Answer;
import eu.wohlben.qits.certificates.client.CertificatesApi.Reply;
import io.vertx.core.json.JsonArray;
import io.vertx.core.json.JsonObject;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Supplier;
import org.jboss.logging.Logger;

/**
 * The holder's state and its fetch loop, without CDI: what {@link PublicCertificateHolder} runs,
 * and what the unit tests drive with a fake API and a clock.
 */
final class Keeper {

  private static final Logger LOG = Logger.getLogger(PublicCertificateHolder.class);

  static final Duration FIRST_BACKOFF = Duration.ofSeconds(1);

  static final Duration MAX_BACKOFF = Duration.ofSeconds(30);

  /** How often a fetch that keeps failing is logged again above DEBUG. */
  static final Duration SAY_AGAIN = Duration.ofMinutes(10);

  /** The wait once the held certificate is due and polling is off. */
  static final Duration AFTER_DEADLINE = Duration.ofHours(1);

  /** What one pass did. */
  enum Outcome {
    /** A new certificate was swapped in. */
    TAKEN,
    /** 304, or the certificate held. */
    SAME,
    /** A newer certificate that adds no served name; the held one stays (the SAN rule). */
    IGNORED,
    /** The answer failed a check or must not replace the held one. */
    REFUSED,
    /** No answer: qits-certificates is down, refused the bearer, or holds nothing yet. */
    FAILED
  }

  /** The request: {@code fresh} asks for a newly minted bearer, after a 401. */
  @FunctionalInterface
  interface Fetcher {
    Reply fetch(String ifNoneMatch, boolean fresh) throws Exception;
  }

  private final Fetcher fetcher;

  private final CertificatesAccess access;

  private final Supplier<Instant> clock;

  private final Set<String> served;

  private final String domain;

  private final Duration poll;

  private final List<Runnable> listeners = new CopyOnWriteArrayList<>();

  private final BlockingQueue<Boolean> wakes = new ArrayBlockingQueue<>(1);

  private final AtomicBoolean renewAsked = new AtomicBoolean();

  private volatile HeldCertificate held;

  /** A serial answered and not taken (ignored or refused), sent as a second If-None-Match tag. */
  private volatile String known;

  /** The serial last refused, so the WARN is written once per serial. */
  private volatile String refusedSerial;

  private volatile boolean failing;

  /** When the current run of failures began, and when it was last logged above DEBUG. */
  private volatile Instant failingSince;

  private volatile Instant lastSaid;

  private volatile Logger.Level lastSaidLevel;

  private volatile int failuresSaid;

  private volatile Outcome last;

  private volatile Thread thread;

  Keeper(
      HeldCertificate initial,
      Fetcher fetcher,
      CertificatesAccess access,
      Supplier<Instant> clock,
      Set<String> served,
      String domain,
      Duration poll) {
    this.held = initial;
    this.fetcher = fetcher;
    this.access = access;
    this.clock = clock;
    this.served = Set.copyOf(served);
    this.domain = domain;
    this.poll = poll;
  }

  HeldCertificate held() {
    return held;
  }

  Outcome last() {
    return last;
  }

  Set<String> served() {
    return served;
  }

  void listen(Runnable listener) {
    listeners.add(listener);
  }

  boolean running() {
    return thread != null;
  }

  synchronized void start(String name) {
    if (thread == null) {
      Thread loop = Thread.ofVirtual().name(name).unstarted(this::run);
      thread = loop;
      loop.start();
    }
  }

  void stop() {
    Thread running = thread;
    thread = null;
    if (running != null) {
      running.interrupt();
    }
  }

  /** Ask the loop to fetch now and take a newer certificate even if it adds no served name. */
  void refresh() {
    renewAsked.set(true);
    wakes.offer(Boolean.TRUE);
  }

  private void run() {
    Duration backoff = FIRST_BACKOFF;
    boolean acknowledging = false;
    while (thread == Thread.currentThread() && !Thread.currentThread().isInterrupted()) {
      boolean renew = renewAsked.getAndSet(false);
      Outcome outcome = passSafely(renew);
      Duration wait;
      if (outcome == Outcome.FAILED) {
        if (renew) {
          renewAsked.set(true);
        }
        wait = backoff;
        backoff = backoff.multipliedBy(2).compareTo(MAX_BACKOFF) > 0 ? MAX_BACKOFF : backoff.multipliedBy(2);
      } else if (outcome == Outcome.TAKEN && !acknowledging) {
        // Ask again at once with the new serial: qits-certificates counts that 304 as taken and
        // stops warning this service (CertificateExpiring) about the old one.
        acknowledging = true;
        backoff = FIRST_BACKOFF;
        wait = Duration.ZERO;
      } else {
        acknowledging = false;
        backoff = FIRST_BACKOFF;
        wait = nextWait();
      }
      try {
        wakes.poll(wait.toMillis(), TimeUnit.MILLISECONDS);
      } catch (InterruptedException stopped) {
        return;
      } catch (Throwable unexpected) {
        // Nothing above throws; if it ever does, the loop still lives.
        LOG.errorf("the public certificate loop's wait failed with %s", unexpected.toString());
      }
    }
  }

  /**
   * The wait after an answer: the poll period, but never past {@code notAfter} − 7 days of a
   * usable certificate; once that has passed, the poll period or an hour.
   */
  Duration nextWait() {
    Duration wait = poll.isPositive() ? poll : AFTER_DEADLINE;
    HeldCertificate current = held;
    Instant now = clock.get();
    if (current.usable(now) && !current.due(now)) {
      Duration untilDue = Duration.between(now, current.notAfter().minus(HeldCertificate.RENEW_BEFORE));
      if (untilDue.compareTo(wait) < 0) {
        wait = untilDue;
      }
    }
    return wait;
  }

  /**
   * One pass that never throws: any {@link Throwable} from one bad answer (a deeply nested
   * structure, an exhausted heap) is logged and counts as {@code FAILED}, so the next pass still
   * runs and renewal never stops for good.
   */
  Outcome passSafely(boolean renew) {
    try {
      return pass(renew);
    } catch (Throwable unexpected) {
      LOG.errorf(
          "a pass for the public certificate failed with %s; the loop goes on and keeps %s",
          unexpected.getClass().getName(), held.serial());
      if (!failing) {
        failing = true;
        failingSince = clock.get();
        lastSaid = failingSince;
      }
      return last = Outcome.FAILED;
    }
  }

  /** One pass: ask A1, check the answer, decide, swap. */
  synchronized Outcome pass(boolean renew) {
    Instant now = clock.get();
    HeldCertificate current = reclassified(held, now);
    String ifNoneMatch = ifNoneMatch(current, now, renew);
    Reply reply;
    try {
      reply = fetcher.fetch(ifNoneMatch, false);
      if (reply.status() == 401) {
        reply = fetcher.fetch(ifNoneMatch, true);
      }
    } catch (InterruptedException interrupted) {
      Thread.currentThread().interrupt();
      return last = Outcome.FAILED;
    } catch (Exception unreachable) {
      failed(unreachable.getMessage() == null ? unreachable.getClass().getSimpleName() : unreachable.getMessage());
      return last = Outcome.FAILED;
    }
    switch (reply.status()) {
      case 200 -> {}
      case 304 -> {
        recovered();
        return last = Outcome.SAME;
      }
      case 503 -> {
        failed("qits-certificates holds no certificate yet (503)");
        return last = Outcome.FAILED;
      }
      default -> {
        failed("qits-certificates answered " + reply.status());
        return last = Outcome.FAILED;
      }
    }
    recovered();
    Answer answer = reply.answer();
    if (answer.kind() != null && !"public".equals(answer.kind())) {
      return last = refused(answer.serial(), "it is a " + answer.kind() + " certificate, not public");
    }
    if (answer.staging()) {
      return last = refused(answer.serial(), "it is a Let's Encrypt staging certificate");
    }
    HeldCertificate candidate;
    try {
      candidate =
          HeldCertificate.check(
              answer.chainOrCertificate(),
              answer.key(),
              answer.serial(),
              answer.temporary(),
              HeldCertificate.Origin.ANSWER,
              access.publicRoots(),
              access.platformAnchors(),
              domain,
              served,
              now);
    } catch (HeldCertificate.Refused refused) {
      return last = refused(answer.serial(), refused.getMessage());
    }
    Decision decision = Acceptance.decide(current, candidate, served, now, renew);
    switch (decision.verdict()) {
      case SAME -> {
        return last = Outcome.SAME;
      }
      case IGNORE -> {
        if (!candidate.serial().equals(known)) {
          LOG.infof(
              "public certificate %s is not taken: %s; %s stays",
              candidate.serial(), decision.reason(), current.serial());
        }
        known = candidate.serial();
        return last = Outcome.IGNORED;
      }
      case REFUSE -> {
        return last = refused(candidate.serial(), decision.reason());
      }
      case TAKE -> {
        swap(current, candidate, decision.reason());
        return last = Outcome.TAKEN;
      }
    }
    throw new IllegalStateException("no verdict");
  }

  /** {@code "<held>"}, plus a serial answered and not taken, unless a newer one is wanted now. */
  private String ifNoneMatch(HeldCertificate current, Instant now, boolean renew) {
    if (!current.usable(now)) {
      return null;
    }
    String tags = "\"" + current.serial() + "\"";
    String other = known;
    if (other != null && !renew && !current.due(now) && !other.equals(current.serial())) {
      tags += ", \"" + other + "\"";
    }
    return tags;
  }

  /** An untrusted file may chain to the anchors once they are known; checked again each pass. */
  private HeldCertificate reclassified(HeldCertificate current, Instant now) {
    if (current.kind() != CertificateKind.UNTRUSTED) {
      return current;
    }
    CertificateKind kind = CertificateKind.UNTRUSTED;
    if (HeldCertificate.validates(current.chain(), access.publicRoots(), now)) {
      kind = CertificateKind.PUBLIC;
    } else if (HeldCertificate.validates(current.chain(), access.platformAnchors(), now)) {
      kind = CertificateKind.TEMPORARY;
    }
    if (kind == CertificateKind.UNTRUSTED) {
      return current;
    }
    HeldCertificate again =
        new HeldCertificate(
            kind, current.serial(), current.chain(), current.key(), current.names(), current.notBefore(), current.notAfter());
    held = again;
    LOG.infof("the deployer's certificate %s is %s after all", again.serial(), kind);
    return again;
  }

  private void swap(HeldCertificate previous, HeldCertificate next, String reason) {
    held = next;
    known = null;
    refusedSerial = null;
    LOG.infof(
        "public certificate %s (%s, %d names, until %s) swapped in for %s (%s): %s",
        next.serial(),
        next.kind(),
        next.names().size(),
        next.notAfter(),
        previous.serial(),
        previous.kind(),
        reason);
    for (Runnable listener : listeners) {
      try {
        listener.run();
      } catch (RuntimeException failed) {
        LOG.warnf("a listener of the public certificate failed: %s", failed.toString());
      }
    }
  }

  private Outcome refused(String serial, String reason) {
    String canonical = Pem.canonicalSerial(serial);
    if (canonical != null && !canonical.equals(refusedSerial)) {
      LOG.warnf("public certificate %s from qits-certificates is NOT taken: %s", canonical, reason);
    }
    refusedSerial = canonical;
    known = canonical;
    return Outcome.REFUSED;
  }

  /**
   * A fetch failed. The first failure is logged at WARN, and again every {@link #SAY_AGAIN} while
   * the fetches keep failing. Once the held certificate is within 7 days of its end the level is
   * ERROR, logged at once on that change. Every other failure is DEBUG.
   */
  private void failed(String why) {
    Instant now = clock.get();
    HeldCertificate current = held;
    Logger.Level level = current.due(now) ? Logger.Level.ERROR : Logger.Level.WARN;
    if (!failing) {
      failing = true;
      failingSince = now;
      say(
          level,
          now,
          "the public certificate could not be fetched: %s. Keeping %s (%s, until %s). Said again"
              + " every 10 minutes while it fails.",
          why,
          current.serial(),
          current.kind(),
          current.notAfter());
    } else if (lastSaid == null
        || !now.isBefore(lastSaid.plus(SAY_AGAIN))
        || (level == Logger.Level.ERROR && lastSaidLevel != Logger.Level.ERROR)) {
      say(
          level,
          now,
          "the public certificate still cannot be fetched (failing since %s): %s. Keeping %s (%s,"
              + " until %s).",
          failingSince,
          why,
          current.serial(),
          current.kind(),
          current.notAfter());
    } else {
      LOG.debugf("the public certificate could not be fetched: %s", why);
    }
  }

  private void say(Logger.Level level, Instant now, String format, Object... parameters) {
    LOG.logf(level, format, parameters);
    lastSaid = now;
    lastSaidLevel = level;
    failuresSaid++;
  }

  private void recovered() {
    if (failing) {
      failing = false;
      failingSince = null;
      lastSaid = null;
      LOG.info("the public certificate can be fetched again");
    }
  }

  /**
   * Whether the held certificate ends within 7 days, or has ended, and the last fetch failed: then
   * nothing renews it in time unless qits-certificates is reached again.
   */
  boolean renewalAtRisk(Instant now) {
    return failing && held.due(now);
  }

  /** How many failures were logged above DEBUG since the start; for a test. */
  int failuresSaid() {
    return failuresSaid;
  }

  /** The level the last failure above DEBUG was logged at; for a test. */
  Logger.Level lastSaidLevel() {
    return lastSaidLevel;
  }

  // --- events ------------------------------------------------------------------------------------

  /**
   * Acts on {@code CertificateIssued} or {@code CertificateExpiring} and ignores every other name.
   * It never fetches itself: it wakes the loop, so a slow API never holds the event listener.
   *
   * @return whether it asked for a fetch
   * @throws IllegalArgumentException when the payload does not decode
   */
  boolean handleEvent(String name, String payload) {
    if (!PublicCertificateHolder.EVENT_ISSUED.equals(name)
        && !PublicCertificateHolder.EVENT_EXPIRING.equals(name)) {
      return false;
    }
    if (payload == null || payload.length() > CertificatesApi.MAX_BODY) {
      throw new IllegalArgumentException(name + " is empty or longer than " + CertificatesApi.MAX_BODY);
    }
    JsonObject event;
    try {
      event = new JsonObject(payload);
    } catch (RuntimeException notJson) {
      throw new IllegalArgumentException(name + " does not decode");
    }
    if (!"public".equals(event.getString("kind")) || !running()) {
      return false;
    }
    HeldCertificate current = held;
    Instant now = clock.get();
    String serial = Pem.canonicalSerial(string(event, "serial"));
    boolean wanted =
        PublicCertificateHolder.EVENT_ISSUED.equals(name)
            ? issuedWanted(current, now, event, serial)
            : expiringWanted(current, serial, Pem.canonicalSerial(string(event, "currentSerial")));
    if (wanted) {
      LOG.debugf("%s %s: fetching the public certificate", name, serial);
      refresh();
    }
    return wanted;
  }

  private boolean issuedWanted(HeldCertificate current, Instant now, JsonObject event, String serial) {
    if (serial == null || serial.equals(current.serial()) || bool(event, "staging")) {
      return false;
    }
    if (!current.usable(now) || current.due(now)) {
      return true;
    }
    boolean temporary = bool(event, "temporary");
    if (current.kind() == CertificateKind.TEMPORARY) {
      return !temporary || instant(event, "notAfter").map(end -> end.isAfter(current.notAfter())).orElse(true);
    }
    if (temporary) {
      return false;
    }
    return ServedNames.addsServedName(served, current.names(), strings(event, "names"));
  }

  private static boolean expiringWanted(HeldCertificate current, String serial, String currentSerial) {
    return serial != null
        && serial.equals(current.serial())
        && currentSerial != null
        && !currentSerial.equals(current.serial());
  }

  private static String string(JsonObject event, String field) {
    Object value = event.getValue(field);
    return value == null ? null : value.toString();
  }

  private static boolean bool(JsonObject event, String field) {
    Object value = event.getValue(field);
    return value instanceof Boolean flag ? flag : value != null && "true".equalsIgnoreCase(value.toString());
  }

  private static java.util.Optional<Instant> instant(JsonObject event, String field) {
    try {
      String value = string(event, field);
      return value == null ? java.util.Optional.empty() : java.util.Optional.of(Instant.parse(value));
    } catch (RuntimeException unreadable) {
      return java.util.Optional.empty();
    }
  }

  private static List<String> strings(JsonObject event, String field) {
    List<String> values = new ArrayList<>();
    Object raw = event.getValue(field);
    if (raw instanceof JsonArray array) {
      for (Object value : array) {
        if (value != null) {
          values.add(value.toString().toLowerCase(Locale.ROOT));
        }
      }
    }
    return values;
  }
}
