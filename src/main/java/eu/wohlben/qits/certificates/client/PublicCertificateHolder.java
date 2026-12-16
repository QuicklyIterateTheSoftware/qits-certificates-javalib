package eu.wohlben.qits.certificates.client;

import eu.wohlben.qits.ingress.tls.CertificateSource;
import eu.wohlben.qits.ingress.tls.PemPair;
import eu.wohlben.qits.trust.BearerSource;
import io.quarkus.runtime.ShutdownEvent;
import io.quarkus.runtime.StartupEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import org.eclipse.microprofile.config.Config;
import org.jboss.logging.Logger;

/**
 * <b>The platform's public certificate, held in memory and kept current</b> (qits-3258). The
 * {@link CertificateSource} of qits-ingress-core: being an {@code @ApplicationScoped} bean of that
 * type, it replaces qits-ingress-core's default file source. The listener on 443 serves what this
 * holds through {@link WildcardKeyStore}, a key manager the TLS engine asks on every handshake: a
 * new certificate is served from the next handshake on, with no restart and no reload.
 *
 * <p><b>Boot order</b>, so the listener binds at once:
 *
 * <ol>
 *   <li>the deployer's files, {@code QITS_TLS_CERT_FILE} and {@code QITS_TLS_KEY_FILE} (swarm
 *       secrets, or the edge volume's {@code current}). When either variable is set, both files
 *       must be readable and a usable pair, or the service does not start: there is no fallback;
 *   <li>a fetch from qits-certificates (API A1 by its host name on 443), retried from 1 s
 *       doubling to 30 s. It starts at {@link StartupEvent}, never earlier: the TLS listener asks
 *       for the certificate before the oidc client can mint a bearer, and a fetch then would
 *       only fail;
 *   <li>only when neither variable is set and the service turned the holder on itself ({@code
 *       qits.certificates.client.enabled=true}): a self-signed placeholder until the first fetch,
 *       and the readiness check {@code public-certificate} DOWN.
 * </ol>
 *
 * <p><b>Later fetches</b>: every {@code qits.certificates.client.poll} with {@code If-None-Match},
 * at {@code notAfter} − 7 days, and when {@link #handleEvent} or {@link #refresh} asks. What is taken
 * is decided by the checks in {@link HeldCertificate#check} and the rules in {@link Acceptance}: a
 * temporary certificate never replaces a public one; a public one replaces a temporary one at once;
 * nothing is replaced by a certificate that ends earlier.
 *
 * <p><b>The fetch</b> carries the service's own {@code qits:system} bearer (the {@code qits} oidc
 * client) and goes only to an https URL whose server chains to a public CA or the platform anchors
 * (before a public certificate exists qits-certificates serves a platform-CA one for its host
 * name, qits-3607). Nothing here
 * logs the key or puts it in a message.
 */
@ApplicationScoped
public class PublicCertificateHolder implements CertificateSource {

  private static final Logger LOG = Logger.getLogger(PublicCertificateHolder.class);

  /** qits-certificates' event: a new serial (E1). */
  public static final String EVENT_ISSUED = "CertificateIssued";

  /** qits-certificates' event: a holder's serial ends within 7 days (E2). */
  public static final String EVENT_EXPIRING = "CertificateExpiring";

  /** The event names {@link #handleEvent} acts on: a listener's signatures. */
  public static final Set<String> EVENTS = Set.of(EVENT_ISSUED, EVENT_EXPIRING);

  /** The deployer's files for {@code tls: wildcard}: the chain and the key, PEM. */
  public static final String CERT_FILE = "QITS_TLS_CERT_FILE";

  public static final String KEY_FILE = "QITS_TLS_KEY_FILE";

  /** The serial of the certificate the deployer handed over. */
  public static final String SERIAL = "QITS_RESOURCE_CERTIFICATE_SERIAL";

  /** The platform domain; every name of a certificate must lie inside it. */
  public static final String DOMAIN = "QITS_DOMAIN";

  @Inject ClientConfig settings;

  @Inject CertificatesAccess access;

  @Inject Config config;

  private volatile Keeper keeper;

  private volatile boolean inUse;

  private volatile boolean inMemory;

  /** Set at {@link StartupEvent}; until then a {@link #start} only notes that the loop is wanted. */
  private boolean started;

  private boolean wanted;

  // --- CertificateSource -------------------------------------------------------------------------

  /**
   * The pair to serve now. Throws {@link IllegalStateException} when the deployer's files are
   * declared and not usable, so the TLS listener, and with it the start, fails.
   */
  @Override
  public PemPair current() {
    inUse = true;
    HeldCertificate held = keeper().held();
    return new PemPair(held.chainPem(), held.keyPem());
  }

  /**
   * Starts the fetch loop, and registers {@code listener} for "a new pair is held" unless {@link
   * WildcardKeyStore} serves the pair per handshake: then a reload would only swap the server's TLS
   * options, which can drop a connection, so qits-ingress-core's reload listener is not kept. Use
   * {@link #whenSwapped} for a listener of the service's own.
   */
  @Override
  public void onChange(Runnable listener) {
    inUse = true;
    if (!inMemory) {
      keeper().listen(listener);
    }
    start();
  }

  /** Calls {@code listener} after each swap, always. */
  public void whenSwapped(Runnable listener) {
    keeper().listen(listener);
  }

  /** {@link WildcardKeyStore} serves the held pair per handshake from now on; starts the loop. */
  void serveInMemory() {
    inMemory = true;
    inUse = true;
    start();
  }

  // --- the public API ----------------------------------------------------------------------------

  /** The certificate held now: the placeholder before any other. */
  public HeldCertificate held() {
    return keeper().held();
  }

  /**
   * Whether a certificate that platform clients trust is held and valid now. Always true while
   * nothing uses the holder (TLS is off), so the readiness check stays UP there.
   */
  public boolean ready() {
    return !inUse || keeper().held().usable(Instant.now());
  }

  /**
   * Whether the held certificate ends within 7 days, or has ended, and the last fetch failed. False
   * while nothing uses the holder.
   */
  public boolean renewalAtRisk() {
    Keeper current = keeper;
    return inUse && current != null && current.renewalAtRisk(Instant.now());
  }

  /**
   * Whether {@code qits.certificates.client.any-deployer-pair} is set: the deployer's pair is
   * served whatever it is, and the readiness check does not judge the certificate.
   */
  public boolean anyDeployerPair() {
    return settings.anyDeployerPair();
  }

  /** Whether a listener serves what this holds, or the fetch was switched on. */
  public boolean inUse() {
    return inUse;
  }

  /** Fetch now, and take a newer certificate even if it adds no served name. */
  public void refresh() {
    Keeper current = keeper;
    if (current != null) {
      current.refresh();
    }
  }

  /**
   * Acts on qits-certificates' {@value #EVENT_ISSUED} or {@value #EVENT_EXPIRING} and ignores
   * every other name. A service with qits-eventstream wires it into a listener of its own:
   *
   * <pre>{@code
   * @ApplicationScoped
   * class CertificateEvents implements QitsRawEventListener {
   *   @Inject PublicCertificateHolder holder;
   *   public Set<String> signatures() { return PublicCertificateHolder.EVENTS; }
   *   public void onFrame(EventFrame frame) { holder.handleEvent(frame.name(), frame.payload()); }
   * }
   * }</pre>
   *
   * <p>{@value #EVENT_ISSUED} asks for a fetch only when the new certificate covers a name this
   * service serves ({@code QITS_SERVED_HOSTS}) that the held one does not, or when the held one is
   * not usable, temporary or due. {@value #EVENT_EXPIRING} asks when it names the held serial and a
   * newer one is current. The fetch runs on the holder's own thread.
   *
   * @return whether it asked for a fetch
   * @throws IllegalArgumentException when the payload does not decode
   */
  public boolean handleEvent(String name, String payload) {
    Keeper current = keeper;
    return current != null && current.handleEvent(name, payload);
  }

  // --- life cycle --------------------------------------------------------------------------------

  /**
   * Refuses the start when the deployer's files are declared and not usable, before anything
   * serves. Then starts the fetch if a TLS listener asked for it already, or {@code
   * qits.certificates.client.enabled=true}.
   */
  void startup(@Observes StartupEvent ignored) {
    if (value(CERT_FILE).isPresent() || value(KEY_FILE).isPresent()) {
      keeper();
    }
    if (settings.enabled().orElse(false)) {
      inUse = true;
      wanted = true;
    }
    synchronized (this) {
      started = true;
      if (wanted) {
        start();
      }
    }
  }

  void shutdown(@Observes ShutdownEvent ignored) {
    Keeper current = keeper;
    if (current != null) {
      current.stop();
    }
  }

  private synchronized void start() {
    if (settings.enabled().map(on -> !on).orElse(false)) {
      return;
    }
    if (!started) {
      wanted = true;
      return;
    }
    Keeper current = keeper();
    if (current.running()) {
      return;
    }
    Optional<String> configured = url();
    if (configured.isEmpty()) {
      LOG.errorf(
          "neither qits.certificates.client.url nor %s is set; the public certificate is never"
              + " fetched",
          DOMAIN);
      return;
    }
    URI url;
    try {
      url = URI.create(configured.get());
    } catch (RuntimeException malformed) {
      LOG.errorf("qits.certificates.client.url is not a URL; the public certificate is never fetched");
      return;
    }
    if (!"https".equalsIgnoreCase(url.getScheme()) || url.getHost() == null) {
      LOG.errorf(
          "qits.certificates.client.url %s is not https; the answer carries the private key, so it is"
              + " never fetched",
          url);
      return;
    }
    LOG.infof(
        "the public certificate comes from %s; holding %s (%s) until then",
        url, current.held().serial(), current.held().kind());
    current.start("qits-certificates-client");
  }

  private Keeper keeper() {
    Keeper current = keeper;
    if (current == null) {
      synchronized (this) {
        current = keeper;
        if (current == null) {
          current = build();
          keeper = current;
        }
      }
    }
    return current;
  }

  private Keeper build() {
    Set<String> served = ServedNames.parse(value(ServedNames.ENV).orElse(null));
    String domain = value(DOMAIN).orElse(null);
    HeldCertificate initial =
        fromFiles(this::value, access, served, domain, Instant.now(), anyDeployerPair())
            .orElseGet(
                () -> {
                  if (!settings.enabled().orElse(false)) {
                    throw new IllegalStateException(
                        "neither "
                            + CERT_FILE
                            + " nor "
                            + KEY_FILE
                            + " is set, and qits.certificates.client.enabled is not true: there"
                            + " is no certificate to serve");
                  }
                  LOG.infof(
                      "no certificate files are named; serving a placeholder until the first fetch");
                  return Placeholder.create(served, Instant.now());
                });
    HttpClient client = client();
    Keeper.Fetcher fetcher =
        (ifNoneMatch, fresh) -> {
          BearerSource.Lookup bearer = access.bearer(fresh);
          if (!bearer.present()) {
            throw new IOException("no bearer: " + bearer.reason());
          }
          String to =
              url().orElseThrow(() -> new IOException("no certificates API URL: " + DOMAIN + " is not set"));
          return CertificatesApi.get(
              client, URI.create(to), bearer.token(), ifNoneMatch, settings.timeout());
        };
    return new Keeper(initial, fetcher, access, Instant::now, served, domain, settings.poll());
  }

  private HttpClient client() {
    try {
      SSLContext context = SSLContext.getInstance("TLS");
      context.init(null, new TrustManager[] {access.apiTrust()}, null);
      return HttpClient.newBuilder()
          .version(HttpClient.Version.HTTP_1_1)
          .connectTimeout(settings.timeout())
          .followRedirects(HttpClient.Redirect.NEVER)
          .sslContext(context)
          .build();
    } catch (Exception impossible) {
      throw new IllegalStateException("no TLS client can be built in this JVM", impossible);
    }
  }

  /** {@link #fromFiles(Function, CertificatesAccess, Set, String, Instant, boolean)}, strict. */
  static Optional<HeldCertificate> fromFiles(
      Function<String, Optional<String>> value,
      CertificatesAccess access,
      Set<String> served,
      String domain,
      Instant now) {
    return fromFiles(value, access, served, domain, now, false);
  }

  /**
   * The deployer's pair, checked. Empty only when neither variable is set. Throws, naming the
   * variable and the path, when one is set without the other, a file cannot be read, or the pair
   * is not usable: declared configuration that does not work stops the service (no fallback).
   *
   * <p>With {@code anyPair} ({@code qits.certificates.client.any-deployer-pair}), a pair whose key
   * belongs to its certificate is served whatever else it is (expired, not valid yet, other names,
   * untrusted), as {@code UNTRUSTED} and with a WARN. The first certificate fetched replaces it.
   */
  static Optional<HeldCertificate> fromFiles(
      Function<String, Optional<String>> value,
      CertificatesAccess access,
      Set<String> served,
      String domain,
      Instant now,
      boolean anyPair) {
    Optional<String> certFile = value.apply(CERT_FILE);
    Optional<String> keyFile = value.apply(KEY_FILE);
    if (certFile.isEmpty() && keyFile.isEmpty()) {
      return Optional.empty();
    }
    if (certFile.isEmpty() || keyFile.isEmpty()) {
      String set = certFile.isPresent() ? CERT_FILE : KEY_FILE;
      String unset = certFile.isPresent() ? KEY_FILE : CERT_FILE;
      throw new IllegalStateException(
          set
              + " is set ("
              + certFile.or(() -> keyFile).orElseThrow()
              + "), but "
              + unset
              + " is not; the service does not start with half a certificate pair");
    }
    String chain = readDeclared(CERT_FILE, certFile.get());
    String key = readDeclared(KEY_FILE, keyFile.get());
    HeldCertificate held;
    try {
      held =
          HeldCertificate.check(
              chain,
              key,
              null,
              false,
              HeldCertificate.Origin.FILES,
              access.publicRoots(),
              access.platformAnchors(),
              domain,
              served,
              now);
    } catch (HeldCertificate.Refused refused) {
      if (anyPair) {
        try {
          HeldCertificate any = HeldCertificate.anyPair(chain, key);
          LOG.warnf(
              "the deployer's certificate %s is served although %s (any-deployer-pair); the first"
                  + " certificate fetched from qits-certificates replaces it",
              any.serial(), refused.getMessage());
          return Optional.of(any);
        } catch (HeldCertificate.Refused unusable) {
          refused = unusable;
        }
      }
      throw new IllegalStateException(
          CERT_FILE
              + " ("
              + certFile.get()
              + ") and "
              + KEY_FILE
              + " ("
              + keyFile.get()
              + ") are not a usable certificate pair: "
              + refused.getMessage()
              + "; the service does not start");
    } catch (RuntimeException | StackOverflowError unusable) {
      throw new IllegalStateException(
          CERT_FILE
              + " ("
              + certFile.get()
              + ") and "
              + KEY_FILE
              + " ("
              + keyFile.get()
              + ") are not a usable certificate pair ("
              + unusable.getClass().getSimpleName()
              + "); the service does not start");
    }
    String serial = value.apply(SERIAL).orElse(null);
    if (serial != null && !held.serial().equals(Pem.canonicalSerial(serial))) {
      LOG.warnf("%s names %s, but the file holds %s; serving the file", SERIAL, serial, held.serial());
    }
    LOG.infof("public certificate %s (%s) taken from the deployer's files", held.serial(), held.kind());
    return Optional.of(held);
  }

  /** A declared file's content; the error names the variable and the path, never the content. */
  private static String readDeclared(String variable, String path) {
    try {
      return readCapped(Path.of(path));
    } catch (IOException | RuntimeException unreadable) {
      throw new IllegalStateException(
          variable
              + " names "
              + path
              + ", which cannot be read ("
              + unreadable.getClass().getSimpleName()
              + "); the service does not start");
    }
  }

  /** A deployer file, never more than {@link CertificatesApi#MAX_BODY} bytes of it. */
  static String readCapped(Path file) throws IOException {
    try (java.io.InputStream in = Files.newInputStream(file)) {
      byte[] read = in.readNBytes(CertificatesApi.MAX_BODY + 1);
      if (read.length > CertificatesApi.MAX_BODY) {
        throw new IOException(file + " is longer than " + CertificatesApi.MAX_BODY + " bytes");
      }
      return new String(read, StandardCharsets.US_ASCII);
    }
  }

  /**
   * API A1's URL: {@code qits.certificates.client.url}, else {@link #defaultUrl} under {@code
   * QITS_DOMAIN}, else empty.
   */
  Optional<String> url() {
    return settings
        .url()
        .map(String::strip)
        .filter(u -> !u.isEmpty())
        .or(() -> value(DOMAIN).map(PublicCertificateHolder::defaultUrl));
  }

  /**
   * qits-certificates' API A1 by its service host name, on its one TLS port (qits-3607): {@code
   * https://certificates.qits.<domain>/certificates/api/public-certificate}.
   */
  public static String defaultUrl(String domain) {
    String d = domain.strip();
    while (d.startsWith(".")) {
      d = d.substring(1);
    }
    while (d.endsWith(".")) {
      d = d.substring(0, d.length() - 1);
    }
    return "https://certificates.qits." + d + CertificatesApi.PATH;
  }

  Optional<String> value(String name) {
    return config.getOptionalValue(name, String.class).map(String::strip).filter(v -> !v.isEmpty());
  }

  /** The loop's state; for a test. */
  Keeper keeperForTest() {
    return keeper();
  }
}
