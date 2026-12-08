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
 *       secrets, or the edge volume's {@code current});
 *   <li>a fetch from qits-certificates (API A1 on 8443), retried from 1 s doubling to 30 s;
 *   <li>while neither gave a certificate: a self-signed placeholder, and the readiness check
 *       {@code public-certificate} DOWN.
 * </ol>
 *
 * <p><b>Later fetches</b>: every {@code qits.certificates.client.poll} with {@code If-None-Match},
 * at {@code notAfter} − 7 days, and when {@link #handleEvent} or {@link #refresh} asks. What is taken
 * is decided by the checks in {@link HeldCertificate#check} and the rules in {@link Acceptance}: a
 * temporary certificate never replaces a public one; a public one replaces a temporary one at once;
 * nothing is replaced by a certificate that ends earlier.
 *
 * <p><b>The fetch</b> carries the service's own {@code qits:system} bearer (the {@code qits} oidc
 * client) and goes only to an https URL whose server chains to the platform anchors. Nothing here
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

  // --- CertificateSource -------------------------------------------------------------------------

  /** The pair to serve now. Never throws: without any certificate it is the placeholder. */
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

  void startup(@Observes StartupEvent ignored) {
    if (settings.enabled().orElse(false)) {
      inUse = true;
      start();
    }
  }

  void shutdown(@Observes ShutdownEvent ignored) {
    Keeper current = keeper;
    if (current != null) {
      current.stop();
    }
  }

  private void start() {
    if (settings.enabled().map(on -> !on).orElse(false)) {
      return;
    }
    Keeper current = keeper();
    if (current.running()) {
      return;
    }
    URI url;
    try {
      url = URI.create(settings.url().strip());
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
        fromFiles(served, domain).orElseGet(() -> Placeholder.create(served, Instant.now()));
    HttpClient client = client();
    Keeper.Fetcher fetcher =
        (ifNoneMatch, fresh) -> {
          BearerSource.Lookup bearer = access.bearer(fresh);
          if (!bearer.present()) {
            throw new IOException("no bearer: " + bearer.reason());
          }
          return CertificatesApi.get(
              client, URI.create(settings.url().strip()), bearer.token(), ifNoneMatch, settings.timeout());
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

  /** The deployer's pair, checked; empty (with a WARN) when it is missing or unusable. */
  private Optional<HeldCertificate> fromFiles(Set<String> served, String domain) {
    Optional<String> certFile = value(CERT_FILE);
    Optional<String> keyFile = value(KEY_FILE);
    if (certFile.isEmpty() || keyFile.isEmpty()) {
      return Optional.empty();
    }
    try {
      String serial = value(SERIAL).orElse(null);
      HeldCertificate held =
          HeldCertificate.check(
              readCapped(Path.of(certFile.get())),
              readCapped(Path.of(keyFile.get())),
              null,
              false,
              HeldCertificate.Origin.FILES,
              access.publicRoots(),
              access.platformAnchors(),
              domain,
              served,
              Instant.now());
      if (serial != null && !held.serial().equals(Pem.canonicalSerial(serial))) {
        LOG.warnf("%s names %s, but the file holds %s; serving the file", SERIAL, serial, held.serial());
      }
      LOG.infof("public certificate %s (%s) taken from the deployer's files", held.serial(), held.kind());
      return Optional.of(held);
    } catch (HeldCertificate.Refused refused) {
      LOG.warnf("the deployer's certificate is not served: %s; starting with a placeholder", refused.getMessage());
    } catch (IOException | RuntimeException | StackOverflowError unreadable) {
      LOG.warnf(
          "the deployer's certificate files cannot be read (%s); starting with a placeholder",
          unreadable.getClass().getSimpleName());
    }
    return Optional.empty();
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

  private Optional<String> value(String name) {
    return config.getOptionalValue(name, String.class).map(String::strip).filter(v -> !v.isEmpty());
  }

  /** The loop's state; for a test. */
  Keeper keeperForTest() {
    return keeper();
  }
}
