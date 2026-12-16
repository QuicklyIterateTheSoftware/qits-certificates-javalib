package eu.wohlben.qits.certificates.client;

import io.vertx.core.json.JsonObject;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * qits-certificates' API A1, {@code GET /certificates/api/public-certificate}: the public
 * certificate WITH its key, on its one TLS port (443) only, by its host name.
 *
 * <p>{@link #get} is the one request. It is public so a consumer pact can run it against a pact
 * mock server; the holder calls it with a client that trusts the public CAs and the platform
 * anchors.
 */
public final class CertificatesApi {

  private CertificatesApi() {}

  /** A1's path under qits-certificates' origin. */
  public static final String PATH = "/certificates/api/public-certificate";

  /** The answer's body is never longer than this. */
  static final int MAX_BODY = 1 << 20;

  /**
   * A1's 200 body, as sent. Nothing is parsed or checked here. {@link #toString()} never prints the
   * key.
   *
   * @param chain the leaf and its intermediates; {@code certificate} when it is blank
   * @param temporary the platform-CA certificate served until a Let's Encrypt one exists
   */
  public record Answer(
      String kind,
      String serial,
      String certificate,
      String chain,
      String key,
      boolean temporary,
      boolean staging) {

    /** The chain, or the leaf alone when the answer has no chain. */
    public String chainOrCertificate() {
      return chain == null || chain.isBlank() ? certificate : chain;
    }

    @Override
    public String toString() {
      return "Answer[" + kind + " " + serial + (temporary ? ", temporary" : "") + "]";
    }
  }

  /**
   * One answer.
   *
   * @param answer the parsed body of a 200, else null
   */
  public record Reply(int status, Answer answer) {}

  /**
   * {@code GET url} with {@code Authorization: Bearer <bearer>} and, when {@code ifNoneMatch} is
   * not null, that {@code If-None-Match}. Redirects are not followed: the client must not take
   * them. The body is read only for a 200.
   *
   * @throws java.io.IOException when there is no answer, or a 200 body that is not A1's JSON; the
   *     message never quotes the body
   */
  public static Reply get(
      HttpClient client, URI url, String bearer, String ifNoneMatch, Duration timeout)
      throws java.io.IOException, InterruptedException {
    HttpRequest.Builder request =
        HttpRequest.newBuilder(url)
            .timeout(timeout)
            .header("Accept", "application/json")
            .header("Authorization", "Bearer " + bearer)
            .GET();
    if (ifNoneMatch != null && !ifNoneMatch.isBlank()) {
      request.header("If-None-Match", ifNoneMatch);
    }
    HttpResponse<InputStream> response =
        client.send(request.build(), HttpResponse.BodyHandlers.ofInputStream());
    try (InputStream body = response.body()) {
      if (response.statusCode() != 200) {
        return new Reply(response.statusCode(), null);
      }
      long declared = response.headers().firstValueAsLong("Content-Length").orElse(-1);
      if (declared > MAX_BODY) {
        throw new java.io.IOException("the answer declares " + declared + " bytes, more than " + MAX_BODY);
      }
      // Never more than the cap is held in memory, whatever the server sends or declares.
      byte[] read = body.readNBytes(MAX_BODY + 1);
      if (read.length > MAX_BODY) {
        throw new java.io.IOException("the answer is longer than " + MAX_BODY + " bytes");
      }
      if (read.length == 0) {
        throw new java.io.IOException("the answer is empty");
      }
      return new Reply(200, parse(new String(read, java.nio.charset.StandardCharsets.UTF_8)));
    }
  }

  /** A1's body. Throws with no part of the body in the message: it holds the key. */
  public static Answer parse(String body) throws java.io.IOException {
    JsonObject json;
    try {
      json = new JsonObject(body);
    } catch (RuntimeException notJson) {
      throw new java.io.IOException("the answer is not a JSON object");
    }
    try {
      Answer answer =
          new Answer(
              json.getString("kind"),
              json.getString("serial"),
              json.getString("certificate"),
              json.getString("chain"),
              json.getString("key"),
              json.getBoolean("temporary", false),
              json.getBoolean("staging", false));
      String chain = answer.chainOrCertificate();
      if (answer.serial() == null || chain == null || chain.isBlank() || answer.key() == null) {
        throw new java.io.IOException("the answer lacks the serial, the certificate or the key");
      }
      return answer;
    } catch (ClassCastException wrongType) {
      throw new java.io.IOException("the answer has a field of the wrong type");
    }
  }
}
