package eu.wohlben.qits.certificates.client;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.List;

/**
 * The little DER this library writes and reads: the placeholder certificate, and the wrapping of a
 * SEC1 or PKCS#1 key into PKCS#8. The JDK has no public API for either, and a native image must
 * not reach into {@code sun.security}.
 */
final class Der {

  private Der() {}

  static final int SEQUENCE = 0x30;
  static final int SET = 0x31;
  static final int INTEGER = 0x02;
  static final int BIT_STRING = 0x03;
  static final int OCTET_STRING = 0x04;
  static final int NULL = 0x05;
  static final int OID = 0x06;
  static final int UTF8 = 0x0c;
  static final int UTC_TIME = 0x17;

  private static final DateTimeFormatter UTC =
      DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

  static byte[] tlv(int tag, byte[] content) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    int length = content.length;
    if (length < 0x80) {
      out.write(length);
    } else {
      byte[] bytes = BigInteger.valueOf(length).toByteArray();
      int start = bytes[0] == 0 ? 1 : 0;
      out.write(0x80 | (bytes.length - start));
      out.write(bytes, start, bytes.length - start);
    }
    out.writeBytes(content);
    return out.toByteArray();
  }

  static byte[] sequence(byte[]... parts) {
    return tlv(SEQUENCE, concat(parts));
  }

  static byte[] set(byte[]... parts) {
    return tlv(SET, concat(parts));
  }

  static byte[] integer(BigInteger value) {
    return tlv(INTEGER, value.toByteArray());
  }

  static byte[] oid(String dotted) {
    String[] arcs = dotted.split("\\.");
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(Integer.parseInt(arcs[0]) * 40 + Integer.parseInt(arcs[1]));
    for (int i = 2; i < arcs.length; i++) {
      long arc = Long.parseLong(arcs[i]);
      List<Integer> base128 = new ArrayList<>();
      do {
        base128.addFirst((int) (arc & 0x7f));
        arc >>>= 7;
      } while (arc > 0);
      for (int j = 0; j < base128.size(); j++) {
        out.write(base128.get(j) | (j < base128.size() - 1 ? 0x80 : 0));
      }
    }
    return tlv(OID, out.toByteArray());
  }

  static byte[] utf8(String value) {
    return tlv(UTF8, value.getBytes(StandardCharsets.UTF_8));
  }

  static byte[] utcTime(Instant instant) {
    return tlv(UTC_TIME, UTC.format(instant).getBytes(StandardCharsets.US_ASCII));
  }

  static byte[] octets(byte[] value) {
    return tlv(OCTET_STRING, value);
  }

  static byte[] bits(byte[] value) {
    byte[] content = new byte[value.length + 1];
    System.arraycopy(value, 0, content, 1, value.length);
    return tlv(BIT_STRING, content);
  }

  static byte[] nul() {
    return new byte[] {NULL, 0};
  }

  /** A constructed, context-specific, explicit tag {@code [n]}. */
  static byte[] explicit(int n, byte[] content) {
    return tlv(0xa0 | n, content);
  }

  /** A primitive, context-specific tag {@code [n]} (a dNSName is {@code [2]}). */
  static byte[] implicit(int n, byte[] content) {
    return tlv(0x80 | n, content);
  }

  static byte[] concat(byte[]... parts) {
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    for (byte[] part : parts) {
      out.writeBytes(part);
    }
    return out.toByteArray();
  }

  /** One element read: its tag, and its content. */
  record Element(int tag, byte[] content, byte[] encoded) {}

  /** The most bytes {@link #read} accepts: a key or a placeholder is a few kilobytes. */
  static final int MAX_INPUT = 64 * 1024;

  /**
   * The elements one after another in {@code der}, one level deep: it never descends, so nesting
   * cannot exhaust the stack. A caller that steps into an element reads its content again, and no
   * caller here goes deeper than two levels. Throws {@link IllegalArgumentException} on a
   * malformed or oversized input. Every bound is checked as {@code length > der.length - at},
   * which cannot overflow.
   */
  static List<Element> read(byte[] der) {
    if (der.length > MAX_INPUT) {
      throw new IllegalArgumentException("DER longer than " + MAX_INPUT + " bytes");
    }
    List<Element> elements = new ArrayList<>();
    int at = 0;
    while (at < der.length) {
      int start = at;
      int tag = der[at++] & 0xff;
      if (at >= der.length) {
        throw new IllegalArgumentException("truncated DER");
      }
      int length = der[at++] & 0xff;
      if (length >= 0x80) {
        int count = length & 0x7f;
        if (count == 0 || count > 4 || count > der.length - at) {
          throw new IllegalArgumentException("unsupported DER length");
        }
        long wide = 0;
        for (int i = 0; i < count; i++) {
          wide = (wide << 8) | (der[at++] & 0xff);
        }
        if (wide > der.length - at) {
          throw new IllegalArgumentException("truncated DER");
        }
        length = (int) wide;
      } else if (length > der.length - at) {
        throw new IllegalArgumentException("truncated DER");
      }
      byte[] content = new byte[length];
      System.arraycopy(der, at, content, 0, length);
      at += length;
      byte[] encoded = new byte[at - start];
      System.arraycopy(der, start, encoded, 0, encoded.length);
      elements.add(new Element(tag, content, encoded));
    }
    return elements;
  }
}
