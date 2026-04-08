package utils;

import java.math.BigInteger;
import java.util.Objects;

/**
 * ECPoint — A point on the secp256k1 elliptic curve.
 * Supports the point at infinity (represented by x == null && y == null).
 */
public class ECPoint {

    public final BigInteger x;
    public final BigInteger y;

    /** The point at infinity (identity element). */
    public static final ECPoint INFINITY = new ECPoint(null, null);

    public ECPoint(BigInteger x, BigInteger y) {
        this.x = x;
        this.y = y;
    }

    public boolean isInfinity() {
        return x == null && y == null;
    }

    /** Convert to 64-byte uncompressed representation (x || y). */
    public byte[] toBytes() {
        if (isInfinity()) return new byte[64];
        byte[] bx = toFixed32(x);
        byte[] by = toFixed32(y);
        byte[] out = new byte[64];
        System.arraycopy(bx, 0, out, 0,  32);
        System.arraycopy(by, 0, out, 32, 32);
        return out;
    }

    private static byte[] toFixed32(BigInteger n) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[32];
        if (raw.length >= 32) {
            System.arraycopy(raw, raw.length - 32, out, 0, 32);
        } else {
            System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        }
        return out;
    }

    /** Hex string for display (first 16 chars). */
    public String toShortHex() {
        if (isInfinity()) return "INFINITY";
        return x.toString(16).substring(0, Math.min(16, x.toString(16).length())) + "…";
    }

    public String toHex() {
        if (isInfinity()) return "INFINITY";
        return String.format("(%s, %s)", x.toString(16), y.toString(16));
    }

    @Override
    public boolean equals(Object o) {
        if (this == o) return true;
        if (!(o instanceof ECPoint)) return false;
        ECPoint p = (ECPoint) o;
        return Objects.equals(x, p.x) && Objects.equals(y, p.y);
    }

    @Override
    public int hashCode() {
        return Objects.hash(x, y);
    }

    @Override
    public String toString() {
        return isInfinity() ? "ECPoint(∞)" : "ECPoint(" + toShortHex() + ")";
    }
}
