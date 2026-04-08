package utils;

import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;

/**
 * ECCUtils — secp256k1 elliptic curve arithmetic + standard hash function H().
 *
 * Per reviewer recommendation: instead of separate named functions H1()–H4(),
 * we use a single standard hash H() with domain-separation prefix strings.
 * This is cleaner and follows standard practice in cryptographic protocol design.
 *
 * Domain tags used:
 *   "REG"  — registration DH masking              (replaces H1)
 *   "PID"  — pseudonym generation                 (replaces H2)
 *   "PSK"  — partial private key binding          (replaces H3)
 *   "SIG"  — message signing / verification       (replaces H4)
 *
 * All calls: H(domain, args...) = SHA-256(domain || args...) mod N
 */
public class ECCUtils {

    public static final BigInteger P = new BigInteger(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16);
    public static final BigInteger A = BigInteger.ZERO;
    public static final BigInteger B = BigInteger.valueOf(7);
    public static final BigInteger N = new BigInteger(
        "FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16);

    public static final ECPoint G = new ECPoint(
        new BigInteger("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16),
        new BigInteger("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)
    );

    private static final SecureRandom RNG = new SecureRandom();

    // ── Point arithmetic ────────────────────────────────────────

    public static ECPoint pointAdd(ECPoint p1, ECPoint p2) {
        if (p1.isInfinity()) return p2;
        if (p2.isInfinity()) return p1;
        if (p1.x.equals(p2.x)) {
            if (!p1.y.equals(p2.y)) return ECPoint.INFINITY;
            return pointDouble(p1);
        }
        BigInteger lam = p2.y.subtract(p1.y)
                           .multiply(modInv(p2.x.subtract(p1.x), P)).mod(P);
        BigInteger x3  = lam.multiply(lam).subtract(p1.x).subtract(p2.x).mod(P);
        BigInteger y3  = lam.multiply(p1.x.subtract(x3)).subtract(p1.y).mod(P);
        return new ECPoint(x3.mod(P), y3.mod(P));
    }

    private static ECPoint pointDouble(ECPoint p) {
        if (p.isInfinity()) return p;
        BigInteger lam = p.x.multiply(p.x).multiply(BigInteger.valueOf(3))
                            .add(A).multiply(modInv(p.y.multiply(BigInteger.TWO), P)).mod(P);
        BigInteger x3 = lam.multiply(lam).subtract(p.x.multiply(BigInteger.TWO)).mod(P);
        BigInteger y3 = lam.multiply(p.x.subtract(x3)).subtract(p.y).mod(P);
        return new ECPoint(x3.mod(P), y3.mod(P));
    }

    public static ECPoint scalarMult(BigInteger k, ECPoint point) {
        ECPoint result = ECPoint.INFINITY;
        ECPoint addend = new ECPoint(point.x, point.y);
        k = k.mod(N);
        while (k.signum() > 0) {
            if (k.testBit(0)) result = pointAdd(result, addend);
            addend = pointDouble(addend);
            k = k.shiftRight(1);
        }
        return result;
    }

    public static BigInteger modInv(BigInteger a, BigInteger mod) {
        return a.modPow(mod.subtract(BigInteger.TWO), mod);
    }

    public static BigInteger randomScalar() {
        BigInteger k;
        do { k = new BigInteger(256, RNG); }
        while (k.compareTo(BigInteger.ONE) < 0 || k.compareTo(N) >= 0);
        return k;
    }

    // ── Standard Hash Function H() with Domain Separation ───────
    //
    // A single hash function H replaces the earlier H1/H2/H3/H4 design.
    // Domain separation ensures hash outputs are independent across steps.

    private static BigInteger sha256ToInt(String domain, Object... args) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(domain.getBytes(StandardCharsets.UTF_8));
            for (Object a : args) {
                if (a instanceof BigInteger)   md.update(toBytes32((BigInteger) a));
                else if (a instanceof ECPoint) md.update(((ECPoint) a).toBytes());
                else if (a instanceof byte[])  md.update((byte[]) a);
                else if (a instanceof String)  md.update(((String) a).getBytes(StandardCharsets.UTF_8));
                else if (a instanceof Long)    md.update(longToBytes((Long) a));
                else                           md.update(a.toString().getBytes(StandardCharsets.UTF_8));
            }
            return new BigInteger(1, md.digest()).mod(N);
        } catch (Exception e) { throw new RuntimeException("SHA-256 failed", e); }
    }

    /** H("REG", point)             — registration DH masking   (replaces H1) */
    public static BigInteger H1(ECPoint point) {
        return sha256ToInt("REG", point);
    }

    /** H("PID", alpha, Si, Ti)     — pseudonym generation      (replaces H2) */
    public static BigInteger H2(BigInteger alpha, ECPoint Si, long Ti) {
        return sha256ToInt("PID", alpha, Si, Ti);
    }

    /** H("PSK", PIDi, Ri, Ppub)    — partial key binding       (replaces H3) */
    public static BigInteger H3(BigInteger PIDi, ECPoint Ri, ECPoint Ppub) {
        return sha256ToInt("PSK", PIDi, Ri, Ppub);
    }

    /** H("SIG", PIDi, msg, pki, Wi, Ti) — signing/verification (replaces H4) */
    public static BigInteger H4(BigInteger PIDi, String message, ECPoint pki, ECPoint Wi, long Ti) {
        return sha256ToInt("SIG", PIDi, message, pki, Wi, Ti);
    }

    public static BigInteger hashIdentity(String identity) {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            return new BigInteger(1, md.digest(identity.getBytes(StandardCharsets.UTF_8))).mod(N);
        } catch (Exception e) { throw new RuntimeException(e); }
    }

    public static byte[] toBytes32(BigInteger n) {
        byte[] raw = n.toByteArray();
        byte[] out = new byte[32];
        if (raw.length >= 32) System.arraycopy(raw, raw.length - 32, out, 0, 32);
        else System.arraycopy(raw, 0, out, 32 - raw.length, raw.length);
        return out;
    }

    private static byte[] longToBytes(long v) {
        byte[] b = new byte[8];
        for (int i = 7; i >= 0; i--) { b[i] = (byte)(v & 0xFF); v >>= 8; }
        return b;
    }

    public static long currentTimestamp() { return System.currentTimeMillis() / 1000L; }

    public static String shortHex(BigInteger n) {
        String h = n.toString(16);
        return h.substring(0, Math.min(14, h.length())) + "…";
    }
}
