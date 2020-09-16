package javax.net.ssl;

/**
 * Holds TLS Crypto meta-data after the TLS handshake has been completed to
 * transfer to the Kernel for TLS offload.
 */
public abstract class TLSCryptoInfo {

    /**
     * TLS version.
     */
    protected Version version;

    /**
     * TLS packet sequence number.
     */
    protected byte[] sequenceNumber;

    /**
     * TLS salt; the high bits from the IV.
     */
    protected byte[] salt;

    /**
     * TLS IV (intial value); the low bits from the IV.
     */
    protected byte[] iv;

    /**
     * Encryption key used to secure the TLS connection.
     */
    protected byte[] key;

    /**
     * The TLS version being used.
     */
    public static enum Version {
        /**
         * TLS 1.2
         */
        TLS_1_2,

        /**
         * TLS 1.3
         */
        TLS_1_3;
    }

    /**
     * AES encryption in Galois-counter mode (GCM) with 128 bit keys.
     */
    public static final class AES_GCM_128 extends TLSCryptoInfo {
        /**
         * AES encryption in Galois-counter mode (GCM) with 128 bit keys.
         * @param version The TLS version in use.
         * @param sequenceNumber The TX/RX TLS sequence number.
         * @param salt The TLS salt - high IV bits.
         * @param iv The TLS initial value (IV) - low IV bits.
         * @param key The encryption key. Key size must be 16 bytes.
         */
        public AES_GCM_128(Version version,
                           byte[] sequenceNumber,
                           byte[] salt,
                           byte[] iv,
                           byte[] key) {
            super(version, sequenceNumber, salt, iv, key);
        }
    }

    /**
     * AES encryption in Galois-counter mode (GCM) with 256 bit keys.
     */
    public static final class AES_GCM_256 extends TLSCryptoInfo {
        /**
         * AES encryption in Galois-counter mode (GCM) with 256 bit keys.
         * @param version The TLS version in use.
         * @param sequenceNumber The TX/RX TLS sequence number.
         * @param salt The TLS salt - high IV bits.
         * @param iv The TLS initial value (IV) - low IV bits.
         * @param key The encryption key. Key size must be 32 bytes.
         */
        public AES_GCM_256(Version version,
                           byte[] sequenceNumber,
                           byte[] salt,
                           byte[] iv,
                           byte[] key) {
            super(version, sequenceNumber, salt, iv, key);
        }
    }

    /**
     * Base constructor for different implementations.
     * @param version The TLS version in use.
     * @param sequenceNumber The TX/RX TLS sequence number.
     * @param salt The TLS salt - high IV bits.
     * @param iv The TLS initial value (IV) - low IV bits.
     * @param key The encryption key.
     */
    protected TLSCryptoInfo(Version version,
                            byte[] sequenceNumber,
                            byte[] salt,
                            byte[] iv,
                            byte[] key) {
        this.version = version;
        this.sequenceNumber = sequenceNumber;
        this.salt = salt;
        this.iv = iv;
        this.key = key;
    }
}

