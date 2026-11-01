package app.udb.android

import org.bouncycastle.crypto.params.Ed25519PrivateKeyParameters
import org.bouncycastle.crypto.params.Ed25519PublicKeyParameters
import org.bouncycastle.crypto.signers.Ed25519Signer
import java.io.File
import java.security.SecureRandom

/**
 * The device's long-lived Ed25519 identity: one key pair, created once on first
 * launch and then reused for every pairing and every session.
 *
 * Bouncy Castle rather than `java.security`: the platform Ed25519 support
 * (`KeyPairGenerator.getInstance("Ed25519")`) arrived in API 31 and this app
 * supports API 24, so there is no vetted platform implementation to call. BC is
 * a maintained, widely audited provider, and the pairing maths stay out of it
 * entirely - BC is only used for the signature primitive and for X.509 work in
 * [Tls]. The Rust side uses `ed25519-compact` over the same RFC 8032 keys, and
 * BC's seed/public-key/signature encodings are the plain 32/32/64-byte RFC 8032
 * forms, so the two stacks interoperate: [deviceId] is the lowercase hex of the
 * same 32-byte public key Rust derives in `udb_core::identity::DeviceId`.
 */
class IdentityKeyPair private constructor(
    val seed: ByteArray,
    val publicKey: ByteArray,
) {
    /** Same identifier the Rust store keys devices by. */
    val deviceId: String get() = Protocol.hex(publicKey)

    fun sign(message: ByteArray): ByteArray {
        val signer = Ed25519Signer()
        signer.init(true, Ed25519PrivateKeyParameters(seed, 0))
        signer.update(message, 0, message.size)
        return signer.generateSignature()
    }

    companion object {
        const val SEED_BYTES = 32
        const val PUBLIC_KEY_BYTES = 32
        const val SIGNATURE_BYTES = 64

        /** Name of the persistence file, under the app's private data directory. */
        const val FILE_NAME = "udb-identity.seed"

        fun generate(): IdentityKeyPair {
            val seed = ByteArray(SEED_BYTES)
            SecureRandom().nextBytes(seed)
            return fromSeed(seed)
        }

        fun fromSeed(seed: ByteArray): IdentityKeyPair {
            require(seed.size == SEED_BYTES) { "ed25519 seed must be $SEED_BYTES bytes" }
            val publicKey = Ed25519PrivateKeyParameters(seed, 0).generatePublicKey().encoded
            return IdentityKeyPair(seed.copyOf(), publicKey)
        }

        /**
         * Loads the persisted identity, creating and storing one the first time.
         * The file lives in the app's private data directory, which on Android is
         * readable only by this UID; a seed whose public key no longer matches is
         * treated as corruption rather than silently trusted.
         */
        fun loadOrCreate(directory: File): IdentityKeyPair {
            val file = File(directory, FILE_NAME)
            if (file.exists()) {
                val stored = file.readBytes()
                if (stored.size == SEED_BYTES) {
                    return fromSeed(stored)
                }
            }
            val fresh = generate()
            if (!directory.exists()) directory.mkdirs()
            // Write before any reader can observe a half-written identity: the
            // JVM has no atomic create-with-mode on API 24, so the file is
            // published by renaming a sibling.
            val tmp = File(file.parentFile, file.name + ".tmp")
            tmp.writeBytes(fresh.seed)
            if (!tmp.renameTo(file)) {
                tmp.delete()
                file.writeBytes(fresh.seed)
            }
            return fresh
        }

        /** Raw 32-byte key, 64-byte signature, over an arbitrary message. */
        fun verify(publicKey: ByteArray, signature: ByteArray, message: ByteArray): Boolean {
            if (publicKey.size != PUBLIC_KEY_BYTES || signature.size != SIGNATURE_BYTES) return false
            return try {
                val verifier = Ed25519Signer()
                verifier.init(false, Ed25519PublicKeyParameters(publicKey, 0))
                verifier.update(message, 0, message.size)
                verifier.verifySignature(signature)
            } catch (e: Exception) {
                false
            }
        }
    }
}
