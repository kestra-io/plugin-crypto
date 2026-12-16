package io.kestra.plugin.crypto.openpgp;

import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.*;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.SignatureSubpacketTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.openpgp.*;
import org.bouncycastle.openpgp.api.OpenPGPCertificate;
import org.bouncycastle.openpgp.api.OpenPGPDefaultPolicy;
import org.bouncycastle.openpgp.api.OpenPGPPolicy;
import org.bouncycastle.openpgp.api.jcajce.JcaOpenPGPImplementation;
import org.bouncycastle.openpgp.operator.PGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.*;

import io.kestra.core.models.annotations.Example;
import io.kestra.core.models.annotations.Plugin;
import io.kestra.core.models.annotations.PluginProperty;
import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.RunnableTask;
import io.kestra.core.runners.RunContext;

import io.swagger.v3.oas.annotations.media.Schema;
import jakarta.validation.constraints.NotNull;
import lombok.*;
import lombok.experimental.SuperBuilder;

@SuperBuilder
@ToString
@EqualsAndHashCode
@Getter
@NoArgsConstructor
@Schema(
    title = "Encrypt and optionally sign files with OpenPGP",
    description = """
        Streams a Kestra-stored file through ASCII-armored PGP encryption (AES-256 with integrity) and returns the storage URI.
        Optionally signs the payload when a private key and passphrase are provided; only the first key ring in `key` is used,
        and its valid encryption subkey is preferred over the primary key. The stricter key policy applies to the recipient
        `key`, not `signPrivateKey`: recipient RSA_GENERAL, ElGamal, and DSA keys smaller than 2048 bits or certified with SHA-1
        are rejected by default. RSA_ENCRYPT and RSA_SIGN retain Bouncy Castle's 2000-bit minimum. Set `allowLegacyKeys: true`
        to enable supported legacy recipient keys.
        """
)
@Plugin(
    examples = {
        @Example(
            title = "Encrypt a file not signed",
            full = true,
            code = """
                id: crypto_encrypt
                namespace: company.team

                inputs:
                  - id: file
                    type: FILE

                tasks:
                  - id: encrypt
                    type: io.kestra.plugin.crypto.openpgp.Encrypt
                    from: "{{ inputs.file }}"
                    key: |
                      -----BEGIN PGP PUBLIC KEY BLOCK----- ...
                    recipients:
                      - hello@kestra.io
                """
        ),
        @Example(
            title = "Encrypt a file signed",
            full = true,
            code = """
                id: crypto_encrypt
                namespace: company.team

                inputs:
                  - id: file
                    type: FILE

                tasks:
                  - id: encrypt
                    type: io.kestra.plugin.crypto.openpgp.Encrypt
                    from: "{{ inputs.file }}"
                    key: |
                      -----BEGIN PGP PUBLIC KEY BLOCK----- ...
                    recipients:
                      - hello@kestra.io
                    signPublicKey: |
                      -----BEGIN PGP PUBLIC KEY BLOCK----- ...
                    signPrivateKey: "{{ secret('PGP_SIGN_PRIVATE_KEY') }}"
                    signPassphrase: "{{ secret('PGP_SIGN_PASSPHRASE') }}"
                    signUser: signer@kestra.io
                """
        )
    }
)
public class Encrypt extends AbstractPgp implements RunnableTask<Encrypt.Output> {
    @Schema(
        title = "Source file to encrypt",
        description = "Kestra internal storage URI or templated path to the cleartext file."
    )
    @PluginProperty(internalStorageURI = true, group = "source")
    private Property<String> from;

    @Schema(
        title = "Public key for encryption",
        description = """
            ASCII-armored export such as `gpg --export -a`; the first key ring found is used,
            encrypting to its valid encryption subkey or, if it has none, to its primary key.
            """
    )
    @PluginProperty(group = "connection")
    private Property<String> key;

    @Schema(
        title = "Allow legacy keys",
        description = """
            Enables supported legacy recipient keys, including RSA_GENERAL, ElGamal, and DSA keys down to 1024 bits and keys
            with SHA-1 certification signatures. RSA_ENCRYPT and RSA_SIGN retain Bouncy Castle's 2000-bit minimum. Defaults to `false`.
            """
    )
    @PluginProperty(group = "advanced")
    @Builder.Default
    private Property<Boolean> allowLegacyKeys = Property.ofValue(false);

    @Schema(
        title = "Recipient identifiers",
        description = "Required metadata for compatibility; values are not validated against the provided key."
    )
    @NotNull
    @PluginProperty(group = "main")
    private Property<List<String>> recipients;

    @Schema(
        title = "Public key used for signature metadata",
        description = "Optional ASCII-armored export; kept for compatibility with legacy plugin expectations."
    )
    @PluginProperty(group = "connection")
    private Property<String> signPublicKey;

    @Schema(
        title = "Private key for signing",
        description = "ASCII-armored secret key used to sign the encrypted payload."
    )
    @ToString.Exclude
    @PluginProperty(secret = true, group = "connection")
    private Property<String> signPrivateKey;

    @Schema(
        title = "Passphrase for signing key",
        description = "Leave empty if the signing key is not protected."
    )
    @ToString.Exclude
    @PluginProperty(secret = true, group = "advanced")
    protected Property<String> signPassphrase;

    @Schema(
        title = "User ID bound to the signature",
        description = """
            Required when `signPrivateKey` is set. Selects the key in `signPrivateKey` whose user ID contains this value, ignoring case, e.g. `signer@kestra.io`.
            The task fails if no key or several keys match. The primary key of the matching key ring signs the file.
            """
    )
    @PluginProperty(group = "advanced")
    private Property<String> signUser;

    @Override
    public Encrypt.Output run(RunContext runContext) throws Exception {
        var logger = runContext.logger();

        AbstractPgp.addProvider();

        var rFrom = URI.create(runContext.render(this.from).as(String.class).orElseThrow());
        File outFile = runContext.workingDir().createTempFile().toFile();

        var rKey = runContext.render(this.key).as(String.class).orElseThrow();
        var rAllowLegacyKeys = runContext.render(this.allowLegacyKeys)
            .as(Boolean.class)
            .orElse(false);
        var keyPolicy = keyPolicy(rAllowLegacyKeys);

        PGPPublicKeyRingCollection pubKeyRings;
        try (var pubKeyIn = PGPUtil.getDecoderStream(new ByteArrayInputStream(rKey.getBytes(StandardCharsets.UTF_8)))) {
            pubKeyRings = new PGPPublicKeyRingCollection(pubKeyIn, new JcaKeyFingerprintCalculator());
        }

        var encryptionKey = encryptionKey(pubKeyRings.getKeyRings().next(), keyPolicy, rAllowLegacyKeys);

        PGPSignatureGenerator signatureGenerator = null;
        if (this.signPrivateKey != null) {
            var rSignPrivateKey = runContext.render(this.signPrivateKey).as(String.class).orElseThrow();
            var rSignPassphrase = runContext.render(this.signPassphrase).as(String.class).orElse("").toCharArray();
            var rSignUser = runContext.render(this.signUser).as(String.class)
                .filter(user -> !user.isBlank())
                .orElseThrow(() -> new IllegalArgumentException("'signUser' is required when 'signPrivateKey' is set, to select the signing key"));

            PGPSecretKeyRingCollection secretKeyRings;
            try (var privKeyIn = PGPUtil.getDecoderStream(new ByteArrayInputStream(rSignPrivateKey.getBytes(StandardCharsets.UTF_8)))) {
                secretKeyRings = new PGPSecretKeyRingCollection(privKeyIn, new JcaKeyFingerprintCalculator());
            }
            var signingSecretKey = findSigningKeyRing(secretKeyRings, rSignUser).getSecretKey();
            PGPPrivateKey signingPrivateKey = signingSecretKey.extractPrivateKey(new JcePBESecretKeyDecryptorBuilder().build(rSignPassphrase));

            PGPContentSignerBuilder signerBuilder = new JcaPGPContentSignerBuilder(
                signingSecretKey.getPublicKey().getAlgorithm(), PGPUtil.SHA256
            );

            signatureGenerator = new PGPSignatureGenerator(signerBuilder, signingSecretKey.getPublicKey());
            signatureGenerator.init(PGPSignature.BINARY_DOCUMENT, signingPrivateKey);

        }

        try (
            OutputStream fileOut = new BufferedOutputStream(new FileOutputStream(outFile));
            var armoredOut = new ArmoredOutputStream(fileOut);
            InputStream input = runContext.storage().getFile(rFrom)
        ) {

            var encryptor = new JcePGPDataEncryptorBuilder(PGPEncryptedData.AES_256)
                .setWithIntegrityPacket(true)
                .setSecureRandom(new SecureRandom());

            var encGen = new PGPEncryptedDataGenerator(encryptor);
            encGen.addMethod(new JcePublicKeyKeyEncryptionMethodGenerator(encryptionKey));

            try (OutputStream encOut = encGen.open(armoredOut, new byte[4096])) {
                var comData = new PGPCompressedDataGenerator(PGPCompressedData.ZIP);
                try (var compressedOut = comData.open(encOut)) {
                    if (signatureGenerator != null) {
                        signatureGenerator.generateOnePassVersion(false).encode(compressedOut);
                    }

                    PGPLiteralDataGenerator literalGen = new PGPLiteralDataGenerator();
                    try (
                        var literalOut = literalGen.open(
                            compressedOut, PGPLiteralData.BINARY, "data", new Date(), new byte[4096]
                        )
                    ) {

                        int ch;
                        while ((ch = input.read()) >= 0) {
                            if (signatureGenerator != null) {
                                signatureGenerator.update((byte) ch);
                            }
                            literalOut.write(ch);
                        }
                    }

                    if (signatureGenerator != null) {
                        signatureGenerator.generate().encode(compressedOut);
                    }
                }
            }
        }

        URI uri = runContext.storage().putFile(outFile);
        logger.debug("Encrypted file at '{}", uri);

        return Output.builder()
            .uri(uri)
            .build();
    }

    // Several matches fail instead of falling back to keyring order, so the signer is never chosen silently.
    private static PGPSecretKeyRing findSigningKeyRing(PGPSecretKeyRingCollection secretKeyRings, String signUser) throws PGPException {
        var expected = signUser.toLowerCase(Locale.ROOT);
        var matches = new ArrayList<PGPSecretKeyRing>();
        var availableUserIds = new ArrayList<String>();

        for (var ring : secretKeyRings) {
            var ringUserIds = new ArrayList<String>();
            ring.getPublicKey().getUserIDs().forEachRemaining(ringUserIds::add);
            availableUserIds.addAll(ringUserIds);

            if (ringUserIds.stream().anyMatch(userId -> userId.toLowerCase(Locale.ROOT).contains(expected))) {
                matches.add(ring);
            }
        }

        if (matches.isEmpty()) {
            throw new PGPException("No secret key in 'signPrivateKey' has a user ID containing signUser '%s'. Available user IDs: %s".formatted(signUser, availableUserIds));
        }

        if (matches.size() > 1) {
            var keyIds = matches.stream()
                .map(ring -> "%016X".formatted(ring.getPublicKey().getKeyID()))
                .toList();
            throw new PGPException(
                "signUser '%s' matches several secret keys in 'signPrivateKey' %s. Use a more specific signUser or provide only the intended key.".formatted(signUser, keyIds)
            );
        }

        return matches.getFirst();
    }

    private static OpenPGPPolicy keyPolicy(boolean allowLegacyKeys) {
        var minimumStrength = allowLegacyKeys ? 1024 : 2048;
        var policy = new OpenPGPDefaultPolicy() {
            @Override
            public boolean isAcceptableCertificationSignatureHashAlgorithm(int hashAlgorithmId, Date signatureCreationTime) {
                if (hashAlgorithmId == HashAlgorithmTags.SHA1) {
                    return allowLegacyKeys;
                }

                return super.isAcceptableCertificationSignatureHashAlgorithm(hashAlgorithmId, signatureCreationTime);
            }
        }
            .acceptPublicKeyAlgorithmWithMinimalStrength(PublicKeyAlgorithmTags.RSA_GENERAL, minimumStrength)
            .acceptPublicKeyAlgorithmWithMinimalStrength(PublicKeyAlgorithmTags.ELGAMAL_ENCRYPT, minimumStrength)
            .acceptPublicKeyAlgorithmWithMinimalStrength(PublicKeyAlgorithmTags.DSA, minimumStrength);

        return policy;
    }

    private static PGPPublicKey encryptionKey(PGPPublicKeyRing keyRing, OpenPGPPolicy keyPolicy, boolean allowLegacyKeys) throws PGPException {
        var now = new Date();
        var encryptionKeys = new OpenPGPCertificate(keyRing, new JcaOpenPGPImplementation(), keyPolicy).getValidKeys(now).stream()
            .filter(key -> key.getPGPPublicKey().isEncryptionKey() && keyPolicy.isAcceptableEncryptionKey(key.getPGPPublicKey()) && allowsEncryption(key, now))
            .toList();

        return encryptionKeys.stream()
            .filter(key -> !key.isPrimaryKey())
            .findFirst()
            .or(() -> encryptionKeys.stream().findFirst())
            .map(OpenPGPCertificate.OpenPGPComponentKey::getPGPPublicKey)
            .orElseThrow(() -> {
                var message = "No usable encryption key found in the first key ring of `key`: it may be expired or revoked, lack encryption flags, "
                    + "or fail the minimum key-strength or certification-signature policy.";
                if (!allowLegacyKeys) {
                    message += " The default policy rejects RSA_GENERAL, ElGamal, and DSA keys below 2048 bits and SHA-1 certification signatures; "
                        + "set `allowLegacyKeys: true` to enable supported legacy keys.";
                }
                return new PGPException(message + " Check it with `gpg --show-keys`, then renew or replace it if needed.");
            });
    }

    private static boolean allowsEncryption(OpenPGPCertificate.OpenPGPComponentKey key, Date now) {
        if (key.isPrimaryKey()) {
            var keyFlags = key.getKeyFlags(now);
            return keyFlags == null || hasEncryptionFlag(keyFlags.getFlags());
        }

        var binding = key.getLatestSelfSignature(now);
        var hashed = binding == null ? null : binding.getSignature().getHashedSubPackets();
        return hashed == null || !hashed.hasSubpacket(SignatureSubpacketTags.KEY_FLAGS) || hasEncryptionFlag(hashed.getKeyFlags());
    }

    private static boolean hasEncryptionFlag(int flags) {
        return (flags & (KeyFlags.ENCRYPT_COMMS | KeyFlags.ENCRYPT_STORAGE)) != 0;
    }

    @Builder
    @Getter
    public static class Output implements io.kestra.core.models.tasks.Output {
        @Schema(
            title = "URI of encrypted file"
        )
        private final URI uri;
    }
}
