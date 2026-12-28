package io.kestra.plugin.crypto.openpgp;

import java.io.*;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Date;
import java.util.List;
import java.util.Objects;
import java.util.Set;

import javax.crypto.AEADBadTagException;

import org.apache.commons.lang3.exception.ExceptionUtils;
import org.bouncycastle.openpgp.*;
import org.bouncycastle.openpgp.operator.jcajce.*;
import org.bouncycastle.util.io.Streams;
import org.slf4j.Logger;

import io.kestra.core.models.annotations.Example;
import io.kestra.core.models.annotations.Plugin;
import io.kestra.core.models.annotations.PluginProperty;
import io.kestra.core.models.property.Property;
import io.kestra.core.models.tasks.RunnableTask;
import io.kestra.core.runners.RunContext;

import io.swagger.v3.oas.annotations.media.Schema;
import lombok.*;
import lombok.experimental.SuperBuilder;

import static io.kestra.core.utils.Rethrow.throwFunction;

@SuperBuilder
@ToString
@EqualsAndHashCode
@Getter
@NoArgsConstructor
@Schema(
    title = "Decrypt and optionally verify OpenPGP files",
    description = "Streams an ASCII-armored PGP message from Kestra storage, decrypts it with the provided secret key and optional passphrase, and returns the cleartext URI. When signer public keys are supplied, verifies a one-pass signature and can enforce specific signer user IDs. The integrity of the encrypted message is always checked (MDC for SEIP, authentication tag for AEAD) and the task fails if the message was modified; legacy messages without integrity protection (SED packets) are rejected."
)
@Plugin(
    examples = {
        @Example(
            title = "Decrypt a file",
            full = true,
            code = """
                id: crypto_decrypt
                namespace: company.team

                inputs:
                  - id: file
                    type: FILE

                tasks:
                  - id: decrypt
                    type: io.kestra.plugin.crypto.openpgp.Decrypt
                    from: "{{ inputs.file }}"
                    privateKey: "{{ secret('PGP_PRIVATE_KEY') }}"
                    privateKeyPassphrase: "{{ secret('PGP_PRIVATE_KEY_PASSPHRASE') }}"
                """
        ),
        @Example(
            title = "Decrypt a file and verify signature",
            full = true,
            code = """
                id: crypto_decrypt
                namespace: company.team

                inputs:
                  - id: file
                    type: FILE

                tasks:
                  - id: decrypt
                    type: io.kestra.plugin.crypto.openpgp.Decrypt
                    from: "{{ inputs.file }}"
                    privateKey: "{{ secret('PGP_PRIVATE_KEY') }}"
                    privateKeyPassphrase: "{{ secret('PGP_PRIVATE_KEY_PASSPHRASE') }}"
                    signUsersKey:
                      - |
                        -----BEGIN PGP PUBLIC KEY BLOCK-----
                    requiredSignerUsers:
                      - signer@kestra.io
                """
        )
    }
)
public class Decrypt extends AbstractPgp implements RunnableTask<Decrypt.Output> {
    private static final Set<Integer> USER_ID_CERTIFICATIONS = Set.of(
        PGPSignature.DEFAULT_CERTIFICATION, PGPSignature.NO_CERTIFICATION, PGPSignature.CASUAL_CERTIFICATION, PGPSignature.POSITIVE_CERTIFICATION
    );

    @Schema(
        title = "Source file to decrypt",
        description = "Kestra internal storage URI or templated path to the encrypted message."
    )
    @PluginProperty(internalStorageURI = true, group = "source")
    private Property<String> from;

    @Schema(
        title = "Private key for decryption",
        description = "ASCII-armored secret key export such as `gpg --export-secret-key -a`; the first key ring found is used."
    )
    @ToString.Exclude
    @PluginProperty(secret = true, group = "connection")
    private Property<String> privateKey;

    @Schema(
        title = "Passphrase for private key",
        description = "Leave empty for unprotected keys; required for most secret keys."
    )
    @ToString.Exclude
    @PluginProperty(secret = true, group = "connection")
    protected Property<String> privateKeyPassphrase;

    @Schema(
        title = "Allowed signer public keys",
        description = "Optional list of ASCII-armored public keys used to verify the message's one-pass signature. When set, decryption fails if the message is unsigned, if the signature was not produced by one of these keys, if the signature itself does not verify, or if the signer key was revoked or expired when the message was signed. A key revoked as compromised or without a reason is always rejected. Provide each key as its own list item, and add the updated public key when a signer revokes or renews it."
    )
    @PluginProperty(group = "connection")
    private Property<List<String>> signUsersKey;

    @Schema(
        title = "Required signer user IDs",
        description = "Optional list of allowed signer identities, e.g. `signer@kestra.io`. Requires `signUsersKey` to also be set, since the signer's identity is read from the matching public key. When set, decryption fails unless the message is signed and one of these values exactly matches the signer key's OpenPGP user ID or the email address it contains."
    )
    @PluginProperty(group = "advanced")
    private Property<List<String>> requiredSignerUsers;

    @Override
    public Decrypt.Output run(RunContext runContext) throws Exception {
        Logger logger = runContext.logger();

        var rFrom = URI.create(runContext.render(this.from).as(String.class).orElseThrow());
        var rSignKeys = runContext.render(this.signUsersKey).asList(String.class);
        var rRequiredSignerUsers = runContext.render(this.requiredSignerUsers).asList(String.class);

        if (!rRequiredSignerUsers.isEmpty() && rSignKeys.isEmpty()) {
            throw new PGPException("'requiredSignerUsers' requires 'signUsersKey' to be set as well, so the signer's identity can be verified against a trusted public key");
        }

        boolean signatureRequired = !rSignKeys.isEmpty();
        File outFile = runContext.workingDir().createTempFile().toFile();

        AbstractPgp.addProvider();

        var rPrivateKey = runContext.render(this.privateKey).as(String.class).orElseThrow();
        var rPassphrase = runContext.render(this.privateKeyPassphrase).as(String.class).orElse("").toCharArray();

        var secretKeys = new PGPSecretKeyRingCollection(
            PGPUtil.getDecoderStream(new ByteArrayInputStream(rPrivateKey.getBytes(StandardCharsets.UTF_8))),
            new JcaKeyFingerprintCalculator()
        );

        List<PGPPublicKeyRingCollection> signerKeyrings = new ArrayList<>();

        if (!rSignKeys.isEmpty()) {
            signerKeyrings = rSignKeys.stream()
                .map(throwFunction(key ->
                {
                    try (
                        InputStream pubKeyIn = PGPUtil.getDecoderStream(
                            new ByteArrayInputStream(key.getBytes(StandardCharsets.UTF_8))
                        )
                    ) {
                        return new PGPPublicKeyRingCollection(pubKeyIn, new JcaKeyFingerprintCalculator());
                    }
                }))
                .filter(Objects::nonNull)
                .toList();
        }

        try (
            InputStream encryptedIn = PGPUtil.getDecoderStream(runContext.storage().getFile(rFrom));
            var fileOut = new BufferedOutputStream(new FileOutputStream(outFile))
        ) {

            var pgpFactory = new PGPObjectFactory(encryptedIn, new JcaKeyFingerprintCalculator());
            Object object = pgpFactory.nextObject();
            if (!(object instanceof PGPEncryptedDataList))
                object = pgpFactory.nextObject();

            PGPEncryptedDataList encList = (PGPEncryptedDataList) object;
            PGPPublicKeyEncryptedData encData = null;
            PGPSecretKey secretKey = null;
            for (PGPEncryptedData candidate : encList) {
                if (candidate instanceof PGPPublicKeyEncryptedData pkData) {
                    PGPSecretKey matching = secretKeys.getSecretKey(pkData.getKeyIdentifier().getKeyId());
                    if (matching != null) {
                        encData = pkData;
                        secretKey = matching;
                        break;
                    }
                }
            }
            if (secretKey == null) {
                throw new PGPException("No private key found for this message");
            }

            PGPPrivateKey privateKey = secretKey.extractPrivateKey(
                new JcePBESecretKeyDecryptorBuilder().build(rPassphrase)
            );

            if (!encData.isAEAD() && !encData.isIntegrityProtected()) {
                throw new PGPException("Message is not integrity protected (legacy SED packet); refusing to decrypt it, see RFC 9580 section 5.7");
            }

            try (
                InputStream clear = openDataStream(encData, privateKey)
            ) {

                PGPObjectFactory plainFactory = new PGPObjectFactory(clear, new JcaKeyFingerprintCalculator());
                Object message = plainFactory.nextObject();

                if (message == null) {
                    throw new PGPException("No PGP message found after decryption");
                }

                if (message instanceof PGPCompressedData compressed) {
                    plainFactory = new PGPObjectFactory(compressed.getDataStream(), new JcaKeyFingerprintCalculator());
                    message = plainFactory.nextObject();
                }

                if (message instanceof PGPLiteralData literal) {
                    if (signatureRequired) {
                        throw new PGPException("Message is not signed but a signature is required by 'signUsersKey'");
                    }
                    Streams.pipeAll(literal.getInputStream(), fileOut);
                }

                else if (message instanceof PGPOnePassSignatureList sigList) {
                    if (sigList.isEmpty()) {
                        throw new PGPException("No one-pass signature found in the OpenPGP message");
                    }

                    // Only the outermost one-pass signature (the last one applied, first one encountered)
                    // is verified; per RFC 4880 §11.3 it pairs with the LAST entry of the trailing signature list.
                    PGPOnePassSignature sig = sigList.get(0);
                    PGPPublicKeyRing signerKeyRing = findPublicKeyRing(signerKeyrings, sig.getKeyID());
                    PGPPublicKey signerKey = signerKeyRing != null ? signerKeyRing.getPublicKey(sig.getKeyID()) : null;

                    if (signerKey == null) {
                        if (signatureRequired) {
                            throw new PGPException(
                                "No public key matching signer key ID " + Long.toHexString(sig.getKeyID()) + " was found in 'signUsersKey'"
                            );
                        }
                    } else {
                        sig.init(new JcaPGPContentVerifierBuilderProvider(), signerKey);
                    }

                    var literalObject = plainFactory.nextObject();
                    if (!(literalObject instanceof PGPLiteralData literal)) {
                        throw new PGPException("Expected literal data after the one-pass signature but found " + (literalObject == null ? "end of message" : literalObject.getClass()));
                    }

                    try (InputStream dIn = literal.getInputStream()) {
                        // Streams.pipeAll reads in bulk via read(byte[], int, int), which
                        // FilterInputStream does NOT route through an overridden read(); copy
                        // manually so every byte is also fed into the signature.
                        var buffer = new byte[8192];
                        int read;
                        while ((read = dIn.read(buffer)) >= 0) {
                            if (signerKey != null) {
                                sig.update(buffer, 0, read);
                            }
                            fileOut.write(buffer, 0, read);
                        }
                    }

                    if (signerKey != null) {
                        var signatureObject = plainFactory.nextObject();
                        if (!(signatureObject instanceof PGPSignatureList signatureList) || signatureList.isEmpty()) {
                            throw new PGPException("No signature packet found to verify the one-pass signature");
                        }

                        var matchingSignature = signatureList.get(signatureList.size() - 1);
                        if (!sig.verify(matchingSignature)) {
                            throw new PGPException("Signature verification failed: message content does not match the signature");
                        }

                        // A v4 signature's hash covers the literal content AND the signature trailer, and the
                        // trailer carries the signature TYPE taken from the packet itself. So a signature the
                        // signer made for another purpose (a user-id certification, a key/subkey binding, a
                        // standalone signature, ...) verifies here whenever the literal happens to equal the
                        // bytes that signature covered - e.g. a certification re-framed over a literal built from
                        // the signer's own public key material. Require a document signature so a non-document
                        // signature is never accepted as proof that the signer sent this file.
                        int signatureType = matchingSignature.getSignatureType();
                        if (signatureType != PGPSignature.BINARY_DOCUMENT && signatureType != PGPSignature.CANONICAL_TEXT_DOCUMENT) {
                            throw new PGPException(
                                "Signature is not a document signature (type 0x" + Integer.toHexString(signatureType) +
                                    "); refusing to treat it as proof the signer sent this file"
                            );
                        }

                        // The literal is canonicalized according to the ONE-PASS packet's type, which is not covered
                        // by any signature, while verify() hashes the SIGNATURE packet's trailer. A binary signature
                        // behind a text one-pass header would let CRLFs be rewritten while still verifying, so the
                        // two types must agree.
                        if (sig.getSignatureType() != signatureType) {
                            throw new PGPException(
                                "One-pass signature type 0x" + Integer.toHexString(sig.getSignatureType())
                                    + " does not match signature type 0x" + Integer.toHexString(signatureType)
                            );
                        }

                        verifyNotRevokedOrExpired(signerKeyRing.getPublicKey(), matchingSignature.getCreationTime());
                        verifyNotRevokedOrExpired(signerKey, matchingSignature.getCreationTime());

                        if (!rRequiredSignerUsers.isEmpty()) {
                            // User IDs live on the key ring's primary key, not on a signing subkey
                            // (GPG signs with a signing subkey by default, e.g. `gpg --sign`).
                            var primaryKey = signerKeyRing.getPublicKey();
                            var signerUserIds = new ArrayList<String>();
                            (primaryKey != null ? primaryKey : signerKey).getUserIDs().forEachRemaining(signerUserIds::add);

                            var matches = signerUserIds.stream()
                                .anyMatch(userId -> matchesRequiredSigner(userId, rRequiredSignerUsers));

                            if (!matches) {
                                throw new PGPException(
                                    "Signer user ID(s) " + signerUserIds + " do not match any of the required signer users " + rRequiredSignerUsers
                                );
                            }
                        }
                    }
                } else {
                    throw new PGPException("Unknown PGP message type: " + message.getClass());
                }

                verifyIntegrity(encData, clear);
            } catch (IOException e) {
                if (isAuthenticationFailure(e)) {
                    throw integrityFailure(e);
                }
                // a modified or truncated message usually breaks a packet, the compressed stream or an
                // AEAD chunk before its integrity can be checked, but so could an I/O failure
                throw new PGPException("Decryption failed: the encrypted message could not be read or authenticated (" + e.getMessage() + ")", e);
            }
        }

        URI uri = runContext.storage().putFile(outFile);
        logger.debug("Decrypted file at '{}", uri);

        return Decrypt.Output.builder()
            .uri(uri)
            .build();
    }

    /**
     * AEAD containers authenticate their first chunk while the stream is being opened, so a
     * modified message can already fail here, reported by BC as a generic "Exception starting
     * decryption".
     */
    private static InputStream openDataStream(PGPPublicKeyEncryptedData encData, PGPPrivateKey privateKey) throws PGPException {
        try {
            return encData.getDataStream(new JcePublicKeyDataDecryptorFactoryBuilder().build(privateKey));
        } catch (PGPException e) {
            if (isAuthenticationFailure(e)) {
                throw integrityFailure(e);
            }
            throw e;
        }
    }

    /**
     * Fails if the decrypted content was modified in transit. SEIP v1 carries an MDC that is only
     * checked by {@code verify()}; AEAD containers (v5 and SEIPDv2) are authenticated by BC while
     * reading, so draining the stream checks the final tag. Legacy SED packets, which carry no
     * integrity protection, are rejected before decryption.
     */
    private static void verifyIntegrity(PGPPublicKeyEncryptedData encData, InputStream clear) throws PGPException, IOException {
        if (encData.isAEAD()) {
            Streams.drain(clear);
        } else if (!encData.verify()) {
            throw new PGPException("Integrity check failed: the encrypted message was modified or corrupted (MDC mismatch)");
        }
    }

    /**
     * BC reports a failed AEAD chunk or final tag as an IOException caused by an AEADBadTagException,
     * wherever it happens: opening the stream, reading a chunk or draining the final tag.
     */
    private static boolean isAuthenticationFailure(Throwable e) {
        return ExceptionUtils.throwableOfType(e, AEADBadTagException.class) != null;
    }

    private static PGPException integrityFailure(Exception e) {
        var tagFailure = ExceptionUtils.throwableOfType(e, AEADBadTagException.class);
        return new PGPException("Integrity check failed: the encrypted message was modified, truncated or corrupted (" + tagFailure.getMessage() + ")", e);
    }

    /**
     * An OpenPGP user ID is self-asserted free-form text, commonly shaped as
     * {@code "Name (comment) <email>"}. A required signer therefore has to match either the whole
     * user ID or its full email token exactly: a substring match would let any trusted key owner
     * satisfy {@code requiredSignerUsers: ["alice@corp.com"]} with a user ID such as
     * {@code "Not Alice <not-alice@corp.com>"}.
     */
    private static boolean matchesRequiredSigner(String userId, List<String> requiredSignerUsers) {
        var email = extractEmail(userId);

        return requiredSignerUsers.stream()
            .anyMatch(required -> required.equals(userId) || required.equals(email));
    }

    private static String extractEmail(String userId) {
        var start = userId.lastIndexOf('<');
        var end = userId.lastIndexOf('>');

        return start >= 0 && end > start ? userId.substring(start + 1, end) : null;
    }

    // Copies of the same key are merged, so a revocation or renewal present in only one of them is not missed.
    private static PGPPublicKeyRing findPublicKeyRing(List<PGPPublicKeyRingCollection> collections, long keyID) throws PGPException {
        PGPPublicKeyRing match = null;
        for (var collection : collections) {
            for (var ring : collection) {
                if (ring.getPublicKey(keyID) != null) {
                    match = match == null ? ring : PGPPublicKeyRing.join(match, ring);
                }
            }
        }
        return match;
    }

    private static void verifyNotRevokedOrExpired(PGPPublicKey key, Date signedAt) throws PGPException {
        var keyId = Long.toHexString(key.getKeyID());

        var revocations = key.getSignaturesOfType(key.isMasterKey() ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION);
        while (revocations.hasNext()) {
            var revocation = revocations.next();
            // A hard revocation (compromised, or no reason given) applies at any date, since the holder of a leaked key can backdate signatures.
            if (revocation.isHardRevocation() || !signedAt.before(revocation.getCreationTime())) {
                throw new PGPException("Signer key %s is revoked. Ask the signer to sign the file with a valid key, then add that key to 'signUsersKey'.".formatted(keyId));
            }
        }

        var validSeconds = validSeconds(key);
        if (validSeconds > 0 && !signedAt.toInstant().isBefore(key.getCreationTime().toInstant().plusSeconds(validSeconds))) {
            throw new PGPException("Signer key %s was expired when the message was signed. If the signer renewed it, add the updated public key to 'signUsersKey'.".formatted(keyId));
        }
    }

    // PGPPublicKey.getValidSeconds() returns the longest expiry of a subkey, not the latest, and misses one set only by a direct-key signature.
    private static long validSeconds(PGPPublicKey key) {
        if (!key.isMasterKey()) {
            return latestValidSeconds(key, Set.of(PGPSignature.SUBKEY_BINDING));
        }
        var directKeyValidSeconds = latestValidSeconds(key, Set.of(PGPSignature.DIRECT_KEY));
        return directKeyValidSeconds > 0 ? directKeyValidSeconds : latestValidSeconds(key, USER_ID_CERTIFICATIONS);
    }

    private static long latestValidSeconds(PGPPublicKey key, Set<Integer> signatureTypes) {
        PGPSignature latest = null;
        var signatures = key.getSignatures();
        while (signatures.hasNext()) {
            var signature = signatures.next();
            var isThirdParty = key.isMasterKey() && signature.getKeyID() != key.getKeyID();
            if (
                !isThirdParty && signatureTypes.contains(signature.getSignatureType())
                    && (latest == null || signature.getCreationTime().after(latest.getCreationTime()))
            ) {
                latest = signature;
            }
        }
        return latest == null || latest.getHashedSubPackets() == null ? 0 : latest.getHashedSubPackets().getKeyExpirationTime();
    }

    @Builder
    @Getter
    public static class Output implements io.kestra.core.models.tasks.Output {
        @Schema(
            title = "URI of decrypted file"
        )
        private final URI uri;
    }
}
