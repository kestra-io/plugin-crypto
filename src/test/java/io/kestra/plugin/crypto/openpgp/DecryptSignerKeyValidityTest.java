package io.kestra.plugin.crypto.openpgp;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Date;
import java.util.List;
import java.util.Objects;

import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.bcpg.HashAlgorithmTags;
import org.bouncycastle.bcpg.PublicKeyAlgorithmTags;
import org.bouncycastle.bcpg.sig.KeyFlags;
import org.bouncycastle.bcpg.sig.RevocationReasonTags;
import org.bouncycastle.openpgp.PGPEncryptedData;
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator;
import org.bouncycastle.openpgp.PGPException;
import org.bouncycastle.openpgp.PGPKeyPair;
import org.bouncycastle.openpgp.PGPKeyRingGenerator;
import org.bouncycastle.openpgp.PGPLiteralData;
import org.bouncycastle.openpgp.PGPLiteralDataGenerator;
import org.bouncycastle.openpgp.PGPPublicKey;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSignature;
import org.bouncycastle.openpgp.PGPSignatureGenerator;
import org.bouncycastle.openpgp.PGPSignatureSubpacketGenerator;
import org.bouncycastle.openpgp.PGPUtil;
import org.bouncycastle.openpgp.operator.jcajce.JcaKeyFingerprintCalculator;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPContentSignerBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPDigestCalculatorProviderBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcaPGPKeyPair;
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder;
import org.bouncycastle.openpgp.operator.jcajce.JcePublicKeyKeyEncryptionMethodGenerator;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import com.devskiller.friendly_id.FriendlyId;

import io.kestra.core.junit.annotations.KestraTest;
import io.kestra.core.models.property.Property;
import io.kestra.core.runners.RunContextFactory;
import io.kestra.core.storages.StorageInterface;
import io.kestra.core.tenant.TenantService;

import jakarta.inject.Inject;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertThrows;

@KestraTest
class DecryptSignerKeyValidityTest {
    private static final String CONTENT = "hello kestra";
    private static final String SIGNER = "signer@kestra.io";
    private static final byte NO_REVOCATION_REASON = -1;

    private static final Instant NOW = Instant.now();
    private static final Instant KEY_CREATED = NOW.minus(Duration.ofDays(10));
    private static final Instant BEFORE_INVALIDATION = NOW.minus(Duration.ofDays(8));
    private static final Instant INVALIDATED = NOW.minus(Duration.ofDays(5));

    @Inject
    private RunContextFactory runContextFactory;

    @Inject
    private StorageInterface storageInterface;

    @BeforeAll
    static void addProvider() {
        AbstractPgp.addProvider();
    }

    @Test
    void rejectsCompromisedKeyEvenWhenSignatureIsBackdated() throws Exception {
        for (byte reason : new byte[] { NO_REVOCATION_REASON, RevocationReasonTags.KEY_COMPROMISED }) {
            var primary = rsaKeyPair();
            var revoked = revokePrimary(keyRing(primary, null), primary, reason);

            assertRevoked(primary, BEFORE_INVALIDATION, revoked);
            assertRevoked(primary, NOW, revoked);
        }
    }

    @Test
    void rejectsSupersededKeyOnlyForSignaturesMadeAfterRevocation() throws Exception {
        var primary = rsaKeyPair();
        var revoked = revokePrimary(keyRing(primary, null), primary, RevocationReasonTags.KEY_SUPERSEDED);

        assertRevoked(primary, NOW, revoked);
        assertThat(decrypt(primary, BEFORE_INVALIDATION, revoked), is(CONTENT));
    }

    @Test
    void rejectsExpiredKeyOnlyForSignaturesMadeAfterExpiry() throws Exception {
        var primary = rsaKeyPair();
        var expired = keyRing(primary, Duration.between(KEY_CREATED, INVALIDATED));

        assertExpired(primary, NOW, expired);
        assertThat(decrypt(primary, BEFORE_INVALIDATION, expired), is(CONTENT));
    }

    @Test
    void rejectsSubkeyOutlivingItsExpiredPrimaryKey() throws Exception {
        var primary = rsaKeyPair();
        var subkey = rsaKeyPair();
        var expired = keyRing(primary, Duration.between(KEY_CREATED, INVALIDATED), subkey);

        assertExpired(subkey, NOW, expired);
    }

    @Test
    void appliesShortenedSubkeyExpiryWhateverTheOrderOfTheKeyCopies() throws Exception {
        var primary = rsaKeyPair();
        var subkey = rsaKeyPair();
        var keyRing = keyRing(primary, null, subkey);
        var old = rebind(keyRing, primary, subkey, KEY_CREATED, Duration.ofDays(365));
        var shortened = rebind(keyRing, primary, subkey, BEFORE_INVALIDATION, Duration.between(KEY_CREATED, INVALIDATED));

        assertExpired(subkey, NOW, shortened);
        assertExpired(subkey, NOW, old, shortened);
        assertExpired(subkey, NOW, shortened, old);
        assertThat(decrypt(subkey, BEFORE_INVALIDATION, old, shortened), is(CONTENT));
    }

    @Test
    void acceptsSubkeyRenewedWithoutExpiryWhateverTheOrderOfTheKeyCopies() throws Exception {
        var primary = rsaKeyPair();
        var subkey = rsaKeyPair();
        var keyRing = keyRing(primary, null, subkey);
        var expired = rebind(keyRing, primary, subkey, KEY_CREATED, Duration.between(KEY_CREATED, INVALIDATED));
        var renewed = rebind(keyRing, primary, subkey, INVALIDATED, null);

        assertThat(decrypt(subkey, NOW, expired, renewed), is(CONTENT));
        assertThat(decrypt(subkey, NOW, renewed, expired), is(CONTENT));
    }

    @Test
    void rejectsKeyWhoseExpiryIsOnlyInDirectKeySignature() throws Exception {
        var primary = rsaKeyPair();
        var keyRing = keyRing(primary, null);
        var directKey = signatureGenerator(primary, PGPSignature.DIRECT_KEY, expiringSubpackets(KEY_CREATED, Duration.between(KEY_CREATED, INVALIDATED)));
        var expired = PGPPublicKeyRing.insertPublicKey(
            keyRing,
            PGPPublicKey.addCertification(keyRing.getPublicKey(), directKey.generateCertification(primary.getPublicKey()))
        );

        assertExpired(primary, NOW, expired);
        assertThat(decrypt(primary, BEFORE_INVALIDATION, expired), is(CONTENT));
    }

    // gpg replaces the self-signature on renewal, so the renewed key holds none that predates the message.
    @Test
    void acceptsFileSignedBeforeKeyRenewal() throws Exception {
        var primary = rsaKeyPair();
        var renewed = keyRing(primary, INVALIDATED, Duration.ofDays(365));

        assertThat(decrypt(primary, BEFORE_INVALIDATION, renewed), is(CONTENT));
    }

    @Test
    void rejectsRevokedSigningSubkey() throws Exception {
        var primary = rsaKeyPair();
        var subkey = rsaKeyPair();
        var valid = keyRing(primary, null, subkey);
        var revoked = revoke(valid, primary, subkey.getPublicKey(), RevocationReasonTags.KEY_COMPROMISED);

        assertThat(decrypt(subkey, NOW, valid), is(CONTENT));
        assertRevoked(subkey, NOW, revoked);
    }

    @Test
    void rejectsSubkeyOfRevokedPrimaryKey() throws Exception {
        var primary = rsaKeyPair();
        var subkey = rsaKeyPair();
        var revoked = revokePrimary(keyRing(primary, null, subkey), primary, RevocationReasonTags.KEY_COMPROMISED);

        assertRevoked(subkey, NOW, revoked);
    }

    @Test
    void appliesRevocationWhateverTheOrderOfTheKeyCopies() throws Exception {
        var primary = rsaKeyPair();
        var stale = keyRing(primary, null);
        var revoked = revokePrimary(stale, primary, RevocationReasonTags.KEY_COMPROMISED);

        assertRevoked(primary, NOW, stale, revoked);
        assertRevoked(primary, NOW, revoked, stale);
    }

    @Test
    void acceptsRenewedKeyListedAfterItsExpiredCopy() throws Exception {
        var primary = rsaKeyPair();
        var expired = keyRing(primary, Duration.between(KEY_CREATED, INVALIDATED));
        var renewal = new PGPSignatureSubpacketGenerator();
        renewal.setSignatureCreationTime(false, Date.from(INVALIDATED));
        renewal.setKeyFlags(false, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
        var generator = signatureGenerator(primary, PGPSignature.POSITIVE_CERTIFICATION, renewal);
        var renewed = PGPPublicKeyRing.insertPublicKey(
            expired,
            PGPPublicKey.addCertification(expired.getPublicKey(), SIGNER, generator.generateCertification(SIGNER, primary.getPublicKey()))
        );

        assertThat(decrypt(primary, NOW, expired, renewed), is(CONTENT));
    }

    private void assertRevoked(PGPKeyPair signingKey, Instant signedAt, PGPPublicKeyRing... signerKeys) {
        var exception = assertThrows(PGPException.class, () -> decrypt(signingKey, signedAt, signerKeys));
        assertThat(exception.getMessage(), containsString("is revoked"));
    }

    private void assertExpired(PGPKeyPair signingKey, Instant signedAt, PGPPublicKeyRing... signerKeys) {
        var exception = assertThrows(PGPException.class, () -> decrypt(signingKey, signedAt, signerKeys));
        assertThat(exception.getMessage(), containsString("was expired when the message was signed"));
    }

    private String decrypt(PGPKeyPair signingKey, Instant signedAt, PGPPublicKeyRing... signerKeys) throws Exception {
        var message = storageInterface.put(
            TenantService.MAIN_TENANT,
            null,
            new URI("/%s".formatted(FriendlyId.createFriendlyId())),
            new ByteArrayInputStream(signedMessage(signingKey, signedAt))
        );
        var armoredKeys = new String[signerKeys.length];
        for (int i = 0; i < signerKeys.length; i++) {
            armoredKeys[i] = armor(signerKeys[i]);
        }

        var output = Decrypt.builder()
            .from(Property.ofValue(message.toString()))
            .privateKey(Property.ofValue(resource("contact-key.sec")))
            .privateKeyPassphrase(Property.ofValue("abc456"))
            .signUsersKey(Property.ofValue(Arrays.asList(armoredKeys)))
            .requiredSignerUsers(Property.ofValue(List.of(SIGNER)))
            .build()
            .run(runContextFactory.of());

        try (var in = storageInterface.get(TenantService.MAIN_TENANT, null, output.getUri())) {
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // Encrypt always signs with the current time, so backdated signatures are built by hand.
    private static byte[] signedMessage(PGPKeyPair signingKey, Instant signedAt) throws Exception {
        PGPPublicKeyRing recipient;
        try (var in = PGPUtil.getDecoderStream(new ByteArrayInputStream(resource("contact-key.pub").getBytes(StandardCharsets.US_ASCII)))) {
            recipient = new PGPPublicKeyRing(in, new JcaKeyFingerprintCalculator());
        }
        var content = CONTENT.getBytes(StandardCharsets.UTF_8);
        var subpackets = new PGPSignatureSubpacketGenerator();
        subpackets.setSignatureCreationTime(false, Date.from(signedAt));
        var signature = signatureGenerator(signingKey, PGPSignature.BINARY_DOCUMENT, subpackets);

        var encryption = new PGPEncryptedDataGenerator(new JcePGPDataEncryptorBuilder(PGPEncryptedData.AES_256).setWithIntegrityPacket(true));
        encryption.addMethod(new JcePublicKeyKeyEncryptionMethodGenerator(recipient.getPublicKey()));

        var message = new ByteArrayOutputStream();
        try (var out = encryption.open(message, new byte[4096])) {
            signature.generateOnePassVersion(false).encode(out);
            try (var literal = new PGPLiteralDataGenerator().open(out, PGPLiteralData.BINARY, "file", content.length, new Date())) {
                literal.write(content);
            }
            signature.update(content);
            signature.generate().encode(out);
        }
        return message.toByteArray();
    }

    private static PGPKeyPair rsaKeyPair() throws Exception {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        return new JcaPGPKeyPair(PublicKeyAlgorithmTags.RSA_GENERAL, generator.generateKeyPair(), Date.from(KEY_CREATED));
    }

    private static PGPPublicKeyRing keyRing(PGPKeyPair primary, Duration validity, PGPKeyPair... signingSubkeys) throws Exception {
        return keyRing(primary, KEY_CREATED, validity, signingSubkeys);
    }

    private static PGPPublicKeyRing keyRing(PGPKeyPair primary, Instant selfSignedAt, Duration validity, PGPKeyPair... signingSubkeys) throws Exception {
        var subpackets = expiringSubpackets(selfSignedAt, validity);
        subpackets.setKeyFlags(false, KeyFlags.CERTIFY_OTHER | KeyFlags.SIGN_DATA);
        var signerBuilder = new JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.RSA_GENERAL, HashAlgorithmTags.SHA512);
        var generator = new PGPKeyRingGenerator(
            PGPSignature.POSITIVE_CERTIFICATION,
            primary,
            SIGNER,
            new JcaPGPDigestCalculatorProviderBuilder().build().get(HashAlgorithmTags.SHA1),
            subpackets.generate(),
            null,
            signerBuilder,
            null
        );
        for (var subkey : signingSubkeys) {
            var binding = new PGPSignatureSubpacketGenerator();
            binding.setSignatureCreationTime(false, Date.from(KEY_CREATED));
            binding.setKeyFlags(false, KeyFlags.SIGN_DATA);
            generator.addSubKey(subkey, binding.generate(), null);
        }
        return generator.generatePublicKeyRing();
    }

    private static PGPSignatureSubpacketGenerator expiringSubpackets(Instant signedAt, Duration validity) {
        var subpackets = new PGPSignatureSubpacketGenerator();
        subpackets.setSignatureCreationTime(false, Date.from(signedAt));
        if (validity != null) {
            subpackets.setKeyExpirationTime(false, validity.toSeconds());
        }
        return subpackets;
    }

    // Replaces the subkey binding signature, as gpg does when the expiry of a subkey changes.
    private static PGPPublicKeyRing rebind(PGPPublicKeyRing keyRing, PGPKeyPair primary, PGPKeyPair subkey, Instant boundAt, Duration validity) throws Exception {
        var bound = keyRing.getPublicKey(subkey.getKeyID());
        var unbound = PGPPublicKey.removeCertification(bound, bound.getSignaturesOfType(PGPSignature.SUBKEY_BINDING).next());
        var binding = signatureGenerator(primary, PGPSignature.SUBKEY_BINDING, expiringSubpackets(boundAt, validity))
            .generateCertification(primary.getPublicKey(), subkey.getPublicKey());
        return PGPPublicKeyRing.insertPublicKey(keyRing, PGPPublicKey.addCertification(unbound, binding));
    }

    private static PGPPublicKeyRing revokePrimary(PGPPublicKeyRing keyRing, PGPKeyPair primary, byte reason) throws Exception {
        return revoke(keyRing, primary, primary.getPublicKey(), reason);
    }

    private static PGPPublicKeyRing revoke(PGPPublicKeyRing keyRing, PGPKeyPair primary, PGPPublicKey target, byte reason) throws Exception {
        var isPrimary = target.getKeyID() == primary.getKeyID();
        var subpackets = new PGPSignatureSubpacketGenerator();
        subpackets.setSignatureCreationTime(false, Date.from(INVALIDATED));
        if (reason != NO_REVOCATION_REASON) {
            subpackets.setRevocationReason(false, reason, "");
        }
        var generator = signatureGenerator(primary, isPrimary ? PGPSignature.KEY_REVOCATION : PGPSignature.SUBKEY_REVOCATION, subpackets);
        var revocation = isPrimary
            ? generator.generateCertification(primary.getPublicKey())
            : generator.generateCertification(primary.getPublicKey(), target);
        return PGPPublicKeyRing.insertPublicKey(keyRing, PGPPublicKey.addCertification(keyRing.getPublicKey(target.getKeyID()), revocation));
    }

    private static PGPSignatureGenerator signatureGenerator(PGPKeyPair key, int type, PGPSignatureSubpacketGenerator subpackets) throws Exception {
        var generator = new PGPSignatureGenerator(
            new JcaPGPContentSignerBuilder(PublicKeyAlgorithmTags.RSA_GENERAL, HashAlgorithmTags.SHA512),
            key.getPublicKey()
        );
        generator.init(type, key.getPrivateKey());
        generator.setHashedSubpackets(subpackets.generate());
        return generator;
    }

    private static String armor(PGPPublicKeyRing keyRing) throws Exception {
        var armored = new ByteArrayOutputStream();
        try (var out = new ArmoredOutputStream(armored)) {
            keyRing.encode(out);
        }
        return armored.toString(StandardCharsets.US_ASCII);
    }

    private static String resource(String name) throws Exception {
        try (var in = Objects.requireNonNull(DecryptSignerKeyValidityTest.class.getClassLoader().getResourceAsStream("pgp/%s".formatted(name)))) {
            return new String(in.readAllBytes(), StandardCharsets.US_ASCII);
        }
    }
}
