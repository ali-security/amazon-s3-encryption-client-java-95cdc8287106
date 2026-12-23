// Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
// SPDX-License-Identifier: Apache-2.0
package software.amazon.encryption.s3.internal;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.services.s3.S3Client;
import software.amazon.awssdk.services.s3.model.GetObjectRequest;
import software.amazon.awssdk.services.s3.model.GetObjectResponse;
import software.amazon.encryption.s3.S3EncryptionClientException;
import software.amazon.encryption.s3.S3EncryptionClientSecurityException;
import software.amazon.encryption.s3.algorithms.AlgorithmSuite;
import software.amazon.encryption.s3.materials.EncryptedDataKey;
import software.amazon.encryption.s3.materials.EncryptionMaterials;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.Mockito.mock;

public class ContentMetadataStrategyTest {

    private S3Client mockS3client;
    private Map<String, String> metadata = new HashMap<>();
    private GetObjectResponse getObjectResponse;
    private ContentMetadata expectedContentMetadata;
    private GetObjectRequest getObjectRequest;

    @BeforeEach
    public void setUp() {
        mockS3client = mock(S3Client.class);
        metadata.put("x-amz-tag-len" , "128");
        metadata.put("x-amz-wrap-alg" , "AES/GCM");
        metadata.put("x-amz-cek-alg" , "AES/GCM/NoPadding");
        metadata.put("x-amz-key-v2" , "dYHaV24t2HuNACA50fWTh2xpMDk+kpnfhHBcaEonAR3kte6WTmV9uOUxFgyVpz+2dAcJQDj6AKrxKElf");
        metadata.put("x-amz-iv" , "j3GWQ0HQVDOkPDf+");
        metadata.put("x-amz-matdesc" , "{}");
        getObjectRequest = GetObjectRequest.builder()
                .bucket("TestBucket")
                .key("TestKey")
                .build();
    }

    @Test
    public void decodeWithObjectMetadata() {
        getObjectResponse = GetObjectResponse.builder()
                .metadata(metadata)
                .build();
        byte[] bytes = {-113, 113, -106, 67, 65, -48, 84, 51, -92, 60, 55, -2};
        expectedContentMetadata = ContentMetadata.builder()
                .algorithmSuite(AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF)
                .encryptedDataKeyAlgorithm(null)
                .encryptedDataKeyContext(new HashMap())
                .contentIv(bytes)
                .build();

        ContentMetadata contentMetadata = ContentMetadataStrategy.decode(getObjectRequest, getObjectResponse);
        assertEquals(expectedContentMetadata.algorithmSuite(), contentMetadata.algorithmSuite());
        String actualContentIv = Arrays.toString(contentMetadata.contentIv());
        String expectedContentIv = Arrays.toString(expectedContentMetadata.contentIv());
        assertEquals(expectedContentIv, actualContentIv);
    }

    @Test
    public void testV3WithEncryptionContext() {
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-t" SHOULD be present for V3 format objects that use KMS Encryption Context.
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# In the V3 format, the mapkeys "x-amz-c", "x-amz-d", and "x-amz-i" MUST be stored exclusively in the Object Metadata.
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-t", "{\"kms_cmk_id\":\"test-key-id\"}");
        metadata.put("x-amz-w", "12");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Encryption Context value MUST be used for wrapping algorithm `kms+context` or `12`.
        assertEquals(MetadataKeyConstants.V3_ALG_KMS_CONTEXT, new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
        assertTrue(result.encryptedDataKeyContext().containsKey("kms_cmk_id"));
        assertEquals("test-key-id", result.encryptedDataKeyContext().get("kms_cmk_id"));
        assertEquals("key-commitment-data", new String(result.keyCommitment(), StandardCharsets.UTF_8));
        assertEquals("test-message-id", new String(result.contentMessageId(), StandardCharsets.UTF_8));
    }

    @Test
    public void testV3AesWithMaterialDescription() {
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-m" SHOULD be present for V3 format objects that use Raw Keyring Material Description.
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# In the V3 format, the mapkeys "x-amz-c", "x-amz-d", and "x-amz-i" MUST be stored exclusively in the Object Metadata.
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-m", "{\"test\":\"material-desc\"}");
        metadata.put("x-amz-w", "02");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        assertEquals(MetadataKeyConstants.V3_ALG_AES_GCM, new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
        assertTrue(result.encryptedDataKeyContext().containsKey("test"));
        assertEquals("material-desc", result.encryptedDataKeyContext().get("test"));
    }

    @Test
    public void testV3RsaWithMaterialDescription() {
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-m" SHOULD be present for V3 format objects that use Raw Keyring Material Description.
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# In the V3 format, the mapkeys "x-amz-c", "x-amz-d", and "x-amz-i" MUST be stored exclusively in the Object Metadata.
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-m", "{\"test\":\"material-desc\"}");
        metadata.put("x-amz-w", "22");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        assertEquals(MetadataKeyConstants.V3_ALG_RSA_OAEP_SHA1, new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
        assertTrue(result.encryptedDataKeyContext().containsKey("test"));
        assertEquals("material-desc", result.encryptedDataKeyContext().get("test"));
    }

    @Test
    public void testV3WithoutMaterialDescriptionInMetatadata() {
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-w", "02");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# If the mapkey x-amz-m is not present, the default Material Description value MUST be set to an empty map (`{}`).
        assertTrue(result.encryptedDataKeyContext().isEmpty());
        assertEquals(MetadataKeyConstants.decompressWrappingAlgorithm("02"),
                new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
    }

    @Test
    public void testRangedGetV3() {
        //= specification/s3-encryption/decryption.md#ranged-gets
        //= type=test
        //# If the object was encrypted with ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, then
        //# ALG_AES_256_CTR_HKDF_SHA512_COMMIT_KEY MUST be used to decrypt the range of the object.
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "115");
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-w", "12");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .contentRange("bytes 0-1023/2048")
                .build();

        ContentMetadata result = ContentMetadataStrategy.decode(getObjectRequest, response);
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# If the mapkey x-amz-t is not present, the default Material Description value MUST be set to an empty map (`{}`).
        assertTrue(result.encryptedDataKeyContext().isEmpty());
        assertEquals(AlgorithmSuite.ALG_AES_256_CTR_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
    }

    @Test
    public void testUnknownContentEncryptionAlgorithmV3() {
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "999"); // Unknown algorithm
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-w", "12");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, response));
        assertTrue(exception.getMessage().contains("Unknown content encryption algorithm for V3 message format"));
    }

    @Test
    public void testMissingKeysV3InstructionFile() {
        Map<String, String> objectMetadata = new HashMap<>();
        objectMetadata.put("x-amz-c", "115");
        objectMetadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        objectMetadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        Map<String, String> instructionMetadata = new HashMap<>();
        // Remove the v3 format mapkey from instruction file
        // instructionMetadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        instructionMetadata.put("x-amz-m", "{\"test-instruction\":\"material-desc-instruction\"}");
        instructionMetadata.put("x-amz-w", "02");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(objectMetadata)
                .build();

        // The object metadata routes decoding to the V3 instruction file
        assertTrue(ContentMetadataDecodingStrategy.isV3InInstructionFile(objectMetadata));

        //= specification/s3-encryption/data-format/content-metadata.md#determining-s3ec-object-status
        //= type=test
        //# In general, if there is any deviation from the above format, with the exception of additional unrelated mapkeys, then the S3EC SHOULD throw an exception.
        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class,
                () -> ContentMetadataStrategy.readFromV3InstructionFile(instructionMetadata, objectMetadata, response));
        assertTrue(exception.getMessage().contains("Content metadata is tampered, required metadata to decrypt the object are missing"));
    }

    @Test
    public void testMissingKeysV3() {
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-c", "999"); // Unknown algorithm
        metadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        // Remove v2 format mapkey from metadata
        // metadata.put("x-amz-w", "12");
        metadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        metadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        //= specification/s3-encryption/data-format/content-metadata.md#determining-s3ec-object-status
        //= type=test
        //# In general, if there is any deviation from the above format, with the exception of additional unrelated mapkeys, then the S3EC SHOULD throw an exception.
        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, response));
        assertTrue(exception.getMessage().contains("Content metadata is tampered, required metadata to decrypt the object are missing"));
    }

    @Test
    public void testExclusiveKeysCollision() {
        Map<String, String> metadata = new HashMap<>();
        metadata.put("x-amz-iv", "dGVzdC1pdi0xMi1i");
        metadata.put("x-amz-key-v2", "ZW5jcnlwdGVkLWtleS1kYXRh");
        metadata.put("x-amz-matdesc", "{}");
        metadata.put("x-amz-wrap-alg", "AES/GCM");
        metadata.put("x-amz-cek-alg", "UnknownAlgorithm");
        metadata.put("x-amz-tag-len", "128");
        // Add v1 format exclusive key
        metadata.put("x-amz-key", "dGaskjbdviqebfviVkLWtleS1kYXRh");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(metadata)
                .build();

        //= specification/s3-encryption/data-format/content-metadata.md#determining-s3ec-object-status
        //= type=test
        //# If there are multiple mapkeys which are meant to be exclusive, such as "x-amz-key", "x-amz-key-v2", and "x-amz-3" then the S3EC SHOULD throw an exception.
        S3EncryptionClientException exception = assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, response));
        assertTrue(exception.getMessage().contains("Content metadata is tampered, required metadata to decrypt the object are missing"));

        // A V3 object with an injected V2 encrypted data key must be rejected as well
        Map<String, String> v3Collision = new HashMap<>();
        v3Collision.put("x-amz-c", "115");
        v3Collision.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        v3Collision.put("x-amz-w", "12");
        v3Collision.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        v3Collision.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");
        v3Collision.put("x-amz-key-v2", "ZW5jcnlwdGVkLWtleS1kYXRh");
        GetObjectResponse v3Response = GetObjectResponse.builder()
                .metadata(v3Collision)
                .build();
        assertThrows(S3EncryptionClientException.class, () -> ContentMetadataStrategy.decode(getObjectRequest, v3Response));
    }

    @Test
    public void testDecodeMetadataV3GCMFromInstructionFile() {
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-m" SHOULD be present for V3 format objects that use Raw Keyring Material Description.
        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# In the V3 format, the mapkeys "x-amz-c", "x-amz-d", and "x-amz-i" MUST be stored exclusively in the Object Metadata.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-c" and its value in the Object Metadata when writing with an Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-d" and its value in the Object Metadata when writing with an Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-i" and its value in the Object Metadata when writing with an Instruction File.
        Map<String, String> objectMetadata = new HashMap<>();
        objectMetadata.put("x-amz-c", "115");
        objectMetadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        objectMetadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST NOT store the mapkey "x-amz-c" and its value in the Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST NOT store the mapkey "x-amz-d" and its value in the Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST NOT store the mapkey "x-amz-i" and its value in the Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-3" and its value in the Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-w" and its value in the Instruction File.
        //= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
        //= type=test
        //# - The V3 message format MUST store the mapkey "x-amz-m" and its value (when present in the content metadata) in the Instruction File.
        Map<String, String> instructionMetadata = new HashMap<>();
        instructionMetadata.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        instructionMetadata.put("x-amz-m", "{\"test-instruction\":\"material-desc-instruction\"}");
        instructionMetadata.put("x-amz-w", "02");

        GetObjectResponse response = GetObjectResponse.builder()
                .metadata(objectMetadata)
                .build();

        // The object metadata routes decoding to the V3 instruction file
        assertTrue(ContentMetadataDecodingStrategy.isV3InInstructionFile(objectMetadata));

        ContentMetadata result = ContentMetadataStrategy.readFromV3InstructionFile(instructionMetadata, objectMetadata, response);
        assertEquals(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY, result.algorithmSuite());
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        assertEquals(MetadataKeyConstants.V3_ALG_AES_GCM, new String(result.encryptedDataKey().keyProviderInfo(), StandardCharsets.UTF_8));
        assertTrue(result.encryptedDataKeyContext().containsKey("test-instruction"));
        assertEquals("material-desc-instruction", result.encryptedDataKeyContext().get("test-instruction"));
        assertEquals("key-commitment-data", new String(result.keyCommitment(), StandardCharsets.UTF_8));
    }

    @Test
    public void testV3InstructionFileWithObjectMetadataExclusiveKeysIsRejected() {
        Map<String, String> objectMetadata = new HashMap<>();
        objectMetadata.put("x-amz-c", "115");
        objectMetadata.put("x-amz-d", "a2V5LWNvbW1pdG1lbnQtZGF0YQ==");
        objectMetadata.put("x-amz-i", "dGVzdC1tZXNzYWdlLWlk");

        // Attacker-controlled instruction file attempts to replace the key commitment
        Map<String, String> instructionFile = new HashMap<>();
        instructionFile.put("x-amz-3", "ZW5jcnlwdGVkLWtleS1kYXRh");
        instructionFile.put("x-amz-w", "02");
        instructionFile.put("x-amz-d", "YXR0YWNrZXItY29tbWl0bWVudA==");
        GetObjectResponse response = GetObjectResponse.builder().metadata(objectMetadata).build();
        S3EncryptionClientSecurityException exception = assertThrows(S3EncryptionClientSecurityException.class,
                () -> ContentMetadataStrategy.readFromV3InstructionFile(instructionFile, objectMetadata, response));
        assertTrue(exception.getMessage().contains("Instruction file is tampered, instruction file contains object metadata exclusive mapkeys"));
    }

    @Test
    public void testEncodeMetaV3WithAESGCM() {
        // Test V3 encoding with AES/GCM wrapping algorithm
        EncryptedDataKey edk = EncryptedDataKey.builder()
                .encryptedDataKey("encrypted-key-data".getBytes(StandardCharsets.UTF_8))
                .keyProviderId("test-provider")
                .keyProviderInfo("AES/GCM".getBytes(StandardCharsets.UTF_8))
                .build();

        // Raw keyrings store their Material Description as the materials' encryption context
        Map<String, String> materialsDescription = new HashMap<>();
        materialsDescription.put("test", "material-desc");
        materialsDescription.put("custom", "value");

        EncryptionMaterials materials = EncryptionMaterials.builder()
                .algorithmSuite(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .encryptedDataKeys(Collections.singletonList(edk))
                .encryptionContext(materialsDescription)
                .build();

        // Key Commitment is set during Cipher Initialization
        materials.setKeyCommitment("key-commitment-data".getBytes(StandardCharsets.UTF_8));

        byte[] iv = "test-iv-28-bytes-long-1234567890".getBytes(StandardCharsets.UTF_8);

        Map<String, String> metadata = ContentMetadataStrategy.OBJECT_METADATA.encodeMetadata(materials, iv, new HashMap<>());

        // Verify V3 format metadata
        assertNotNull(metadata);

        assertEquals(Base64.getEncoder().encodeToString(edk.encryptedDatakey()),
                metadata.get(MetadataKeyConstants.ENCRYPTED_DATA_KEY_V3));
        assertEquals(Base64.getEncoder().encodeToString(iv),
                metadata.get(MetadataKeyConstants.MESSAGE_ID_V3));
        assertEquals("115",
                metadata.get(MetadataKeyConstants.CONTENT_CIPHER_V3));
        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        assertEquals("02", // Compressed AES/GCM
                metadata.get(MetadataKeyConstants.ENCRYPTED_DATA_KEY_ALGORITHM_V3));
        assertEquals(Base64.getEncoder().encodeToString(materials.getKeyCommitment()),
                metadata.get(MetadataKeyConstants.KEY_COMMITMENT_V3));

        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-m" SHOULD be present for V3 format objects that use Raw Keyring Material Description.
        String matDesc = metadata.get(MetadataKeyConstants.MAT_DESC_V3);
        assertNotNull(matDesc);
        assertTrue(matDesc.contains("test"));
        assertTrue(matDesc.contains("material-desc"));
        assertTrue(matDesc.contains("custom"));
        assertTrue(matDesc.contains("value"));
    }

    @Test
    public void testEncodeMetaV3WithKMSContext() {
        // Test V3 encoding with kms+context wrapping algorithm
        EncryptedDataKey edk = EncryptedDataKey.builder()
                .encryptedDataKey("encrypted-key-data".getBytes(StandardCharsets.UTF_8))
                .keyProviderId("test-provider")
                .keyProviderInfo("kms+context".getBytes(StandardCharsets.UTF_8))
                .build();

        Map<String, String> encryptionContext = new HashMap<>();
        encryptionContext.put("kms_cmk_id", "test-key-id");
        encryptionContext.put("custom", "value");

        EncryptionMaterials materials = EncryptionMaterials.builder()
                .algorithmSuite(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .encryptedDataKeys(Collections.singletonList(edk))
                .encryptionContext(encryptionContext)
                .build();

        materials.setKeyCommitment("key-commitment-data".getBytes(StandardCharsets.UTF_8));

        byte[] iv = "test-iv-28-bytes-long-1234567890".getBytes(StandardCharsets.UTF_8);

        Map<String, String> metadata = ContentMetadataStrategy.OBJECT_METADATA.encodeMetadata(materials, iv, new HashMap<>());

        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Encryption Context value MUST be used for wrapping algorithm `kms+context` or `12`.
        assertEquals("12", // Compressed kms+context
                metadata.get(MetadataKeyConstants.ENCRYPTED_DATA_KEY_ALGORITHM_V3));

        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-t" SHOULD be present for V3 format objects that use KMS Encryption Context.
        String encCtx = metadata.get(MetadataKeyConstants.ENCRYPTION_CONTEXT_V3);
        assertNotNull(encCtx);
        assertTrue(encCtx.contains("kms_cmk_id"));
        assertTrue(encCtx.contains("test-key-id"));
        assertTrue(encCtx.contains("custom"));
        assertTrue(encCtx.contains("value"));
    }

    @Test
    public void testEncodeMetaV3WithRSAOAEP() {
        // Test V3 encoding with RSA-OAEP-SHA1 wrapping algorithm
        EncryptedDataKey edk = EncryptedDataKey.builder()
                .encryptedDataKey("encrypted-key-data".getBytes(StandardCharsets.UTF_8))
                .keyProviderId("test-provider")
                .keyProviderInfo("RSA-OAEP-SHA1".getBytes(StandardCharsets.UTF_8))
                .build();

        // Raw keyrings store their Material Description as the materials' encryption context
        Map<String, String> materialsDescription = new HashMap<>();
        materialsDescription.put("rsa", "material-desc");

        EncryptionMaterials materials = EncryptionMaterials.builder()
                .algorithmSuite(AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY)
                .encryptedDataKeys(Collections.singletonList(edk))
                .encryptionContext(materialsDescription)
                .build();

        materials.setKeyCommitment("key-commitment-data".getBytes(StandardCharsets.UTF_8));

        byte[] iv = "test-iv-28-bytes-long-1234567890".getBytes(StandardCharsets.UTF_8);

        Map<String, String> metadata = ContentMetadataStrategy.OBJECT_METADATA.encodeMetadata(materials, iv, new HashMap<>());

        //= specification/s3-encryption/data-format/content-metadata.md#v3-only
        //= type=test
        //# The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        assertEquals("22", // Compressed RSA-OAEP-SHA1
                metadata.get(MetadataKeyConstants.ENCRYPTED_DATA_KEY_ALGORITHM_V3));

        //= specification/s3-encryption/data-format/content-metadata.md#content-metadata-mapkeys
        //= type=test
        //# - The mapkey "x-amz-m" SHOULD be present for V3 format objects that use Raw Keyring Material Description.
        String matDesc = metadata.get(MetadataKeyConstants.MAT_DESC_V3);
        assertNotNull(matDesc);
        assertTrue(matDesc.contains("rsa"));
        assertTrue(matDesc.contains("material-desc"));
    }
}
