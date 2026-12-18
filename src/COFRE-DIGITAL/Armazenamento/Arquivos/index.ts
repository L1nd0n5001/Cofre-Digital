import {
  decryptAes256Gcm,
  encryptAes256Gcm,
  generateAes256Key,
} from '../../Criptografia/AES256-GCM';
import {
  decapsulateMlKem1024,
  encapsulateMlKem1024,
  ML_KEM_1024_SPECS,
} from '../../Criptografia/ML-KEM-1024';
import { signMlDsa87, verifyMlDsa87 } from '../../Criptografia/ML-DSA-87';
import {
  padPlaintextBlock4K,
  peelReactiveOnionLayers,
  unpadPlaintextBlock4K,
} from '../../Criptografia/QuantumShield';
import { sha256Hex, zeroize } from '../../Criptografia/utils';
import type {
  EncryptedFilePayload,
  StoredFileMetadata,
} from '../../Aplicacao/Gerenciador/types';

export interface SealFileInput {
  fileId: string;
  vaultId: string;
  name: string;
  mimeType: string;
  category: StoredFileMetadata['category'];
  tags: string[];
  plaintext: Uint8Array;
  keyVersion: number;
  kemPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
}

export interface DecryptedFileResult {
  plaintext: Uint8Array;
  sha256Hex: string;
  integrityValid: boolean;
  signatureValid: boolean;
  peeledReactiveLayers: number;
}

function buildFileSignatureMessage(
  fileId: string,
  sha256HexVal: string,
  ivB64: string,
  encapsulatedKeyB64: string
): string {
  return `COFRE-FILE-v1|${fileId}|${sha256HexVal}|${ivB64}|${encapsulatedKeyB64}`;
}

/**
 * Pipeline híbrido pós-quântico de cifragem de arquivo:
 * 1) Calcula SHA-256 do conteúdo original
 * 2) Gera uma DEK efêmera de 256 bits e cifra o conteúdo com AES-256-GCM
 * 3) Encapsula um segredo compartilhado via ML-KEM-1024 e protege a DEK com ele
 * 4) Assina o envelope cifrado com ML-DSA-87
 */
export async function sealFileHybridPqc(input: SealFileInput): Promise<{
  payload: EncryptedFilePayload;
  metadata: StoredFileMetadata;
}> {
  const now = new Date().toISOString();
  const contentSha256 = await sha256Hex(input.plaintext);
  const paddedPlaintext = padPlaintextBlock4K(input.plaintext);
  const dek = generateAes256Key();

  const ciphertextEnvelope = await encryptAes256Gcm(
    paddedPlaintext,
    dek,
    `COFRE-FILE:${input.vaultId}:${input.fileId}:v${input.keyVersion}`
  );
  zeroize(paddedPlaintext);

  const { cipherTextB64: encapsulatedKeyB64, sharedSecret } = encapsulateMlKem1024(
    input.kemPublicKey
  );

  const wrappedDek = await encryptAes256Gcm(
    dek,
    sharedSecret,
    `COFRE-DEK:${input.fileId}:v${input.keyVersion}`
  );

  // Zeroiza chaves efêmeras imediatamente
  zeroize(dek);
  zeroize(sharedSecret);

  const sigMsg = buildFileSignatureMessage(
    input.fileId,
    contentSha256,
    ciphertextEnvelope.ivB64,
    encapsulatedKeyB64
  );
  const signatureB64 = signMlDsa87(sigMsg, input.dsaSecretKey);

  const payload: EncryptedFilePayload = {
    fileId: input.fileId,
    vaultId: input.vaultId,
    keyVersion: input.keyVersion,
    encapsulatedKeyB64,
    wrappedDek,
    ciphertextEnvelope,
    onionLayers: [],
    paddedFormat: 'COFRE-PAD-4K-v1',
    signatureB64,
    sha256Hex: contentSha256,
    createdAt: now,
  };

  const metadata: StoredFileMetadata = {
    id: input.fileId,
    name: input.name,
    mimeType: input.mimeType || 'application/octet-stream',
    sizeBytes: input.plaintext.byteLength,
    category: input.category,
    sha256Hex: contentSha256,
    createdAt: now,
    updatedAt: now,
    keyVersion: input.keyVersion,
    kemCiphertextBytes: ML_KEM_1024_SPECS.cipherTextBytes,
    signatureValidHint: true,
    tags: input.tags,
  };

  return { payload, metadata };
}

/**
 * Decifra um arquivo protegido por ML-KEM-1024 + AES-256-GCM (descascando camadas reativas se houver)
 * e valida assinatura ML-DSA-87 + SHA-256.
 */
export async function openFileHybridPqc(
  payload: EncryptedFilePayload,
  kemSecretKey: Uint8Array,
  dsaPublicKey: Uint8Array
): Promise<DecryptedFileResult> {
  const peeledReactiveLayers = payload.onionLayers?.length ?? 0;
  const innerCipherEnvelope = await peelReactiveOnionLayers(
    payload.ciphertextEnvelope,
    payload.onionLayers,
    kemSecretKey
  );

  const sigMsg = buildFileSignatureMessage(
    payload.fileId,
    payload.sha256Hex,
    innerCipherEnvelope.ivB64,
    payload.encapsulatedKeyB64
  );
  const signatureValid = verifyMlDsa87(payload.signatureB64, sigMsg, dsaPublicKey);

  const sharedSecret = decapsulateMlKem1024(payload.encapsulatedKeyB64, kemSecretKey);
  const dek = await decryptAes256Gcm(payload.wrappedDek, sharedSecret);
  const rawDecrypted = await decryptAes256Gcm(innerCipherEnvelope, dek);

  zeroize(sharedSecret);
  zeroize(dek);

  const plaintext =
    payload.paddedFormat === 'COFRE-PAD-4K-v1'
      ? unpadPlaintextBlock4K(rawDecrypted)
      : rawDecrypted;
  if (payload.paddedFormat === 'COFRE-PAD-4K-v1') {
    zeroize(rawDecrypted);
  }

  const actualSha256 = await sha256Hex(plaintext);
  const integrityValid = actualSha256 === payload.sha256Hex;

  return {
    plaintext,
    sha256Hex: actualSha256,
    integrityValid,
    signatureValid,
    peeledReactiveLayers,
  };
}

/**
 * Re-encapsula a DEK de um arquivo existente para uma nova chave ML-KEM-1024 durante rotação de chaves.
 */
export async function rewrapFileDekForRotation(
  payload: EncryptedFilePayload,
  oldKemSecretKey: Uint8Array,
  newKemPublicKey: Uint8Array,
  newDsaSecretKey: Uint8Array,
  newKeyVersion: number
): Promise<EncryptedFilePayload> {
  const innerCipherEnvelope = await peelReactiveOnionLayers(
    payload.ciphertextEnvelope,
    payload.onionLayers,
    oldKemSecretKey
  );

  const oldShared = decapsulateMlKem1024(payload.encapsulatedKeyB64, oldKemSecretKey);
  const dek = await decryptAes256Gcm(payload.wrappedDek, oldShared);
  zeroize(oldShared);

  const { cipherTextB64: encapsulatedKeyB64, sharedSecret: newShared } =
    encapsulateMlKem1024(newKemPublicKey);
  const wrappedDek = await encryptAes256Gcm(
    dek,
    newShared,
    `COFRE-DEK:${payload.fileId}:v${newKeyVersion}`
  );
  zeroize(dek);
  zeroize(newShared);

  const sigMsg = buildFileSignatureMessage(
    payload.fileId,
    payload.sha256Hex,
    innerCipherEnvelope.ivB64,
    encapsulatedKeyB64
  );
  const signatureB64 = signMlDsa87(sigMsg, newDsaSecretKey);

  return {
    ...payload,
    keyVersion: newKeyVersion,
    encapsulatedKeyB64,
    wrappedDek,
    ciphertextEnvelope: innerCipherEnvelope,
    onionLayers: [],
    signatureB64,
  };
}
