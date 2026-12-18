import { createSHA256 } from 'hash-wasm';
import {
  decryptAes256Gcm,
  decryptAes256GcmWithExplicitIv,
  encryptAes256Gcm,
  encryptAes256GcmWithExplicitIv,
  generateAes256Key,
  type AesGcmEnvelope,
} from '../../Criptografia/AES256-GCM';
import {
  decapsulateMlKem1024,
  encapsulateMlKem1024,
  ML_KEM_1024_SPECS,
} from '../../Criptografia/ML-KEM-1024';
import { signMlDsa87, verifyMlDsa87 } from '../../Criptografia/ML-DSA-87';
import {
  base64ToBytes,
  bytesToBase64,
  randomBytes,
  zeroize,
} from '../../Criptografia/utils';
import type { StoredFileMetadata } from '../../Aplicacao/Gerenciador/types';

export const CHUNK_THRESHOLD_BYTES = 2 * 1024 * 1024; // > 2 MiB usa cifragem em blocos
export const DEFAULT_CHUNK_SIZE_BYTES = 1024 * 1024; // 1 MiB por bloco

export interface ChunkedFileManifest {
  format: 'COFRE-CHUNKED-PQ-v1';
  fileId: string;
  vaultId: string;
  keyVersion: number;
  chunkSizeBytes: number;
  chunkCount: number;
  originalSizeBytes: number;
  noncePrefixB64: string; // 8 bytes CSPRNG + 4 bytes uint32BE index = 12 bytes IV único por bloco
  encapsulatedKeyB64: string;
  wrappedDek: AesGcmEnvelope;
  sha256Hex: string;
  signatureB64: string;
  createdAt: string;
}

export function deriveChunkIv(noncePrefix: Uint8Array, chunkIndex: number): Uint8Array {
  if (noncePrefix.byteLength !== 8) {
    throw new Error('Prefixo de nonce inválido: esperado 8 bytes.');
  }
  const iv = new Uint8Array(12);
  iv.set(noncePrefix, 0);
  const view = new DataView(iv.buffer);
  view.setUint32(8, chunkIndex >>> 0, false);
  return iv;
}

export function buildChunkAad(
  vaultId: string,
  fileId: string,
  keyVersion: number,
  chunkIndex: number,
  chunkCount: number
): string {
  const isLast = chunkIndex === chunkCount - 1 ? 1 : 0;
  return `COFRE-CHUNK-v1:${vaultId}:${fileId}:v${keyVersion}:${chunkIndex}/${chunkCount}:${isLast}`;
}

export function buildChunkManifestSignatureMessage(manifest: Omit<ChunkedFileManifest, 'signatureB64'>): string {
  return [
    'COFRE-CHUNK-MANIFEST-v1',
    manifest.vaultId,
    manifest.fileId,
    `v${manifest.keyVersion}`,
    String(manifest.chunkSizeBytes),
    String(manifest.chunkCount),
    String(manifest.originalSizeBytes),
    manifest.noncePrefixB64,
    manifest.sha256Hex,
    manifest.encapsulatedKeyB64,
  ].join('|');
}

/**
 * Cifra um arquivo grande (Blob/File) bloco a bloco (1 MiB) sem carregar todo o arquivo na RAM,
 * usando SHA-256 incremental, IVs únicos (prefixo CSPRNG + contador), AAD por bloco e ML-KEM-1024 + ML-DSA-87.
 */
export async function sealBlobChunkedPqc(params: {
  fileId: string;
  vaultId: string;
  name: string;
  mimeType: string;
  category: StoredFileMetadata['category'];
  tags: string[];
  blob: Blob;
  keyVersion: number;
  kemPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  chunkSizeBytes?: number;
  onChunkEncrypted: (index: number, chunkCount: number, encryptedChunkBytes: Uint8Array) => Promise<void>;
  onProgress?: (index: number, chunkCount: number) => void;
}): Promise<{
  manifest: ChunkedFileManifest;
  metadata: StoredFileMetadata;
}> {
  const chunkSizeBytes = params.chunkSizeBytes ?? DEFAULT_CHUNK_SIZE_BYTES;
  const originalSizeBytes = params.blob.size;
  const chunkCount = Math.max(1, Math.ceil(originalSizeBytes / chunkSizeBytes));
  const noncePrefix = randomBytes(8);
  const dek = generateAes256Key();
  const hasher = await createSHA256();
  hasher.init();

  try {
    for (let index = 0; index < chunkCount; index++) {
      const start = index * chunkSizeBytes;
      const end = Math.min(originalSizeBytes, start + chunkSizeBytes);
      const plainChunk = new Uint8Array(await params.blob.slice(start, end).arrayBuffer());
      hasher.update(plainChunk);

      const iv = deriveChunkIv(noncePrefix, index);
      const aad = buildChunkAad(params.vaultId, params.fileId, params.keyVersion, index, chunkCount);
      const encChunk = await encryptAes256GcmWithExplicitIv(plainChunk, dek, iv, aad);

      zeroize(plainChunk);
      zeroize(iv);

      await params.onChunkEncrypted(index, chunkCount, encChunk);
      params.onProgress?.(index + 1, chunkCount);
    }

    const sha256Hex = hasher.digest('hex');
    const { cipherTextB64: encapsulatedKeyB64, sharedSecret } = encapsulateMlKem1024(
      params.kemPublicKey
    );
    const wrappedDek = await encryptAes256Gcm(
      dek,
      sharedSecret,
      `COFRE-CHUNK-DEK:${params.fileId}:v${params.keyVersion}`
    );
    zeroize(sharedSecret);

    const createdAt = new Date().toISOString();
    const unsignedManifest: Omit<ChunkedFileManifest, 'signatureB64'> = {
      format: 'COFRE-CHUNKED-PQ-v1',
      fileId: params.fileId,
      vaultId: params.vaultId,
      keyVersion: params.keyVersion,
      chunkSizeBytes,
      chunkCount,
      originalSizeBytes,
      noncePrefixB64: bytesToBase64(noncePrefix),
      encapsulatedKeyB64,
      wrappedDek,
      sha256Hex,
      createdAt,
    };

    const signatureB64 = signMlDsa87(
      buildChunkManifestSignatureMessage(unsignedManifest),
      params.dsaSecretKey
    );

    const manifest: ChunkedFileManifest = {
      ...unsignedManifest,
      signatureB64,
    };

    const metadata: StoredFileMetadata = {
      id: params.fileId,
      name: params.name,
      mimeType: params.mimeType || 'application/octet-stream',
      sizeBytes: originalSizeBytes,
      category: params.category,
      sha256Hex,
      createdAt,
      updatedAt: createdAt,
      keyVersion: params.keyVersion,
      kemCiphertextBytes: ML_KEM_1024_SPECS.cipherTextBytes,
      signatureValidHint: true,
      tags: params.tags,
      chunked: true,
      chunkCount,
      chunkSizeBytes,
    };

    return { manifest, metadata };
  } finally {
    zeroize(dek);
    zeroize(noncePrefix);
  }
}

/**
 * Decifra e autentica bloco a bloco um arquivo grande verificando assinatura ML-DSA-87,
 * AAD posicional (anti-reordenação/truncamento) e SHA-256 incremental.
 */
export async function openBlobChunkedPqc(params: {
  manifest: ChunkedFileManifest;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  fetchEncryptedChunk: (index: number) => Promise<Uint8Array>;
  onProgress?: (index: number, chunkCount: number) => void;
}): Promise<{
  plaintextChunks: Uint8Array[];
  sha256Hex: string;
  integrityValid: boolean;
  signatureValid: boolean;
}> {
  const { manifest } = params;
  const { signatureB64, ...unsigned } = manifest;
  const signatureValid = verifyMlDsa87(
    signatureB64,
    buildChunkManifestSignatureMessage(unsigned),
    params.dsaPublicKey
  );
  if (!signatureValid) {
    throw new Error('Assinatura ML-DSA-87 do manifesto de blocos inválida.');
  }

  const sharedSecret = decapsulateMlKem1024(manifest.encapsulatedKeyB64, params.kemSecretKey);
  const dek = await decryptAes256Gcm(manifest.wrappedDek, sharedSecret);
  zeroize(sharedSecret);

  const noncePrefix = base64ToBytes(manifest.noncePrefixB64);
  const hasher = await createSHA256();
  hasher.init();
  const plaintextChunks: Uint8Array[] = [];

  try {
    for (let index = 0; index < manifest.chunkCount; index++) {
      const encChunk = await params.fetchEncryptedChunk(index);
      const iv = deriveChunkIv(noncePrefix, index);
      const aad = buildChunkAad(
        manifest.vaultId,
        manifest.fileId,
        manifest.keyVersion,
        index,
        manifest.chunkCount
      );
      const plainChunk = await decryptAes256GcmWithExplicitIv(encChunk, dek, iv, aad);
      zeroize(iv);
      hasher.update(plainChunk);
      plaintextChunks.push(plainChunk);
      params.onProgress?.(index + 1, manifest.chunkCount);
    }

    const actualSha256 = hasher.digest('hex');
    return {
      plaintextChunks,
      sha256Hex: actualSha256,
      integrityValid: actualSha256 === manifest.sha256Hex,
      signatureValid,
    };
  } finally {
    zeroize(dek);
    zeroize(noncePrefix);
  }
}
