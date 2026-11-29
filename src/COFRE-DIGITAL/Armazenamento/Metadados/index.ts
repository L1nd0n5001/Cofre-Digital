import {
  decryptJsonAes256Gcm,
  encryptJsonAes256Gcm,
  type AesGcmEnvelope,
} from '../../Criptografia/AES256-GCM';
import type {
  EncryptedMetadataCatalog,
  StoredFileMetadata,
} from '../../Aplicacao/Gerenciador/types';

export function createEmptyMetadataCatalog(): EncryptedMetadataCatalog {
  return {
    version: 1,
    updatedAt: new Date().toISOString(),
    files: [],
  };
}

export async function sealMetadataCatalog(
  catalog: EncryptedMetadataCatalog,
  vaultWrappingKey: Uint8Array,
  vaultId: string
): Promise<AesGcmEnvelope> {
  const nextCatalog: EncryptedMetadataCatalog = {
    ...catalog,
    updatedAt: new Date().toISOString(),
  };
  return encryptJsonAes256Gcm(
    nextCatalog,
    vaultWrappingKey,
    `COFRE-METADATA:${vaultId}`
  );
}

export async function unsealMetadataCatalog(
  envelope: AesGcmEnvelope,
  vaultWrappingKey: Uint8Array
): Promise<EncryptedMetadataCatalog> {
  return decryptJsonAes256Gcm<EncryptedMetadataCatalog>(envelope, vaultWrappingKey);
}

export function inferFileCategory(
  fileName: string,
  mimeType: string
): StoredFileMetadata['category'] {
  const lower = fileName.toLowerCase();
  if (mimeType.startsWith('image/') || mimeType.startsWith('audio/') || mimeType.startsWith('video/')) {
    return 'midia';
  }
  if (lower.endsWith('.key') || lower.endsWith('.pem') || lower.endsWith('.env') || lower.includes('credencial')) {
    return 'credencial';
  }
  if (lower.endsWith('.md') || lower.endsWith('.txt') || mimeType === 'text/plain') {
    return 'nota';
  }
  if (
    mimeType.includes('pdf') ||
    mimeType.includes('document') ||
    lower.endsWith('.pdf') ||
    lower.endsWith('.docx') ||
    lower.endsWith('.json') ||
    lower.endsWith('.csv')
  ) {
    return 'documento';
  }
  return 'outro';
}
