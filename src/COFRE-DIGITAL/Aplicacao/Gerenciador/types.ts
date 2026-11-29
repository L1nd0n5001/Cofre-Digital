import type { AesGcmEnvelope } from '../../Criptografia/AES256-GCM';
import type { Argon2idParams } from '../../Criptografia/Argon2id';

export type VaultTab =
  | 'arquivos'
  | 'chaves'
  | 'criptografia'
  | 'backup'
  | 'auditoria'
  | 'arquitetura';

export interface VaultPublicSummary {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  fileCount: number;
  snapshotCount: number;
  kdfParams: Argon2idParams;
  kemPublicKeyFingerprint: string;
  dsaPublicKeyFingerprint: string;
  keyVersion: number;
}

export interface PlainKeyring {
  vaultId: string;
  keyVersion: number;
  createdAt: string;
  rotatedAt: string;
  kemPublicKeyB64: string;
  kemSecretKeyB64: string;
  dsaPublicKeyB64: string;
  dsaSecretKeyB64: string;
}

export interface EncryptedVaultEnvelope {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  keyVersion: number;
  kdfParams: Argon2idParams;
  saltHex: string;
  authVerifierHash: string;
  /** Chave mestra do chaveiro (32 bytes) cifrada com a KEK derivada da senha via Argon2id */
  passwordWrappedVaultKey: AesGcmEnvelope;
  /** Chaveiro ML-KEM-1024 + ML-DSA-87 cifrado com a vaultWrappingKey */
  encryptedKeyring: AesGcmEnvelope;
  kemPublicKeyB64: string;
  dsaPublicKeyB64: string;
  kemPublicKeyFingerprint: string;
  dsaPublicKeyFingerprint: string;
  encryptedMetadata: AesGcmEnvelope;
  auditLog: AuditEntry[];
  snapshots: BackupSnapshotMeta[];
}

export interface StoredFileMetadata {
  id: string;
  name: string;
  mimeType: string;
  sizeBytes: number;
  category: 'documento' | 'nota' | 'credencial' | 'midia' | 'outro';
  sha256Hex: string;
  createdAt: string;
  updatedAt: string;
  keyVersion: number;
  kemCiphertextBytes: number;
  signatureValidHint: boolean;
  tags: string[];
}

export interface EncryptedMetadataCatalog {
  version: number;
  updatedAt: string;
  files: StoredFileMetadata[];
}

export interface EncryptedFilePayload {
  fileId: string;
  vaultId: string;
  keyVersion: number;
  /** Chave DEK (32 bytes) encapsulada com ML-KEM-1024 */
  encapsulatedKeyB64: string;
  /** Chave DEK cifrada com segredo compartilhado do ML-KEM-1024 via HKDF/XOR-stream ou AES-GCM */
  wrappedDek: AesGcmEnvelope;
  /** Conteúdo do arquivo cifrado com a DEK usando AES-256-GCM */
  ciphertextEnvelope: AesGcmEnvelope;
  /** Assinatura ML-DSA-87 sobre (fileId + sha256Hex + ivB64 + encapsulatedKeyB64) */
  signatureB64: string;
  sha256Hex: string;
  createdAt: string;
}

export interface AuditEntry {
  id: string;
  seq: number;
  timestamp: string;
  action:
    | 'COFRE_CRIADO'
    | 'SESSAO_DESBLOQUEADA'
    | 'TENTATIVA_SENHA_INVALIDA'
    | 'ARQUIVO_CIFRADO'
    | 'ARQUIVO_DECIFRADO'
    | 'ARQUIVO_REMOVIDO'
    | 'CHAVES_ROTACIONADAS'
    | 'RECUPERACAO_GERADA'
    | 'COFRE_RECUPERADO'
    | 'BACKUP_EXPORTADO'
    | 'BACKUP_RESTAURADO'
    | 'SESSAO_BLOQUEADA';
  actor: string;
  details: string;
  prevHash: string;
  entryHash: string;
  signatureB64: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  checkedEntries: number;
  brokenLinks: number[];
  invalidSignatures: number[];
  unsignedSystemEvents: number;
}

export interface BackupSnapshotMeta {
  id: string;
  label: string;
  createdAt: string;
  fileCount: number;
  sizeBytes: number;
  bundleSha256: string;
}

export interface PortableBackupBundle {
  format: 'COFRE-DIGITAL-BACKUP-v1';
  exportedAt: string;
  vaultEnvelope: Omit<EncryptedVaultEnvelope, 'snapshots'>;
  files: EncryptedFilePayload[];
  bundleSha256: string;
  bundleSignatureB64: string;
}

export interface UnlockedVaultSession {
  vaultId: string;
  vaultName: string;
  sessionToken: string;
  vaultWrappingKey: Uint8Array;
  keyring: PlainKeyring;
  kemPublicKey: Uint8Array;
  kemSecretKey: Uint8Array;
  dsaPublicKey: Uint8Array;
  dsaSecretKey: Uint8Array;
  kemFingerprint: string;
  dsaFingerprint: string;
  metadata: EncryptedMetadataCatalog;
  envelope: EncryptedVaultEnvelope;
}
