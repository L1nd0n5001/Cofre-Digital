import type { AesGcmEnvelope } from '../../Criptografia/AES256-GCM';
import type { Argon2idParams } from '../../Criptografia/Argon2id';
import type { FolderPqcContainer } from '../../Criptografia/QuantumShield';

export interface HostInstallationStorageInfo {
  inspectedAt: string;
  installPath: string;
  vaultRelativeDir?: string;
  mountPoint: string;
  filesystemType: string;
  mediaKind: string;
  deviceModel: string;
  devicePath: string;
  totalBytes: number;
  freeBytes: number;
  availableBytes: number;
  systemUsedBytes: number;
  vaultDataTotalBytes: number;
  currentVaultBytes: number;
  encryptedFilesBytes: number;
  encryptedSnapshotsBytes: number;
  encryptedFileCount: number;
  folderEncryptionMode: string;
}

export interface AuditChainTip {
  seq: number;
  entryHash: string;
}

export type VaultTab =
  | 'arquivos'
  | 'antimalware'
  | 'chaves'
  | 'criptografia'
  | 'zerotrace'
  | 'backup'
  | 'auditoria'
  | 'arquitetura';

export interface VaultLockTimerInfo {
  isLocked: boolean;
  lockedAt: string | null;
  inactivityHoursLimit: number; // 24h padrão quando bloqueado (0 = desativado)
  maxFailedAttempts: number; // 3 tentativas padrão
  failedAttempts: number;
  autoDestroyOnMaxAttempts: boolean;
  autoDestroyOnIntrusion: boolean;
  expiresAt: string | null;
  remainingMs: number | null;
}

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
  diskUsedBytes?: number;
  lockTimer?: VaultLockTimerInfo;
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

export interface ReactiveOnionLayer {
  layerIndex: number;
  algorithm: 'ML-KEM-1024+AES-256-GCM';
  encapsulatedKeyB64: string;
  wrappedLayerKey: AesGcmEnvelope;
  ivB64: string;
  aadText?: string;
  addedAt: string;
  triggerReason: string;
}

export interface VaultDefensePolicy {
  autoDestroyOnMaxAttempts: boolean;
  maxFailedAttempts: number; // padrão: 3
  failedAttempts: number;
  inactivityDaysLimit: number; // compatibilidade (0 quando controlado por horas)
  lockedInactivityHoursLimit?: number; // padrão: 24 horas quando bloqueado (0 = desativado)
  lockedAt?: string | null;
  autoDestroyOnIntrusion?: boolean; // padrão: true (apaga imediatamente ao tentar invadir/quebrar)
  lastSuccessfulUnlockAt: string;
  reactiveLayeringEnabled: boolean; // +2 camadas PQC a cada tentativa de violação
  reactiveLayersAdded: number;
  maxReactiveLayers: number;
  wipeWholeVaultOnTrigger: boolean;
}

export interface EncryptedVaultEnvelope {
  id: string;
  name: string;
  createdAt: string;
  updatedAt: string;
  keyVersion: number;
  kdfParams: Argon2idParams;
  saltHex: string;
  authPublicKeyB64?: string;
  authVerifierHash?: string;
  revision?: number;
  /** Chave mestra do chaveiro (32 bytes) cifrada com a KEK derivada da senha via Argon2id */
  passwordWrappedVaultKey: AesGcmEnvelope;
  /** Chaveiro ML-KEM-1024 + ML-DSA-87 cifrado com a vaultWrappingKey */
  encryptedKeyring: AesGcmEnvelope;
  kemPublicKeyB64: string;
  dsaPublicKeyB64: string;
  kemPublicKeyFingerprint: string;
  dsaPublicKeyFingerprint: string;
  encryptedMetadata: AesGcmEnvelope;
  metadataOnionLayers?: ReactiveOnionLayer[];
  defensePolicy?: VaultDefensePolicy;
  duressConfigured?: boolean;
  encryptedDirId?: string;
  auditChainTip?: AuditChainTip;
  sealedAuditEntries?: FolderPqcContainer[];
  sealedSnapshots?: FolderPqcContainer[];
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
  chunked?: boolean;
  chunkCount?: number;
  chunkSizeBytes?: number;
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
  /** Chave DEK cifrada com segredo compartilhado do ML-KEM-1024 */
  wrappedDek: AesGcmEnvelope;
  /** Conteúdo do arquivo cifrado com a DEK usando AES-256-GCM */
  ciphertextEnvelope: AesGcmEnvelope;
  /** Camadas reativas ML-KEM-1024 + AES-256-GCM adicionadas após tentativas de violação */
  onionLayers?: ReactiveOnionLayer[];
  /** Preenchimento em blocos de 4 KiB contra análise de tamanho */
  paddedFormat?: 'COFRE-PAD-4K-v1';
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
    | 'DEFESA_HIDRA_ATIVADA'
    | 'POLITICA_DEFESA_ATUALIZADA'
    | 'SENHA_COACAO_CONFIGURADA'
    | 'ARQUIVO_CIFRADO'
    | 'ARQUIVO_DECIFRADO'
    | 'ARQUIVO_REMOVIDO'
    | 'CHAVES_ROTACIONADAS'
    | 'RECUPERACAO_GERADA'
    | 'COFRE_RECUPERADO'
    | 'BACKUP_EXPORTADO'
    | 'BACKUP_RESTAURADO'
    | 'SESSAO_BLOQUEADA'
    | 'AMEACA_MALWARE_BLOQUEADA'
    | 'VARREDURA_SEGURANCA'
    | 'ALERTA_EXFILTRACAO';
  actor: string;
  details: string;
  prevHash: string;
  entryHash: string;
  signatureB64: string;
}

export interface SecurityAlertRecord {
  id: string;
  timestamp: string;
  category: 'MALWARE_UPLOAD' | 'RANSOMWARE_CANARY' | 'CORRUPCAO_DISCO' | 'ARQUIVO_ESTRANHO' | 'EXFILTRACAO' | 'RUNTIME_HOOK';
  severity: 'ALTO' | 'CRITICO';
  summary: string;
  ruleIds: string[];
}

export interface VaultSecurityStatus {
  vaultId: string;
  shieldActive: boolean;
  canaryIntact: boolean;
  canaryFileName: string | null;
  manifestIntegrityOk: boolean;
  trackedFilesCount: number;
  rogueFilesFound: string[];
  corruptedFiles: string[];
  exfiltrationGuardActive: boolean;
  cspAndHeadersActive: boolean;
  blockedThreatsCount: number;
  lastScanAt: string;
  recentAlerts: SecurityAlertRecord[];
  rateLimitBlockedCount?: number;
  activeLockouts?: number;
  replayAttemptsBlocked?: number;
  validationRejections?: number;
  httpsEnforced?: boolean;
}

export interface VaultSecurityScanCheck {
  id: string;
  label: string;
  passed: boolean;
  detail: string;
}

export interface VaultSecurityScanReport {
  scannedAt: string;
  overallStatus: 'INTEGRO' | 'ALERTA_AMEACA';
  checks: VaultSecurityScanCheck[];
  status: VaultSecurityStatus;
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
