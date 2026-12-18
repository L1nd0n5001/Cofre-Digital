export type NistSanitizationMethod = 'Clear' | 'Purge' | 'Destroy';

export type SanitizationScope =
  | 'ARQUIVO_INDIVIDUAL'
  | 'CHAVES_COFRE'
  | 'UNIDADE_FISICA';

export type SanitizationOutcomeStatus =
  | 'COMPROVADO_CRIPTOGRAFICAMENTE'
  | 'CONCLUIDO_COM_RESSALVAS'
  | 'NAO_COMPROVADO'
  | 'BLOQUEADO_SEGURANCA';

export type SanitizationOperationSupport =
  | 'SUPORTADO'
  | 'REQUER_PRIVILEGIO_ADMIN'
  | 'BLOQUEADO_UNIDADE_MONTADA'
  | 'NAO_SUPORTADO_HARDWARE'
  | 'FERRAMENTA_AUSENTE';

export interface DeviceSanitizationCapability {
  operation: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE';
  label: string;
  nistCategory: NistSanitizationMethod;
  supportStatus: SanitizationOperationSupport;
  reason: string;
}

export interface DetectedStorageDevice {
  id: string;
  devicePath: string;
  model: string;
  transport: 'NVMe' | 'SATA/ATA' | 'USB' | 'VirtIO/Virtual' | 'Desconhecido';
  mediaKind: 'SSD/NVMe' | 'SSD/SATA' | 'HDD' | 'Virtual/Contêiner';
  sizeBytes: number;
  rotational: boolean;
  isMounted: boolean;
  mountPoints: string[];
  isSystemRoot: boolean;
  remappedBlocksRisk: string;
  capabilities: DeviceSanitizationCapability[];
  canProveSanitization: boolean;
  nonProvableReasons: string[];
}

export interface DeviceInspectionResponse {
  inspectedAt: string;
  platform: string;
  isPrivilegedAdmin: boolean;
  processUid: number | null;
  tools: {
    nvmeCliAvailable: boolean;
    hdparmAvailable: boolean;
    lsblkAvailable: boolean;
  };
  devices: DetectedStorageDevice[];
}

export interface ResidualExposureAssessment {
  remappedAndOverprovisionedBlocks: string;
  backupsAndSnapshotsCount: number;
  externalBackupsWarning: string;
  shamirSharesWarning: string;
  ssdOverwriteRejected: boolean;
}

export interface ZeroTraceJournalEntry {
  journalId: string;
  vaultId: string;
  scope: SanitizationScope;
  targetId: string;
  targetLabel: string;
  state: 'PENDING' | 'KEYS_DESTROYED' | 'STORAGE_PURGED' | 'COMMITTED' | 'RECOVERED';
  startedAt: string;
  updatedAt: string;
  includeSnapshots?: boolean;
}

export interface SanitizationReport {
  reportId: string;
  standard: 'NIST SP 800-88 Rev. 2';
  nistMethod: NistSanitizationMethod;
  scope: SanitizationScope;
  outcomeStatus: SanitizationOutcomeStatus;
  proven: boolean;
  vaultId: string;
  vaultName: string;
  targetIdentifier: string;
  targetDescription: string;
  executedAt: string;
  adminAuthorizationVerified: boolean;
  explicitConfirmationVerified: boolean;
  stepsExecuted: string[];
  unverifiedOrBlockedFactors: string[];
  residualExposure: ResidualExposureAssessment;
  journalId: string;
  reportSha256: string;
  signatureB64: string; // ML-DSA-87 quando chave disponível, ou 'VAULT_KEYS_DESTROYED' após destruição total
}

export interface ZeroTraceTestResult {
  id: string;
  name: string;
  passed: boolean;
  durationMs: number;
  details: string;
}
