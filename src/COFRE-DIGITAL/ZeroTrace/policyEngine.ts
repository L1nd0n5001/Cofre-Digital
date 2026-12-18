import type {
  DetectedStorageDevice,
  ResidualExposureAssessment,
  SanitizationOperationSupport,
} from './types';

/**
 * Política de conformidade NIST SP 800-88 Rev. 2 para mídias NAND/SSD/NVMe.
 * Regra central: sobrescrita repetida NÃO garante sanitização em SSDs devido a
 * wear-leveling, over-provisioning, blocos remapeados e áreas inacessíveis ao SO.
 */
export function evaluateSsdOverwritePolicy(mediaKind: DetectedStorageDevice['mediaKind']): {
  allowedAsSanitizationProof: boolean;
  advisory: string;
} {
  if (mediaKind === 'HDD') {
    return {
      allowedAsSanitizationProof: false,
      advisory:
        'Em HDDs magnéticos, recomenda-se Purge por ATA Sanitize/Secure Erase ou Cryptographic Erase; setores remapeados ainda podem reter blocos antigos fora do LBA visível.',
    };
  }
  return {
    allowedAsSanitizationProof: false,
    advisory:
      'Sobrescrita repetida (Clear lógico) NÃO garante sanitização em SSD/NVMe: controladoras FTL mantêm blocos remapeados, área de over-provisioning e cache SLC fora do endereçamento do sistema operacional. Exige Cryptographic Erase ou comando de firmware NVMe/ATA Sanitize.',
  };
}

export function buildResidualExposureAssessment(params: {
  snapshotCount: number;
  includeSnapshotsPurged?: boolean;
  scope: 'ARQUIVO_INDIVIDUAL' | 'CHAVES_COFRE' | 'UNIDADE_FISICA';
}): ResidualExposureAssessment {
  const snapshotsRemaining = params.includeSnapshotsPurged ? 0 : params.snapshotCount;

  const externalBackupsWarning =
    snapshotsRemaining > 0
      ? `Existem ${snapshotsRemaining} snapshot(s) no servidor que ainda podem conter envelopes cifrados anteriores; sem as chaves destruídas ficam ilegíveis, mas recomenda-se expurgar snapshots obsoletos.`
      : 'Nenhum snapshot ativo restante no servidor; pacotes .cofre.json exportados externamente para outros dispositivos não podem ser alcançados ou comprovados por este host.';

  const shamirSharesWarning =
    params.scope === 'CHAVES_COFRE'
      ? 'Fragmentos Shamir GF(256) impressos ou salvos offline tornam-se inúteis após a destruição irreversível do chaveiro e dos envelopes no servidor, porém cabe ao administrador descartar cópias físicas.'
      : 'Fragmentos Shamir protegem a chave mestra do cofre; a exclusão individual da DEK do arquivo não pode ser revertida mesmo com os fragmentos de recuperação.';

  return {
    remappedAndOverprovisionedBlocks:
      'Blocos remapeados (bad blocks), over-provisioning e áreas HPA/DCO são inacessíveis ao sistema operacional; a proteção depende da destruição criptográfica da chave AES-256-GCM/ML-KEM-1024 ou de comando de firmware NVMe/ATA Sanitize verificado.',
    backupsAndSnapshotsCount: snapshotsRemaining,
    externalBackupsWarning,
    shamirSharesWarning,
    ssdOverwriteRejected: true,
  };
}

export function canExecuteDeviceSanitization(
  device: DetectedStorageDevice,
  operation: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE',
  isPrivilegedAdmin: boolean
): {
  allowed: boolean;
  blockingReasons: string[];
} {
  const reasons: string[] = [];

  if (device.isSystemRoot) {
    reasons.push('Operação bloqueada: unidade contém montagem ativa do sistema operacional.');
  } else if (device.isMounted) {
    reasons.push(
      `Operação bloqueada: unidade montada (${device.mountPoints.join(', ')}). Desmonte antes de sanitizar.`
    );
  }

  if (!isPrivilegedAdmin) {
    reasons.push('Autorização administrativa (root/CAP_SYS_ADMIN) exigida pelo kernel para comandos NVMe/ATA.');
  }

  const cap = device.capabilities.find((c) => c.operation === operation);
  if (!cap) {
    reasons.push(`Operação ${operation} não anunciada pelo dispositivo.`);
  } else if (cap.supportStatus !== ('SUPORTADO' satisfies SanitizationOperationSupport)) {
    reasons.push(cap.reason);
  }

  return {
    allowed: reasons.length === 0,
    blockingReasons: reasons,
  };
}
