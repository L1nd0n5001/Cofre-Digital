import { signMlDsa87, verifyMlDsa87 } from '../Criptografia/ML-DSA-87';
import { base64ToBytes, sha256Hex } from '../Criptografia/utils';
import type {
  EncryptedFilePayload,
  EncryptedVaultEnvelope,
  PortableBackupBundle,
} from '../Aplicacao/Gerenciador/types';

function canonicalBackupDigestInput(
  vaultEnvelope: Omit<EncryptedVaultEnvelope, 'snapshots'>,
  files: EncryptedFilePayload[],
  exportedAt: string
): string {
  return JSON.stringify({
    format: 'COFRE-DIGITAL-BACKUP-v1',
    exportedAt,
    vaultEnvelope,
    files,
  });
}

export async function createPortableBackupBundle(
  envelope: EncryptedVaultEnvelope,
  files: EncryptedFilePayload[],
  dsaSecretKey: Uint8Array
): Promise<PortableBackupBundle> {
  const exportedAt = new Date().toISOString();
  const { snapshots: _ignored, ...vaultWithoutSnapshots } = envelope;
  const canonical = canonicalBackupDigestInput(vaultWithoutSnapshots, files, exportedAt);
  const bundleSha256 = await sha256Hex(canonical);
  const bundleSignatureB64 = signMlDsa87(bundleSha256, dsaSecretKey);

  return {
    format: 'COFRE-DIGITAL-BACKUP-v1',
    exportedAt,
    vaultEnvelope: vaultWithoutSnapshots,
    files,
    bundleSha256,
    bundleSignatureB64,
  };
}

export async function verifyPortableBackupBundle(
  rawJsonText: string
): Promise<{
  bundle: PortableBackupBundle;
  hashValid: boolean;
  signatureValid: boolean;
}> {
  const parsed = JSON.parse(rawJsonText) as PortableBackupBundle;
  if (parsed?.format !== 'COFRE-DIGITAL-BACKUP-v1' || !parsed.vaultEnvelope || !Array.isArray(parsed.files)) {
    throw new Error('Arquivo de backup .cofre inválido ou incompatível.');
  }

  const canonical = canonicalBackupDigestInput(
    parsed.vaultEnvelope,
    parsed.files,
    parsed.exportedAt
  );
  const recomputedSha = await sha256Hex(canonical);
  const hashValid = recomputedSha === parsed.bundleSha256;

  const dsaPub = base64ToBytes(parsed.vaultEnvelope.dsaPublicKeyB64);
  const signatureValid = verifyMlDsa87(parsed.bundleSignatureB64, parsed.bundleSha256, dsaPub);

  return {
    bundle: parsed,
    hashValid,
    signatureValid,
  };
}

export function downloadBackupFile(bundle: PortableBackupBundle, vaultName: string): number {
  const json = JSON.stringify(bundle, null, 2);
  const blob = new Blob([json], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const slug = vaultName
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/(^-|-$)/g, '') || 'cofre';
  const datePart = bundle.exportedAt.slice(0, 10);

  const a = document.createElement('a');
  a.href = url;
  a.download = `${slug}-${datePart}.cofre.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);

  return blob.size;
}
