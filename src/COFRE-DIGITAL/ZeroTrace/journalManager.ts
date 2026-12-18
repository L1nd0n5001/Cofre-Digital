import { signMlDsa87, verifyMlDsa87 } from '../Criptografia/ML-DSA-87';
import { sha256Hex } from '../Criptografia/utils';
import type { SanitizationReport, ZeroTraceJournalEntry } from './types';

function canonicalReportBody(report: Omit<SanitizationReport, 'reportSha256' | 'signatureB64'>): string {
  return JSON.stringify(report);
}

/**
 * Garante que nenhum material secreto (chaves privadas ou tokens de recuperação) apareça no relatório.
 */
export function assertReportContainsNoSecrets(report: SanitizationReport): boolean {
  const serialized = JSON.stringify(report);
  const forbiddenPatterns = [
    'kemSecretKeyB64',
    'dsaSecretKeyB64',
    'vaultWrappingKey',
    'COFRE-REC-v1',
    'authProof',
  ];
  return !forbiddenPatterns.some((pat) => serialized.includes(pat));
}

export async function finalizeSignedSanitizationReport(
  body: Omit<SanitizationReport, 'reportSha256' | 'signatureB64'>,
  dsaSecretKey?: Uint8Array
): Promise<SanitizationReport> {
  const canonical = canonicalReportBody(body);
  const reportSha256 = await sha256Hex(canonical);
  const signatureB64 = dsaSecretKey
    ? signMlDsa87(reportSha256, dsaSecretKey)
    : 'VAULT_KEYS_DESTROYED';

  const report: SanitizationReport = {
    ...body,
    reportSha256,
    signatureB64,
  };

  if (!assertReportContainsNoSecrets(report)) {
    throw new Error('Violação de segurança: padrão de dado secreto detectado no relatório.');
  }
  return report;
}

export async function verifySanitizationReport(
  report: SanitizationReport,
  dsaPublicKey?: Uint8Array
): Promise<{
  hashValid: boolean;
  signatureValid: boolean | null;
  noSecretsLeaked: boolean;
}> {
  const { reportSha256, signatureB64, ...rest } = report;
  const recomputed = await sha256Hex(canonicalReportBody(rest));
  const hashValid = recomputed === reportSha256;
  const noSecretsLeaked = assertReportContainsNoSecrets(report);

  let signatureValid: boolean | null = null;
  if (signatureB64 !== 'VAULT_KEYS_DESTROYED' && dsaPublicKey) {
    signatureValid = verifyMlDsa87(signatureB64, reportSha256, dsaPublicKey);
  }

  return { hashValid, signatureValid, noSecretsLeaked };
}

export function downloadSanitizationReport(report: SanitizationReport): void {
  const json = JSON.stringify(report, null, 2);
  const blob = new Blob([json], { type: 'application/json;charset=utf-8' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = `relatorio-nist800-88-${report.reportId}.json`;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

/**
 * Avalia se existem transações de sanitização interrompidas que exigem recuperação pós-falha.
 */
export function findIncompleteJournalEntries(
  journal: ZeroTraceJournalEntry[]
): ZeroTraceJournalEntry[] {
  return journal.filter(
    (j) => j.state === 'PENDING' || j.state === 'KEYS_DESTROYED' || j.state === 'STORAGE_PURGED'
  );
}
