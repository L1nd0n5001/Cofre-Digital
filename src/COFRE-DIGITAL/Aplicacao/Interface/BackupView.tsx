import React, { useState } from 'react';
import {
  Archive,
  Download,
  FileCheck2,
  Plus,
  ShieldAlert,
  ShieldCheck,
} from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import { vaultApi } from '../Gerenciador/apiClient';
import { downloadBackupFile, verifyPortableBackupBundle } from '../../Backup';
import type { UnlockedVaultSession } from '../Gerenciador/types';

interface BackupViewProps {
  session: UnlockedVaultSession;
  onSessionChange: (next: UnlockedVaultSession) => void;
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

export const BackupView: React.FC<BackupViewProps> = ({
  session,
  onSessionChange,
}) => {
  const [snapshotLabel, setSnapshotLabel] = useState('');
  const [busy, setBusy] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const [verifyResult, setVerifyResult] = useState<{
    fileName: string;
    vaultName: string;
    fileCount: number;
    exportedAt: string;
    hashValid: boolean;
    signatureValid: boolean;
  } | null>(null);

  async function handleExportPortable() {
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const { sizeBytes, updatedSession } =
        await VaultManager.exportBackupAndDownload(session);
      onSessionChange(updatedSession);
      setStatusMsg(
        `Backup portátil .cofre.json assinado com ML-DSA-87 exportado (${formatBytes(sizeBytes)}).`
      );
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleCreateSnapshot(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setStatusMsg(null);
    setErrorMsg(null);
    try {
      const label = snapshotLabel.trim() || `Snapshot ${new Date().toLocaleDateString('pt-BR')}`;
      const updated = await VaultManager.createServerSnapshot(session, label);
      onSessionChange(updated);
      setSnapshotLabel('');
      setStatusMsg(`Snapshot "${label}" gravado e assinado no repositório.`);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleDownloadSnapshot(snapshotId: string) {
    setErrorMsg(null);
    try {
      const { bundle } = await vaultApi.downloadSnapshot(
        session.vaultId,
        snapshotId,
        session.sessionToken
      );
      downloadBackupFile(bundle, session.vaultName);
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  async function handleVerifyFile(file: File | undefined) {
    if (!file) return;
    setErrorMsg(null);
    try {
      const txt = await file.text();
      const res = await verifyPortableBackupBundle(txt);
      setVerifyResult({
        fileName: file.name,
        vaultName: res.bundle.vaultEnvelope.name,
        fileCount: res.bundle.files.length,
        exportedAt: res.bundle.exportedAt,
        hashValid: res.hashValid,
        signatureValid: res.signatureValid,
      });
    } catch (err) {
      setErrorMsg((err as Error).message);
      setVerifyResult(null);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
            Backup Portátil e Snapshots Cifrados
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Exporte pacotes completos (.cofre.json) integralmente cifrados e assinados com ML-DSA-87 para recuperação entre plataformas.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleExportPortable()}
          disabled={busy}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <Download className="w-4 h-4" />
          <span>{busy ? 'Empacotando...' : 'Exportar Backup .cofre'}</span>
        </button>
      </div>

      {statusMsg && (
        <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-sm text-emerald-800 dark:text-emerald-300">
          {statusMsg}
        </div>
      )}

      {errorMsg && (
        <div className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-sm text-red-700 dark:text-red-300">
          {errorMsg}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Snapshots no Servidor */}
        <section className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Snapshots Cifrados no Servidor
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Cada snapshot congela o estado do chaveiro, metadados, arquivos cifrados e trilha de auditoria.
            </p>
          </div>

          <form onSubmit={handleCreateSnapshot} className="flex flex-col sm:flex-row gap-3">
            <input
              type="text"
              value={snapshotLabel}
              onChange={(e) => setSnapshotLabel(e.target.value)}
              placeholder="Rótulo do snapshot (ex: Pré-auditoria trimestral)"
              className="flex-1 h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            />
            <button
              type="submit"
              disabled={busy}
              className="inline-flex items-center justify-center gap-2 px-4 py-2 text-sm font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 text-white dark:text-slate-900 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Plus className="w-4 h-4" />
              <span>Gravar Snapshot</span>
            </button>
          </form>

          {session.envelope.snapshots.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg space-y-2">
              <Archive className="w-7 h-7 text-slate-400 mx-auto" />
              <p className="text-sm text-slate-600 dark:text-slate-400">
                Nenhum snapshot gravado ainda para este cofre.
              </p>
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
              {session.envelope.snapshots.map((snap) => (
                <div
                  key={snap.id}
                  className="p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                      {snap.label}
                    </div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {snap.fileCount} arq · {formatBytes(snap.sizeBytes)} · SHA {snap.bundleSha256.slice(0, 12)}… ·{' '}
                      {new Date(snap.createdAt).toLocaleString('pt-BR')}
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() => void handleDownloadSnapshot(snap.id)}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Baixar</span>
                  </button>
                </div>
              ))}
            </div>
          )}
        </section>

        {/* Verificador de Integridade .cofre */}
        <section className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="space-y-1">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Auditar Pacote .cofre Externo
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400">
              Inspecione um arquivo de backup antes de restaurá-lo para confirmar integridade SHA-256 e assinatura ML-DSA-87.
            </p>
          </div>

          <label className="flex flex-col items-center justify-center gap-2 p-6 border border-dashed border-slate-300 dark:border-slate-700 rounded-xl bg-slate-50 dark:bg-slate-950/60 hover:bg-slate-100 dark:hover:bg-slate-800/40 transition-colors cursor-pointer">
            <FileCheck2 className="w-6 h-6 text-slate-500" />
            <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
              Selecionar arquivo .cofre.json
            </span>
            <input
              type="file"
              accept=".json,.cofre"
              className="hidden"
              onChange={(e) => {
                void handleVerifyFile(e.target.files?.[0]);
                e.target.value = '';
              }}
            />
          </label>

          {verifyResult && (
            <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-2 text-xs">
              <div className="flex items-center gap-2 font-medium">
                {verifyResult.hashValid && verifyResult.signatureValid ? (
                  <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="w-4 h-4" />
                    Pacote Autêntico e Íntegro
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 text-red-700 dark:text-red-400">
                    <ShieldAlert className="w-4 h-4" />
                    Pacote Adulterado ou Assinatura Inválida
                  </span>
                )}
              </div>
              <div className="text-slate-600 dark:text-slate-400 space-y-1 font-mono">
                <div>Arquivo: {verifyResult.fileName}</div>
                <div>Cofre: {verifyResult.vaultName}</div>
                <div>Itens: {verifyResult.fileCount}</div>
                <div>Exportado: {new Date(verifyResult.exportedAt).toLocaleString('pt-BR')}</div>
                <div>SHA-256: {verifyResult.hashValid ? 'Válido' : 'Divergente'}</div>
                <div>ML-DSA-87: {verifyResult.signatureValid ? 'Válida' : 'Inválida'}</div>
              </div>
            </div>
          )}
        </section>
      </div>
    </div>
  );
};
