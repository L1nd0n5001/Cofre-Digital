import React, { useEffect, useMemo, useState } from 'react';
import {
  Download,
  Eye,
  FilePlus2,
  FileText,
  FolderLock,
  HardDrive,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  Upload,
  X,
} from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import { vaultApi } from '../Gerenciador/apiClient';
import type {
  EncryptedFilePayload,
  HostInstallationStorageInfo,
  StoredFileMetadata,
  UnlockedVaultSession,
} from '../Gerenciador/types';
import type { DecryptedFileResult } from '../../Armazenamento/Arquivos';
import { CHUNK_THRESHOLD_BYTES } from '../../Armazenamento/Arquivos/chunked';
import {
  isSafePreviewImageMime,
  sanitizeDownloadFileName,
  type MalwareScanReport,
} from '../../Seguranca/MalwareShield';

interface VaultExplorerViewProps {
  session: UnlockedVaultSession;
  onSessionChange: (next: UnlockedVaultSession) => void;
}

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** idx).toFixed(idx === 0 ? 0 : idx >= 2 ? 2 : 1)} ${units[idx]}`;
}

function formatDatePt(iso: string): string {
  return new Date(iso).toLocaleString('pt-BR', {
    dateStyle: 'short',
    timeStyle: 'short',
  });
}

const CATEGORY_LABELS: Record<StoredFileMetadata['category'], string> = {
  documento: 'Documento',
  nota: 'Nota Segura',
  credencial: 'Credencial',
  midia: 'Mídia',
  outro: 'Outro',
};

export const VaultExplorerView: React.FC<VaultExplorerViewProps> = ({
  session,
  onSessionChange,
}) => {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'all' | StoredFileMetadata['category']>('all');
  const [showRawMetadata, setShowRawMetadata] = useState(false);

  // Criação de nota segura
  const [noteModalOpen, setNoteModalOpen] = useState(false);
  const [noteTitle, setNoteTitle] = useState('');
  const [noteContent, setNoteContent] = useState('');
  const [noteCategory, setNoteCategory] = useState<StoredFileMetadata['category']>('nota');

  // Inspeção/Decifragem em memória
  const [inspected, setInspected] = useState<{
    meta: StoredFileMetadata;
    result: DecryptedFileResult;
    payload: EncryptedFilePayload;
    textPreview: string | null;
    imageUrl: string | null;
  } | null>(null);

  const [busyMessage, setBusyMessage] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [quarantineReport, setQuarantineReport] = useState<MalwareScanReport | null>(null);
  const [storageInfo, setStorageInfo] = useState<HostInstallationStorageInfo | null>(null);

  async function refreshStorageStatus() {
    try {
      const info = await vaultApi.getVaultStorageStatus(session.vaultId, session.sessionToken);
      setStorageInfo(info);
    } catch {
      // mantém estado anterior caso consulta falhe momentaneamente
    }
  }

  useEffect(() => {
    void refreshStorageStatus();
  }, [session.vaultId, session.metadata.files.length, session.envelope.snapshots.length]);

  const filteredFiles = useMemo(() => {
    const q = search.trim().toLowerCase();
    return session.metadata.files.filter((f) => {
      const matchesCat = categoryFilter === 'all' || f.category === categoryFilter;
      const matchesQuery =
        !q ||
        f.name.toLowerCase().includes(q) ||
        f.sha256Hex.toLowerCase().includes(q) ||
        f.tags.some((t) => t.toLowerCase().includes(q));
      return matchesCat && matchesQuery;
    });
  }, [session.metadata.files, search, categoryFilter]);

  const totalSize = useMemo(
    () => session.metadata.files.reduce((acc, f) => acc + f.sizeBytes, 0),
    [session.metadata.files]
  );

  async function handleFileUpload(fileList: FileList | null) {
    if (!fileList || fileList.length === 0) return;
    setErrorMsg(null);
    setQuarantineReport(null);
    let current = session;

    try {
      for (const file of Array.from(fileList)) {
        if (file.size > CHUNK_THRESHOLD_BYTES) {
          setBusyMessage(`Cifrando "${file.name}" em blocos pós-quânticos (1 MiB)...`);
          current = await VaultManager.sealAndStoreLargeFile(current, {
            name: file.name,
            mimeType: file.type || 'application/octet-stream',
            blob: file,
            onProgress: (done, total) => {
              setBusyMessage(`Cifrando "${file.name}" — bloco ${done}/${total} (AES-256-GCM + ML-KEM-1024)...`);
            },
          });
        } else {
          setBusyMessage(`Analisando "${file.name}" no Escudo Anti-Malware e cifrando com AES-256-GCM + ML-KEM-1024...`);
          const buffer = await file.arrayBuffer();
          current = await VaultManager.sealAndStoreFile(current, {
            name: file.name,
            mimeType: file.type || 'application/octet-stream',
            plaintext: new Uint8Array(buffer),
          });
        }
      }
      onSessionChange(current);
    } catch (err) {
      const typed = err as Error & {
        malwareReport?: MalwareScanReport;
        updatedSession?: UnlockedVaultSession;
      };
      if (typed.updatedSession) {
        onSessionChange(typed.updatedSession);
      } else if (current !== session) {
        onSessionChange(current);
      }
      if (typed.malwareReport) {
        setQuarantineReport(typed.malwareReport);
      }
      setErrorMsg(typed.message);
    } finally {
      setBusyMessage(null);
    }
  }

  async function handleSaveNote(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setQuarantineReport(null);
    if (!noteTitle.trim() || !noteContent) {
      setErrorMsg('Informe título e conteúdo para a nota segura.');
      return;
    }
    const cleanName = noteTitle.trim().endsWith('.txt') || noteTitle.trim().endsWith('.md')
      ? noteTitle.trim()
      : `${noteTitle.trim()}.txt`;

    setBusyMessage(`Analisando e cifrando nota "${cleanName}"...`);
    try {
      const updated = await VaultManager.sealAndStoreFile(session, {
        name: cleanName,
        mimeType: 'text/plain;charset=utf-8',
        category: noteCategory,
        plaintext: new TextEncoder().encode(noteContent),
      });
      onSessionChange(updated);
      setNoteTitle('');
      setNoteContent('');
      setNoteModalOpen(false);
    } catch (err) {
      const typed = err as Error & {
        malwareReport?: MalwareScanReport;
        updatedSession?: UnlockedVaultSession;
      };
      if (typed.updatedSession) {
        onSessionChange(typed.updatedSession);
      }
      if (typed.malwareReport) {
        setQuarantineReport(typed.malwareReport);
      }
      setErrorMsg(typed.message);
    } finally {
      setBusyMessage(null);
    }
  }

  async function handleInspectFile(meta: StoredFileMetadata) {
    setErrorMsg(null);
    setBusyMessage(`Decifrando "${meta.name}" via ML-KEM-1024 e validando ML-DSA-87...`);
    try {
      if (inspected?.imageUrl) {
        URL.revokeObjectURL(inspected.imageUrl);
      }

      if (meta.chunked) {
        const { blob, integrityValid, signatureValid, updatedSession } =
          await VaultManager.decryptLargeFile(session, meta, (done, total) => {
            setBusyMessage(`Decifrando "${meta.name}" — bloco ${done}/${total}...`);
          });
        onSessionChange(updatedSession);
        if (!integrityValid || !signatureValid) {
          setErrorMsg('Alerta de integridade: assinatura ML-DSA-87 ou checksum SHA-256 do arquivo em blocos divergiu.');
          return;
        }
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = sanitizeDownloadFileName(meta.name);
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        return;
      }

      const { result, payload, updatedSession } = await VaultManager.decryptAndAuditFile(
        session,
        meta
      );
      onSessionChange(updatedSession);

      let textPreview: string | null = null;
      let imageUrl: string | null = null;

      if (
        meta.mimeType.startsWith('text/') ||
        meta.mimeType.includes('json') ||
        meta.mimeType.includes('svg') ||
        meta.mimeType.includes('xml') ||
        meta.name.endsWith('.svg') ||
        meta.name.endsWith('.md') ||
        meta.name.endsWith('.txt') ||
        meta.name.endsWith('.env') ||
        meta.name.endsWith('.pem')
      ) {
        textPreview = new TextDecoder().decode(result.plaintext);
      } else if (isSafePreviewImageMime(meta.mimeType)) {
        const blobCopy = new Uint8Array(result.plaintext.byteLength);
        blobCopy.set(result.plaintext);
        imageUrl = URL.createObjectURL(new Blob([blobCopy.buffer], { type: meta.mimeType }));
      }

      setInspected({ meta, result, payload, textPreview, imageUrl });
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMessage(null);
    }
  }

  function handleDownloadDecrypted(meta: StoredFileMetadata, plaintext: Uint8Array) {
    const copy = new Uint8Array(plaintext.byteLength);
    copy.set(plaintext);
    const blob = new Blob([copy.buffer], { type: meta.mimeType || 'application/octet-stream' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = sanitizeDownloadFileName(meta.name);
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  async function handleDeleteFile(meta: StoredFileMetadata) {
    setErrorMsg(null);
    setBusyMessage(`Removendo "${meta.name}" do armazenamento cifrado...`);
    try {
      const updated = await VaultManager.deleteFile(session, meta);
      onSessionChange(updated);
      if (inspected?.meta.id === meta.id) {
        if (inspected.imageUrl) URL.revokeObjectURL(inspected.imageUrl);
        setInspected(null);
      }
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMessage(null);
    }
  }

  return (
    <div className="space-y-6">
      {/* Cabeçalho da Seção + Ações */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
            Armazenamento de Arquivos e Metadados
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Cada item é cifrado localmente com chave efêmera AES-256-GCM encapsulada via ML-KEM-1024 e assinada com ML-DSA-87.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() => setNoteModalOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FilePlus2 className="w-4 h-4" />
            <span>Nova Nota Segura</span>
          </button>

          <label className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer">
            <Upload className="w-4 h-4" />
            <span>Cifrar Arquivo</span>
            <input
              type="file"
              multiple
              className="hidden"
              onChange={(e) => {
                void handleFileUpload(e.target.files);
                e.target.value = '';
              }}
            />
          </label>
        </div>
      </div>

      {/* Faixa de Resumo Tabular */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Itens Armazenados</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {session.metadata.files.length}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Volume Original</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            {formatBytes(totalSize)}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Versão do Chaveiro</div>
          <div className="text-xl font-semibold font-mono tabular-nums text-slate-900 dark:text-slate-100">
            v{session.keyring.keyVersion}
          </div>
        </div>
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">Catálogo de Metadados</div>
          <button
            type="button"
            onClick={() => setShowRawMetadata((v) => !v)}
            className="text-sm font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap cursor-pointer"
          >
            {showRawMetadata ? 'Ocultar Envelope Cifrado' : 'Inspecionar Envelope AES-GCM'}
          </button>
        </div>
      </div>
      {/* Capacidade Real do Disco/SSD/NVMe de Instalação + Pasta Criptografada */}
      {storageInfo && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <HardDrive className="w-5 h-5 text-blue-700 dark:text-blue-400 shrink-0 mt-0.5" />
              <div className="space-y-0.5">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Unidade de Instalação: {storageInfo.mediaKind} · {storageInfo.deviceModel}
                </div>
                <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                  Ponto de montagem {storageInfo.mountPoint} ({storageInfo.filesystemType}) · Cota livre total do volume:{' '}
                  {formatBytes(storageInfo.availableBytes)} de {formatBytes(storageInfo.totalBytes)}
                </div>
              </div>
            </div>

            <div className="flex items-center gap-2 text-xs font-mono text-slate-700 dark:text-slate-300 shrink-0">
              <FolderLock className="w-4 h-4 text-emerald-600 dark:text-emerald-400 shrink-0" />
              <span>{storageInfo.vaultRelativeDir ?? 'vault_data'}</span>
            </div>
          </div>

          <div className="space-y-1.5">
            <div className="w-full h-2 rounded-full bg-slate-100 dark:bg-slate-800 overflow-hidden flex">
              <div
                className="h-full bg-slate-400 dark:bg-slate-600"
                style={{
                  width: `${Math.min(
                    100,
                    storageInfo.totalBytes > 0
                      ? ((storageInfo.systemUsedBytes - storageInfo.vaultDataTotalBytes) /
                          storageInfo.totalBytes) *
                        100
                      : 0
                  )}%`,
                }}
              />
              <div
                className="h-full bg-blue-600 dark:bg-blue-500"
                style={{
                  width: `${Math.min(
                    100,
                    storageInfo.totalBytes > 0
                      ? Math.max(
                          storageInfo.vaultDataTotalBytes > 0 ? 0.8 : 0,
                          (storageInfo.vaultDataTotalBytes / storageInfo.totalBytes) * 100
                        )
                      : 0
                  )}%`,
                }}
              />
            </div>
            <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
              <span className="font-mono">
                Pasta do cofre em disco: <strong className="text-slate-900 dark:text-slate-100">{formatBytes(storageInfo.currentVaultBytes)}</strong>{' '}
                (arquivos .qbin: {formatBytes(storageInfo.encryptedFilesBytes)} · snapshots: {formatBytes(storageInfo.encryptedSnapshotsBytes)})
              </span>
              <span className="font-mono text-emerald-700 dark:text-emerald-400">
                {storageInfo.folderEncryptionMode}
              </span>
            </div>
          </div>
        </div>
      )}
      {busyMessage && (
        <div className="p-3.5 rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/40 text-sm text-blue-800 dark:text-blue-200">
          {busyMessage}
        </div>
      )}

      {errorMsg && (
        <div className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-sm text-red-700 dark:text-red-300">
          {errorMsg}
        </div>
      )}

      {quarantineReport && (
        <div className="p-4 rounded-xl border border-red-300 dark:border-red-800 bg-red-50/90 dark:bg-red-950/50 space-y-3">
          <div className="flex items-start justify-between gap-4">
            <div className="flex items-start gap-2.5">
              <ShieldAlert className="w-5 h-5 text-red-600 dark:text-red-400 shrink-0 mt-0.5" />
              <div>
                <h3 className="text-sm font-semibold text-red-900 dark:text-red-200">
                  Quarentena Anti-Malware: "{quarantineReport.fileName}" bloqueado antes da cifragem
                </h3>
                <p className="text-xs font-mono text-red-700 dark:text-red-300 mt-0.5">
                  Assinatura detectada: {quarantineReport.detectedMagic} · Entropia: {quarantineReport.entropyBitsPerByte} bits/B · SHA-256: {quarantineReport.sha256Hex.slice(0, 16)}…
                </p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => setQuarantineReport(null)}
              className="text-xs font-medium text-red-700 dark:text-red-300 underline cursor-pointer shrink-0"
            >
              Dispensar
            </button>
          </div>
          <ul className="space-y-1.5 text-xs text-red-800 dark:text-red-200">
            {quarantineReport.findings.map((f, idx) => (
              <li key={`${f.ruleId}-${idx}`} className="font-mono bg-white/70 dark:bg-slate-900/70 px-3 py-1.5 rounded-md border border-red-200 dark:border-red-900/50">
                [{f.ruleId}] {f.title} — {f.detail}
              </li>
            ))}
          </ul>
        </div>
      )}

      {showRawMetadata && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Envelope de Metadados em Repouso (Armazenamento/Metadados)
            </h2>
            <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {session.envelope.encryptedMetadata.algorithm} · IV {session.envelope.encryptedMetadata.ivB64.slice(0, 12)}...
            </span>
          </div>
          <pre className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-700 dark:text-slate-300 overflow-x-auto max-h-44">
            {JSON.stringify(session.envelope.encryptedMetadata, null, 2)}
          </pre>
        </div>
      )}

      {/* Barra de Filtro e Busca */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="relative flex-1 max-w-md">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Buscar por nome ou hash SHA-256..."
              className="w-full h-10 pl-9 pr-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg overflow-x-auto">
            {(
              [
                { id: 'all', label: 'Todos' },
                { id: 'documento', label: 'Documentos' },
                { id: 'nota', label: 'Notas' },
                { id: 'credencial', label: 'Credenciais' },
                { id: 'midia', label: 'Mídia' },
              ] as const
            ).map((cat) => (
              <button
                key={cat.id}
                type="button"
                onClick={() => setCategoryFilter(cat.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  categoryFilter === cat.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {cat.label}
              </button>
            ))}
          </div>
        </div>

        {/* Tabela de Arquivos */}
        {filteredFiles.length === 0 ? (
          <div className="p-12 text-center space-y-3">
            <Lock className="w-8 h-8 text-slate-400 mx-auto" />
            <div className="space-y-1">
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                {session.metadata.files.length === 0
                  ? 'Nenhum arquivo cifrado neste cofre'
                  : 'Nenhum item corresponde ao filtro atual'}
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Envie um documento ou crie uma nota segura para testar o pipeline AES-256-GCM + ML-KEM-1024.
              </p>
            </div>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-4">Arquivo / Identificação</th>
                  <th className="py-3 px-4">Categoria · Versão</th>
                  <th className="py-3 px-4">Checksum SHA-256</th>
                  <th className="py-3 px-4 text-right">Tamanho</th>
                  <th className="py-3 px-4 text-right">Cifrado em</th>
                  <th className="py-3 px-4 text-right">Ações</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
                {filteredFiles.map((file) => (
                  <tr
                    key={file.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 px-4">
                      <div className="flex items-center gap-2.5 min-w-0">
                        <FileText className="w-4 h-4 text-slate-400 shrink-0" />
                        <span className="font-medium text-slate-900 dark:text-slate-100 truncate max-w-[240px]">
                          {file.name}
                        </span>
                      </div>
                    </td>
                    <td className="py-2.5 px-4 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {CATEGORY_LABELS[file.category]} · Chave v{file.keyVersion}
                      {file.chunked && file.chunkCount ? ` · ${file.chunkCount} blocos` : ''}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {file.sha256Hex.slice(0, 16)}…
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-xs text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      {formatBytes(file.sizeBytes)}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {formatDatePt(file.updatedAt)}
                    </td>
                    <td className="py-2.5 px-4 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => void handleInspectFile(file)}
                          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5" />
                          <span>Decifrar</span>
                        </button>
                        <button
                          type="button"
                          onClick={() => void handleDeleteFile(file)}
                          aria-label={`Remover ${file.name}`}
                          className="inline-flex items-center justify-center p-1.5 text-slate-500 hover:text-red-600 dark:hover:text-red-400 rounded-md hover:bg-red-50 dark:hover:bg-red-950/40 cursor-pointer"
                        >
                          <Trash2 className="w-4 h-4" />
                        </button>
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>

      {/* Painel de Inspeção Decifrada */}
      {inspected && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex flex-wrap items-center gap-3 text-xs">
                {inspected.result.integrityValid && inspected.result.signatureValid ? (
                  <span className="inline-flex items-center gap-1.5 font-medium text-emerald-700 dark:text-emerald-400">
                    <ShieldCheck className="w-4 h-4" />
                    Integridade SHA-256 e Assinatura ML-DSA-87 Verificadas
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1.5 font-medium text-red-700 dark:text-red-400">
                    <ShieldAlert className="w-4 h-4" />
                    Alerta de Verificação Criptográfica
                  </span>
                )}
                {inspected.result.peeledReactiveLayers > 0 && (
                  <span className="font-mono text-amber-700 dark:text-amber-400">
                    · {inspected.result.peeledReactiveLayers} camada(s) Hidra PQC descascada(s)
                  </span>
                )}
              </div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                {inspected.meta.name}
              </h2>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <button
                type="button"
                onClick={() =>
                  handleDownloadDecrypted(inspected.meta, inspected.result.plaintext)
                }
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>Baixar Original Decifrado</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  if (inspected.imageUrl) URL.revokeObjectURL(inspected.imageUrl);
                  setInspected(null);
                }}
                aria-label="Fechar visualização"
                className="p-2 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 rounded-lg border border-slate-200 dark:border-slate-700 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs border-y border-slate-200 dark:border-slate-800 py-3">
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">SHA-256 Calculado</span>
              <code className="font-mono text-slate-900 dark:text-slate-100 break-all">
                {inspected.result.sha256Hex}
              </code>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">Encapsulamento ML-KEM-1024</span>
              <code className="font-mono text-slate-900 dark:text-slate-100">
                {inspected.payload.encapsulatedKeyB64.slice(0, 28)}… ({inspected.meta.kemCiphertextBytes} B)
              </code>
            </div>
            <div>
              <span className="text-slate-500 dark:text-slate-400 block">IV AES-256-GCM (96 bits)</span>
              <code className="font-mono text-slate-900 dark:text-slate-100">
                {inspected.payload.ciphertextEnvelope.ivB64}
              </code>
            </div>
          </div>

          {inspected.textPreview !== null ? (
            <pre className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-800 dark:text-slate-200 overflow-auto max-h-80 whitespace-pre-wrap">
              {inspected.textPreview}
            </pre>
          ) : inspected.imageUrl ? (
            <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 flex justify-center">
              <img
                src={inspected.imageUrl}
                alt={inspected.meta.name}
                referrerPolicy="no-referrer"
                className="max-h-96 rounded-md object-contain"
              />
            </div>
          ) : (
            <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-sm text-slate-600 dark:text-slate-400">
              Arquivo binário decifrado em memória ({formatBytes(inspected.result.plaintext.byteLength)}). Use o botão acima para salvar o arquivo original.
            </div>
          )}
        </div>
      )}

      {/* Modal Nova Nota Segura */}
      {noteModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleSaveNote}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Nova Nota ou Credencial Cifrada
              </h2>
              <button
                type="button"
                onClick={() => setNoteModalOpen(false)}
                className="p-1.5 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="sm:col-span-2 space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Título do Registro
                </label>
                <input
                  type="text"
                  value={noteTitle}
                  onChange={(e) => setNoteTitle(e.target.value)}
                  placeholder="Ex: Chave API Produção"
                  className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
              </div>
              <div className="space-y-1.5">
                <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                  Categoria
                </label>
                <select
                  value={noteCategory}
                  onChange={(e) =>
                    setNoteCategory(e.target.value as StoredFileMetadata['category'])
                  }
                  className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                >
                  <option value="nota">Nota Segura</option>
                  <option value="credencial">Credencial</option>
                  <option value="documento">Documento</option>
                </select>
              </div>
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Conteúdo Confidencial
              </label>
              <textarea
                rows={6}
                value={noteContent}
                onChange={(e) => setNoteContent(e.target.value)}
                placeholder="Segredo, chave privada, semente ou anotação confidencial..."
                className="w-full p-3 text-sm font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setNoteModalOpen(false)}
                className="px-4 py-2 text-sm font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                className="px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg cursor-pointer"
              >
                Cifrar e Salvar
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
