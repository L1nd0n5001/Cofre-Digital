import React, { useEffect, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  FileUp,
  KeyRound,
  Lock,
  Moon,
  Plus,
  RotateCcw,
  ShieldCheck,
  Sun,
  Unlock,
} from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import { vaultApi } from '../Gerenciador/apiClient';
import type {
  HostInstallationStorageInfo,
  UnlockedVaultSession,
  VaultPublicSummary,
} from '../Gerenciador/types';
import type { RecoveryShare } from '../../Chaves/Recuperacao';
import { DEFAULT_ARGON2ID_PARAMS, type Argon2idParams } from '../../Criptografia/Argon2id';
import { wipeDeviceClientTraces } from '../../Criptografia/QuantumShield';

function formatBytes(bytes: number): string {
  if (!Number.isFinite(bytes) || bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** idx).toFixed(idx === 0 ? 0 : idx >= 2 ? 2 : 1)} ${units[idx]}`;
}

function formatCountdownMs(ms: number): string {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const hrs = String(Math.floor(totalSec / 3600)).padStart(2, '0');
  const mins = String(Math.floor((totalSec % 3600) / 60)).padStart(2, '0');
  const secs = String(totalSec % 60).padStart(2, '0');
  return `${hrs}:${mins}:${secs}`;
}

interface AuthScreenProps {
  isDark: boolean;
  onToggleTheme: () => void;
  onUnlocked: (session: UnlockedVaultSession, infoMessage?: string) => void;
}

type AuthMode = 'unlock' | 'create' | 'recover' | 'import';

export const AuthScreen: React.FC<AuthScreenProps> = ({
  isDark,
  onToggleTheme,
  onUnlocked,
}) => {
  const [mode, setMode] = useState<AuthMode>('unlock');
  const [vaults, setVaults] = useState<VaultPublicSummary[]>([]);
  const [storageStatus, setStorageStatus] = useState<HostInstallationStorageInfo | null>(null);
  const [loadingVaults, setLoadingVaults] = useState(true);
  const [selectedVaultId, setSelectedVaultId] = useState('');

  // Desbloqueio
  const [unlockPassword, setUnlockPassword] = useState('');

  // Criação
  const [newName, setNewName] = useState('');
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [argonProfile, setArgonProfile] = useState<'standard' | 'hardened'>('standard');
  const [shamirConfig, setShamirConfig] = useState<'3-5' | '2-3'>('3-5');

  // Fragmentos recém-gerados após criação (etapa de confirmação)
  const [pendingSession, setPendingSession] = useState<{
    session: UnlockedVaultSession;
    shares: RecoveryShare[];
    durationMs: number;
  } | null>(null);
  const [copiedIndex, setCopiedIndex] = useState<number | null>(null);

  // Recuperação
  const [recoveryTokensText, setRecoveryTokensText] = useState('');
  const [recoveryNewPassword, setRecoveryNewPassword] = useState('');
  const [recoveryConfirmPassword, setRecoveryConfirmPassword] = useState('');

  // Importação
  const [importFileText, setImportFileText] = useState('');
  const [importFileName, setImportFileName] = useState('');

  const [busy, setBusy] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState<number>(() => Date.now());

  async function refreshVaults() {
    setLoadingVaults(true);
    try {
      const [res, diskRes] = await Promise.all([
        vaultApi.listVaults(),
        vaultApi.getPublicStorageStatus().catch(() => null),
      ]);
      setVaults(res.vaults);
      if (diskRes) {
        setStorageStatus(diskRes);
      }
      if (res.vaults.length > 0) {
        const stillExists = res.vaults.some((v) => v.id === selectedVaultId);
        if (!selectedVaultId || !stillExists) {
          setSelectedVaultId(res.vaults[0].id);
        }
      } else {
        setSelectedVaultId('');
        if (mode === 'unlock') {
          setMode('create');
        }
      }
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoadingVaults(false);
    }
  }

  useEffect(() => {
    void refreshVaults();
  }, []);

  useEffect(() => {
    if (vaults.length === 0) return;
    const timer = window.setInterval(() => {
      setNowMs(Date.now());
    }, 1000);
    return () => window.clearInterval(timer);
  }, [vaults.length]);

  const selectedVault = vaults.find((v) => v.id === selectedVaultId) ?? null;
  const selectedExpiresMs = selectedVault?.lockTimer?.expiresAt
    ? Date.parse(selectedVault.lockTimer.expiresAt)
    : null;
  const selectedRemainingMs =
    selectedExpiresMs !== null && !Number.isNaN(selectedExpiresMs)
      ? Math.max(0, selectedExpiresMs - nowMs)
      : null;

  useEffect(() => {
    if (selectedRemainingMs === 0 && selectedVault?.lockTimer?.isLocked) {
      void (async () => {
        await wipeDeviceClientTraces();
        await refreshVaults();
        setStatusMsg(
          'Temporizador de 24h inativo expirado: arquivos e chaves apagados automaticamente sem rastros.'
        );
      })();
    }
  }, [selectedRemainingMs, selectedVault?.id, selectedVault?.lockTimer?.isLocked]);

  async function handleUnlock(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    if (!selectedVaultId) {
      setErrorMsg('Selecione um cofre para desbloquear.');
      return;
    }
    if (!unlockPassword) {
      setErrorMsg('Informe a senha mestra do cofre.');
      return;
    }

    setBusy(true);
    try {
      const { session, kdfDurationMs } = await VaultManager.unlockVault(
        selectedVaultId,
        unlockPassword
      );
      setUnlockPassword('');
      onUnlocked(session, `Cofre desbloqueado via Argon2id em ${kdfDurationMs} ms.`);
    } catch (err) {
      const apiErr = err as Error & {
        status?: number;
        destroyedByDefense?: boolean;
        retryAfterSec?: number;
      };
      if (apiErr.destroyedByDefense || apiErr.status === 410) {
        setUnlockPassword('');
        await wipeDeviceClientTraces();
        await refreshVaults();
      } else {
        await refreshVaults();
      }
      if (apiErr.status === 429 && apiErr.retryAfterSec) {
        setErrorMsg(
          `Bloqueio temporário de segurança ativo. Aguarde ${apiErr.retryAfterSec} segundo(s) antes de tentar novamente.`
        );
      } else {
        setErrorMsg(apiErr.message);
      }
    } finally {
      setBusy(false);
    }
  }

  async function handleCreate(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);

    if (!newName.trim()) {
      setErrorMsg('Informe um nome para o novo cofre.');
      return;
    }
    if (newPassword.length < 8) {
      setErrorMsg('A senha mestra deve ter pelo menos 8 caracteres.');
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMsg('As senhas digitadas não coincidem.');
      return;
    }

    const kdfParams: Argon2idParams =
      argonProfile === 'hardened'
        ? { memorySizeKiB: 65536, iterations: 4, parallelism: 1, hashLength: 32 }
        : DEFAULT_ARGON2ID_PARAMS;

    const [threshold, totalShares] = shamirConfig === '2-3' ? [2, 3] : [3, 5];

    setBusy(true);
    try {
      const result = await VaultManager.createNewVault({
        name: newName.trim(),
        masterPassword: newPassword,
        kdfParams,
        recoveryThreshold: threshold,
        recoveryTotalShares: totalShares,
      });
      setNewPassword('');
      setConfirmPassword('');
      setPendingSession({
        session: result.session,
        shares: result.recoveryShares,
        durationMs: result.kdfDurationMs,
      });
      await refreshVaults();
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleRecover(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);

    const tokens = recoveryTokensText
      .split(/\r?\n/)
      .map((t) => t.trim())
      .filter(Boolean);

    if (tokens.length < 2) {
      setErrorMsg('Cole pelo menos 2 fragmentos de recuperação válidos, um por linha.');
      return;
    }
    if (recoveryNewPassword.length < 8) {
      setErrorMsg('A nova senha mestra deve ter pelo menos 8 caracteres.');
      return;
    }
    if (recoveryNewPassword !== recoveryConfirmPassword) {
      setErrorMsg('As novas senhas não coincidem.');
      return;
    }

    setBusy(true);
    try {
      const { session, kdfDurationMs } = await VaultManager.recoverWithShamirShares({
        shareTokens: tokens,
        newMasterPassword: recoveryNewPassword,
      });
      setRecoveryTokensText('');
      setRecoveryNewPassword('');
      setRecoveryConfirmPassword('');
      onUnlocked(
        session,
        `Cofre recuperado por limiar e re-selado via Argon2id (${kdfDurationMs} ms).`
      );
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  async function handleImport(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setStatusMsg(null);
    if (!importFileText) {
      setErrorMsg('Selecione um arquivo .cofre.json exportado anteriormente.');
      return;
    }

    setBusy(true);
    try {
      const res = await VaultManager.importAndVerifyBackupFile(importFileText);
      setImportFileText('');
      setImportFileName('');
      await refreshVaults();
      setSelectedVaultId(res.vaultId);
      setMode('unlock');
      setStatusMsg(
        `Backup "${res.name}" verificado (ML-DSA-87 + SHA-256) e restaurado com ${res.restoredFiles} arquivo(s). Digite sua senha mestra para desbloquear.`
      );
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  function handleDownloadShares(shares: RecoveryShare[], vaultName: string) {
    const content = [
      `COFRE DIGITAL — FRAGMENTOS DE RECUPERAÇÃO SHAMIR GF(256)`,
      `Cofre: ${vaultName}`,
      `Limiar necessário: ${shares[0]?.threshold ?? 3} de ${shares.length} fragmentos`,
      `Gerado em: ${new Date().toISOString()}`,
      ``,
      ...shares.map((s) => `Fragmento #${s.index} (${s.fingerprint}):\n${s.token}\n`),
    ].join('\n');

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `recuperacao-${vaultName.toLowerCase().replace(/[^a-z0-9]+/g, '-')}.txt`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  }

  if (pendingSession) {
    return (
      <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col">
        <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          <div className="max-w-5xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
            <span className="font-display text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
              Cofre Digital
            </span>
            <span className="text-sm text-slate-500 dark:text-slate-400 truncate">
              Guarda de Fragmentos de Recuperação
            </span>
            <button
              type="button"
              onClick={() =>
                onUnlocked(
                  pendingSession.session,
                  `Cofre criado em ${pendingSession.durationMs} ms com chaves pós-quânticas ativas.`
                )
              }
              className="px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              Entrar no Cofre
            </button>
          </div>
        </header>

        <main className="flex-1 max-w-4xl w-full mx-auto px-6 py-10">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
            <div className="space-y-2">
              <div className="flex items-center gap-2 text-emerald-700 dark:text-emerald-400 text-sm font-medium">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>Chaveiro ML-KEM-1024 e ML-DSA-87 criado e selado</span>
              </div>
              <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
                Salve seus fragmentos de recuperação antes de continuar
              </h1>
              <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed max-w-2xl">
                A chave mestra do cofre <strong>{pendingSession.session.vaultName}</strong> foi dividida
                em {pendingSession.shares.length} fragmentos pelo algoritmo de Shamir em GF(256).
                Qualquer combinação de <strong>{pendingSession.shares[0]?.threshold}</strong> fragmentos
                permite recuperar o acesso caso você esqueça a senha mestra.
              </p>
            </div>

            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
              {pendingSession.shares.map((share) => (
                <div
                  key={share.index}
                  className="p-3.5 bg-slate-50/70 dark:bg-slate-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="min-w-0 space-y-1">
                    <div className="text-xs text-slate-500 dark:text-slate-400">
                      Fragmento #{share.index} · Verificação {share.fingerprint}
                    </div>
                    <code className="block text-xs text-slate-800 dark:text-slate-200 break-all font-mono">
                      {share.token}
                    </code>
                  </div>
                  <button
                    type="button"
                    onClick={() => {
                      void navigator.clipboard.writeText(share.token);
                      setCopiedIndex(share.index);
                      setTimeout(() => setCopiedIndex(null), 1500);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-white dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {copiedIndex === share.index ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-600" />
                        <span>Copiado</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        <span>Copiar</span>
                      </>
                    )}
                  </button>
                </div>
              ))}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 pt-2">
              <button
                type="button"
                onClick={() =>
                  handleDownloadShares(pendingSession.shares, pendingSession.session.vaultName)
                }
                className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Baixar Arquivo de Recuperação (.txt)</span>
              </button>

              <button
                type="button"
                onClick={() =>
                  onUnlocked(
                    pendingSession.session,
                    `Cofre criado em ${pendingSession.durationMs} ms com chaves pós-quânticas ativas.`
                  )
                }
                className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Unlock className="w-4 h-4" />
                <span>Confirmar e Abrir Cofre</span>
              </button>
            </div>
          </div>
        </main>
      </div>
    );
  }

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col">
      {/* Top Bar Contract: 3 zones */}
      <header className="border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="max-w-6xl mx-auto px-6 h-16 flex items-center justify-between gap-8">
          <span className="font-display text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
            Cofre Digital
          </span>

          <nav className="hidden md:flex items-center gap-6 text-sm font-medium text-slate-600 dark:text-slate-400">
            <button
              type="button"
              onClick={() => {
                setMode('unlock');
                setErrorMsg(null);
              }}
              className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'unlock' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
              }`}
            >
              Desbloquear
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('create');
                setErrorMsg(null);
              }}
              className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'create' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
              }`}
            >
              Novo Cofre
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('recover');
                setErrorMsg(null);
              }}
              className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'recover' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
              }`}
            >
              Recuperação
            </button>
            <button
              type="button"
              onClick={() => {
                setMode('import');
                setErrorMsg(null);
              }}
              className={`hover:text-slate-900 dark:hover:text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                mode === 'import' ? 'text-slate-900 dark:text-slate-100 underline underline-offset-8' : ''
              }`}
            >
              Importar Backup
            </button>
          </nav>

          <button
            type="button"
            onClick={onToggleTheme}
            aria-label={isDark ? 'Ativar tema claro' : 'Ativar tema escuro'}
            className="inline-flex items-center gap-2 px-3 py-2 text-xs font-medium border border-slate-200 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isDark ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            <span>{isDark ? 'Tema Claro' : 'Tema Escuro'}</span>
          </button>
        </div>
      </header>

      <main className="flex-1 max-w-6xl w-full mx-auto px-6 py-10 grid grid-cols-1 lg:grid-cols-12 gap-8 items-start">
        {/* Coluna Principal: Autenticação */}
        <section className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
          {/* Seletor móvel / compacto de modo */}
          <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800/80 rounded-lg">
            {(
              [
                { id: 'unlock', label: 'Desbloquear' },
                { id: 'create', label: 'Criar Cofre' },
                { id: 'recover', label: 'Recuperar' },
                { id: 'import', label: 'Importar .cofre' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => {
                  setMode(tab.id);
                  setErrorMsg(null);
                  setStatusMsg(null);
                }}
                className={`flex-1 min-w-[100px] px-3 py-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  mode === tab.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {errorMsg && (
            <div className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-sm text-red-700 dark:text-red-300">
              {errorMsg}
            </div>
          )}

          {statusMsg && (
            <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-sm text-emerald-700 dark:text-emerald-300">
              {statusMsg}
            </div>
          )}

          {mode === 'unlock' && (
            <form onSubmit={handleUnlock} className="space-y-5">
              <div className="space-y-1.5">
                <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
                  Desbloquear Cofre Digital
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Sua senha mestra deriva a chave localmente via Argon2id e nunca é transmitida ao servidor.
                </p>
              </div>

              <div className="space-y-2">
                <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Cofre Selecionado
                </label>
                {loadingVaults ? (
                  <div className="h-11 rounded-lg bg-slate-100 dark:bg-slate-800 animate-pulse" />
                ) : vaults.length === 0 ? (
                  <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 text-sm text-slate-600 dark:text-slate-400 flex items-center justify-between gap-4">
                    <span>Nenhum cofre armazenado ainda.</span>
                    <button
                      type="button"
                      onClick={() => setMode('create')}
                      className="text-blue-700 dark:text-blue-400 font-medium hover:underline whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      Criar primeiro cofre
                    </button>
                  </div>
                ) : (
                  <select
                    value={selectedVaultId}
                    onChange={(e) => setSelectedVaultId(e.target.value)}
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  >
                    {vaults.map((v) => (
                      <option key={v.id} value={v.id}>
                        {v.name} ({v.fileCount} arquivo(s) · v{v.keyVersion})
                      </option>
                    ))}
                  </select>
                )}
              </div>

              {selectedVault?.lockTimer && (
                <div className="p-4 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 space-y-2.5">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                    <span className="font-medium text-slate-700 dark:text-slate-300">
                      Temporizador Bloqueado ({selectedVault.lockTimer.inactivityHoursLimit}h inativo)
                    </span>
                    <span className="font-mono text-base font-semibold tabular-nums text-amber-700 dark:text-amber-400">
                      {selectedRemainingMs !== null
                        ? formatCountdownMs(selectedRemainingMs)
                        : 'Desativado'}
                    </span>
                  </div>
                  {selectedRemainingMs !== null &&
                    selectedVault.lockTimer.inactivityHoursLimit > 0 && (
                      <div className="w-full h-1.5 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                        <div
                          className="h-full bg-amber-600 dark:bg-amber-500 transition-all duration-500"
                          style={{
                            width: `${Math.min(
                              100,
                              Math.max(
                                0,
                                (selectedRemainingMs /
                                  (selectedVault.lockTimer.inactivityHoursLimit * 3600 * 1000)) *
                                  100
                              )
                            )}%`,
                          }}
                        />
                      </div>
                    )}
                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400 font-mono">
                    <span>
                      Erros de senha: {selectedVault.lockTimer.failedAttempts} /{' '}
                      {selectedVault.lockTimer.maxFailedAttempts}
                    </span>
                    <span>
                      Anti-invasão:{' '}
                      {selectedVault.lockTimer.autoDestroyOnIntrusion ? 'Ativo' : 'Inativo'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-500 dark:text-slate-400">
                    Ao zerar o temporizador de {selectedVault.lockTimer.inactivityHoursLimit}h, errar a senha {selectedVault.lockTimer.maxFailedAttempts} vezes ou tentar invadir/quebrar, tudo é deletado sem rastros.
                  </p>
                </div>
              )}

              <div className="space-y-2">
                <label
                  htmlFor="unlock-password"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Senha Mestra
                </label>
                <input
                  id="unlock-password"
                  type="password"
                  autoComplete="current-password"
                  value={unlockPassword}
                  onChange={(e) => setUnlockPassword(e.target.value)}
                  placeholder="Digite sua frase-senha mestra"
                  className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <button
                type="submit"
                disabled={busy || vaults.length === 0}
                className="w-full h-11 inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Lock className="w-4 h-4" />
                <span>{busy ? 'Derivando chave Argon2id...' : 'Autenticar e Abrir Cofre'}</span>
              </button>
            </form>
          )}

          {mode === 'create' && (
            <form onSubmit={handleCreate} className="space-y-5">
              <div className="space-y-1.5">
                <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
                  Criar Novo Cofre Pós-Quântico
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Gera chaves ML-KEM-1024 e ML-DSA-87 no dispositivo e protege o chaveiro com Argon2id + AES-256-GCM.
                </p>
              </div>

              <div className="space-y-2">
                <label
                  htmlFor="vault-name"
                  className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                >
                  Nome do Cofre
                </label>
                <input
                  id="vault-name"
                  type="text"
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="Ex: Cofre Corporativo / Documentos Pessoais"
                  className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label
                    htmlFor="new-password"
                    className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                  >
                    Senha Mestra (mín. 8 caracteres)
                  </label>
                  <input
                    id="new-password"
                    type="password"
                    autoComplete="new-password"
                    value={newPassword}
                    onChange={(e) => setNewPassword(e.target.value)}
                    placeholder="Frase-senha forte"
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
                <div className="space-y-2">
                  <label
                    htmlFor="confirm-password"
                    className="block text-sm font-medium text-slate-700 dark:text-slate-300"
                  >
                    Confirmar Senha
                  </label>
                  <input
                    id="confirm-password"
                    type="password"
                    autoComplete="new-password"
                    value={confirmPassword}
                    onChange={(e) => setConfirmPassword(e.target.value)}
                    placeholder="Repita a senha mestra"
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Perfil Argon2id
                  </label>
                  <select
                    value={argonProfile}
                    onChange={(e) => setArgonProfile(e.target.value as 'standard' | 'hardened')}
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="standard">Padrão — 32 MiB · 3 iterações</option>
                    <option value="hardened">Reforçado — 64 MiB · 4 iterações</option>
                  </select>
                </div>

                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Recuperação Shamir (K-de-N)
                  </label>
                  <select
                    value={shamirConfig}
                    onChange={(e) => setShamirConfig(e.target.value as '3-5' | '2-3')}
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value="3-5">3 de 5 fragmentos</option>
                    <option value="2-3">2 de 3 fragmentos</option>
                  </select>
                </div>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full h-11 inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-4 h-4" />
                <span>{busy ? 'Gerando chaves ML-KEM-1024 e ML-DSA-87...' : 'Criar e Selar Cofre'}</span>
              </button>
            </form>
          )}

          {mode === 'recover' && (
            <form onSubmit={handleRecover} className="space-y-5">
              <div className="space-y-1.5">
                <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
                  Recuperação por Limiar Shamir
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Reconstrua a chave mestra do chaveiro usando K fragmentos válidos e defina uma nova senha mestra.
                </p>
              </div>

              <div className="space-y-2">
                <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                  Fragmentos de Recuperação (um por linha)
                </label>
                <textarea
                  rows={4}
                  value={recoveryTokensText}
                  onChange={(e) => setRecoveryTokensText(e.target.value)}
                  placeholder="COFRE-REC-v1:cofre-...:3:1:...&#10;COFRE-REC-v1:cofre-...:3:2:...&#10;COFRE-REC-v1:cofre-...:3:4:..."
                  className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-blue-600"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Nova Senha Mestra
                  </label>
                  <input
                    type="password"
                    value={recoveryNewPassword}
                    onChange={(e) => setRecoveryNewPassword(e.target.value)}
                    placeholder="Mínimo 8 caracteres"
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
                <div className="space-y-2">
                  <label className="block text-sm font-medium text-slate-700 dark:text-slate-300">
                    Confirmar Nova Senha
                  </label>
                  <input
                    type="password"
                    value={recoveryConfirmPassword}
                    onChange={(e) => setRecoveryConfirmPassword(e.target.value)}
                    placeholder="Repita a nova senha"
                    className="w-full h-11 px-3.5 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="w-full h-11 inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RotateCcw className="w-4 h-4" />
                <span>{busy ? 'Reconstruindo chave em GF(256)...' : 'Recuperar e Redefinir Senha'}</span>
              </button>
            </form>
          )}

          {mode === 'import' && (
            <form onSubmit={handleImport} className="space-y-5">
              <div className="space-y-1.5">
                <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
                  Importar Arquivo de Backup (.cofre.json)
                </h1>
                <p className="text-sm text-slate-600 dark:text-slate-400">
                  Valida o hash SHA-256 e a assinatura ML-DSA-87 antes de restaurar o cofre cifrado.
                </p>
              </div>

              <label className="flex flex-col items-center justify-center gap-2 p-8 border border-dashed border-slate-300 dark:border-slate-700 rounded-xl bg-slate-50 dark:bg-slate-950/60 hover:bg-slate-100 dark:hover:bg-slate-800/40 transition-colors cursor-pointer">
                <FileUp className="w-6 h-6 text-slate-500" />
                <span className="text-sm font-medium text-slate-700 dark:text-slate-200">
                  {importFileName || 'Selecionar arquivo .cofre.json'}
                </span>
                <span className="text-xs text-slate-500 dark:text-slate-400">
                  O pacote permanece integralmente cifrado durante a restauração
                </span>
                <input
                  type="file"
                  accept=".json,.cofre"
                  className="hidden"
                  onChange={(e) => {
                    const file = e.target.files?.[0];
                    if (!file) return;
                    setImportFileName(file.name);
                    void file.text().then((txt) => setImportFileText(txt));
                  }}
                />
              </label>

              <button
                type="submit"
                disabled={busy || !importFileText}
                className="w-full h-11 inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>{busy ? 'Validando assinatura ML-DSA-87...' : 'Verificar e Restaurar Cofre'}</span>
              </button>
            </form>
          )}
        </section>

        {/* Coluna Lateral: Cofres Disponíveis e Pilha Criptográfica */}
        <aside className="lg:col-span-5 space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Cofres no Repositório
              </h2>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                {vaults.length} {vaults.length === 1 ? 'cofre' : 'cofres'}
              </span>
            </div>

            {vaults.length === 0 ? (
              <p className="text-sm text-slate-500 dark:text-slate-400">
                Crie um cofre ou importe um backup .cofre para iniciar o armazenamento pós-quântico.
              </p>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {vaults.map((v) => (
                  <button
                    key={v.id}
                    type="button"
                    onClick={() => {
                      setSelectedVaultId(v.id);
                      setMode('unlock');
                      setErrorMsg(null);
                    }}
                    className={`w-full text-left py-3 px-2 rounded-lg transition-colors flex items-start justify-between gap-3 cursor-pointer ${
                      selectedVaultId === v.id
                        ? 'bg-slate-100 dark:bg-slate-800/70'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {v.name}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                        {v.fileCount} arq · v{v.keyVersion}
                        {typeof v.diskUsedBytes === 'number'
                          ? ` · ${formatBytes(v.diskUsedBytes)}`
                          : ''}
                        {v.lockTimer?.expiresAt
                          ? ` · ${formatCountdownMs(
                              Math.max(0, Date.parse(v.lockTimer.expiresAt) - nowMs)
                            )}`
                          : ''}
                      </div>
                    </div>
                    <KeyRound className="w-4 h-4 text-slate-400 shrink-0 mt-0.5" />
                  </button>
                ))}
              </div>
            )}
          </div>

          {storageStatus && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-3">
              <div className="flex items-center justify-between gap-2">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Disco de Instalação e Pasta Cifrada
                </h2>
                <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400">
                  {storageStatus.mediaKind}
                </span>
              </div>
              <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-600 dark:text-slate-400">Capacidade Total</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {formatBytes(storageStatus.totalBytes)}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-600 dark:text-slate-400">Livre para os Cofres</dt>
                  <dd className="font-mono text-emerald-700 dark:text-emerald-400">
                    {formatBytes(storageStatus.availableBytes)}
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-600 dark:text-slate-400">Pasta Criptografada</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100">
                    {formatBytes(storageStatus.vaultDataTotalBytes)} ({storageStatus.filesystemType})
                  </dd>
                </div>
                <div className="py-2 flex items-center justify-between gap-4">
                  <dt className="text-slate-600 dark:text-slate-400">Isolamento em Disco</dt>
                  <dd className="font-mono text-slate-700 dark:text-slate-300 text-right">
                    Nomes opacos + .qbin/.qenv PQ
                  </dd>
                </div>
              </dl>
            </div>
          )}

          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
            <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
              Pilha Criptográfica Multiplataforma
            </h2>
            <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-sm">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-600 dark:text-slate-400">Cifra Simétrica</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">AES-256-GCM (AAD)</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-600 dark:text-slate-400">Encapsulamento PQ</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">ML-KEM-1024 (FIPS 203)</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-600 dark:text-slate-400">Assinatura PQ</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">ML-DSA-87 (FIPS 204)</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-600 dark:text-slate-400">Derivação de Chave</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">Argon2id + HKDF-SHA256</dd>
              </div>
              <div className="py-2.5 flex items-center justify-between gap-4">
                <dt className="text-slate-600 dark:text-slate-400">Recuperação</dt>
                <dd className="font-mono text-xs text-slate-900 dark:text-slate-100">Shamir GF(256) K-de-N</dd>
              </div>
            </dl>
          </div>
        </aside>
      </main>
    </div>
  );
};
