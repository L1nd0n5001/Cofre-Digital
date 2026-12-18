import React, { useEffect, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Download,
  Flame,
  HardDrive,
  Layers,
  Play,
  RefreshCw,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import { vaultApi } from '../Gerenciador/apiClient';
import type {
  HostInstallationStorageInfo,
  StoredFileMetadata,
  UnlockedVaultSession,
} from '../Gerenciador/types';
import {
  isFolderPqcContainer,
  openFolderContainerPqc,
  type FolderPqcContainer,
} from '../../Criptografia/QuantumShield';
import {
  cryptographicEraseFile,
  destroyAllVaultKeys,
  evaluateDeviceSanitization,
} from '../../ZeroTrace/cryptoErase';
import {
  downloadSanitizationReport,
  findIncompleteJournalEntries,
  verifySanitizationReport,
} from '../../ZeroTrace/journalManager';
import { evaluateSsdOverwritePolicy } from '../../ZeroTrace/policyEngine';
import { runIndependentZeroTraceTests } from '../../ZeroTrace/verificationSuite';
import type {
  DetectedStorageDevice,
  DeviceInspectionResponse,
  SanitizationReport,
  ZeroTraceJournalEntry,
  ZeroTraceTestResult,
} from '../../ZeroTrace/types';

interface ZeroTraceViewProps {
  session: UnlockedVaultSession;
  onSessionChange: (next: UnlockedVaultSession) => void;
  onVaultDestroyed: () => void;
}

type ZeroTraceSection = 'erasure' | 'defense' | 'devices' | 'reports' | 'tests';

function formatBytes(bytes: number): string {
  if (bytes <= 0) return '0 B';
  const units = ['B', 'KB', 'MB', 'GB', 'TB'];
  const idx = Math.min(Math.floor(Math.log(bytes) / Math.log(1024)), units.length - 1);
  return `${(bytes / 1024 ** idx).toFixed(idx === 0 ? 0 : 1)} ${units[idx]}`;
}

export const ZeroTraceView: React.FC<ZeroTraceViewProps> = ({
  session,
  onSessionChange,
  onVaultDestroyed,
}) => {
  const [section, setSection] = useState<ZeroTraceSection>('erasure');
  const [deviceInfo, setDeviceInfo] = useState<DeviceInspectionResponse | null>(null);
  const [storageInfo, setStorageInfo] = useState<HostInstallationStorageInfo | null>(null);
  const [loadingDevices, setLoadingDevices] = useState(false);

  const [reports, setReports] = useState<SanitizationReport[]>([]);
  const [journal, setJournal] = useState<ZeroTraceJournalEntry[]>([]);
  const [selectedReport, setSelectedReport] = useState<SanitizationReport | null>(null);
  const [reportCheck, setReportCheck] = useState<{
    hashValid: boolean;
    signatureValid: boolean | null;
    noSecretsLeaked: boolean;
  } | null>(null);

  // Confirmação explícita de exclusão individual
  const [pendingFileErase, setPendingFileErase] = useState<StoredFileMetadata | null>(null);
  const [fileEraseConfirmed, setFileEraseConfirmed] = useState(false);

  // Destruição total do cofre
  const [destroyModalOpen, setDestroyModalOpen] = useState(false);
  const [destroyPassword, setDestroyPassword] = useState('');
  const [destroyPhrase, setDestroyPhrase] = useState('');
  const [destroyIncludeSnapshots, setDestroyIncludeSnapshots] = useState(true);
  const [destroyedReport, setDestroyedReport] = useState<SanitizationReport | null>(null);

  // Avaliação/Sanitização de unidade física
  const [deviceModalTarget, setDeviceModalTarget] = useState<{
    device: DetectedStorageDevice;
    operation: 'CRYPTOGRAPHIC_ERASE' | 'NVME_SANITIZE' | 'ATA_SANITIZE' | 'ATA_SECURE_ERASE';
  } | null>(null);
  const [devicePassword, setDevicePassword] = useState('');
  const [devicePhrase, setDevicePhrase] = useState('');

  // Testes independentes
  const [testResults, setTestResults] = useState<ZeroTraceTestResult[]>([]);
  const [runningTests, setRunningTests] = useState(false);

  // Blindagem Hidra + Temporizador 24h Bloqueado + Autodestruição Imediata (3 erros / invasão)
  const currentPolicy = session.envelope.defensePolicy;
  const [autoDestroyOnMaxAttempts, setAutoDestroyOnMaxAttempts] = useState<boolean>(
    currentPolicy?.autoDestroyOnMaxAttempts ?? true
  );
  const [maxFailedAttempts, setMaxFailedAttempts] = useState<number>(
    currentPolicy?.maxFailedAttempts ?? 3
  );
  const [lockedInactivityHoursLimit, setLockedInactivityHoursLimit] = useState<number>(
    currentPolicy?.lockedInactivityHoursLimit ?? 24
  );
  const [autoDestroyOnIntrusion, setAutoDestroyOnIntrusion] = useState<boolean>(
    currentPolicy?.autoDestroyOnIntrusion ?? true
  );
  const [reactiveLayeringEnabled, setReactiveLayeringEnabled] = useState<boolean>(
    currentPolicy?.reactiveLayeringEnabled ?? true
  );
  const [panicModalOpen, setPanicModalOpen] = useState(false);
  const [panicPassword, setPanicPassword] = useState('');
  const [panicPhrase, setPanicPhrase] = useState('');
  const [panicResult, setPanicResult] = useState<{
    removedPaths: number;
    clientTraces: { clearedCaches: number; clearedDatabases: number; clearedStorage: boolean };
  } | null>(null);
  const [duressCurrentMaster, setDuressCurrentMaster] = useState('');
  const [duressNewPassword, setDuressNewPassword] = useState('');

  const [busyMsg, setBusyMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    if (session.envelope.defensePolicy) {
      setAutoDestroyOnMaxAttempts(session.envelope.defensePolicy.autoDestroyOnMaxAttempts);
      setMaxFailedAttempts(session.envelope.defensePolicy.maxFailedAttempts);
      setLockedInactivityHoursLimit(
        session.envelope.defensePolicy.lockedInactivityHoursLimit ?? 24
      );
      setAutoDestroyOnIntrusion(
        session.envelope.defensePolicy.autoDestroyOnIntrusion ?? true
      );
      setReactiveLayeringEnabled(session.envelope.defensePolicy.reactiveLayeringEnabled);
    }
  }, [session.vaultId, session.envelope.defensePolicy]);

  async function loadZeroTraceState() {
    setLoadingDevices(true);
    try {
      const [devRes, repRes, stRes] = await Promise.all([
        vaultApi.getZeroTraceDevices(session.vaultId, session.sessionToken),
        vaultApi.getZeroTraceReports(session.vaultId, session.sessionToken),
        vaultApi.getVaultStorageStatus(session.vaultId, session.sessionToken).catch(() => null),
      ]);
      setDeviceInfo(devRes);
      if (stRes) setStorageInfo(stRes);

      const unsealedReports: SanitizationReport[] = [];
      for (const item of repRes.reports) {
        if (isFolderPqcContainer(item)) {
          try {
            const { data } = await openFolderContainerPqc<SanitizationReport>(
              item,
              session.kemSecretKey
            );
            unsealedReports.push(data);
          } catch {
            // ignora se contêiner pertencer a chave anterior não recuperável
          }
        } else {
          unsealedReports.push(item);
        }
      }

      const hydratedJournal: ZeroTraceJournalEntry[] = await Promise.all(
        repRes.journal.map(async (entry) => {
          const sealedDetails = (entry as unknown as { sealedDetails?: FolderPqcContainer })
            .sealedDetails;
          if (sealedDetails && isFolderPqcContainer(sealedDetails)) {
            try {
              const { data } = await openFolderContainerPqc<{ targetLabel?: string }>(
                sealedDetails,
                session.kemSecretKey
              );
              return { ...entry, targetLabel: data.targetLabel || entry.targetLabel };
            } catch {
              return entry;
            }
          }
          return entry;
        })
      );

      setReports(unsealedReports);
      setJournal(hydratedJournal);
      if (unsealedReports.length > 0 && !selectedReport) {
        setSelectedReport(unsealedReports[0]);
      }
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setLoadingDevices(false);
    }
  }

  useEffect(() => {
    void loadZeroTraceState();
  }, [session.vaultId]);

  useEffect(() => {
    if (!selectedReport) {
      setReportCheck(null);
      return;
    }
    void verifySanitizationReport(selectedReport, session.dsaPublicKey).then(setReportCheck);
  }, [selectedReport, session.dsaPublicKey]);

  const incompleteJournal = findIncompleteJournalEntries(journal);

  async function handleConfirmFileErase(e: React.FormEvent) {
    e.preventDefault();
    if (!pendingFileErase || !fileEraseConfirmed) return;
    setErrorMsg(null);
    setBusyMsg(`Executando Purge criptográfico de "${pendingFileErase.name}"...`);
    try {
      const res = await cryptographicEraseFile(session, pendingFileErase, true);
      onSessionChange(res.updatedSession);
      setReports((prev) => [res.report, ...prev]);
      setJournal(res.journal);
      setSelectedReport(res.report);
      setPendingFileErase(null);
      setFileEraseConfirmed(false);
      setSection('reports');
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMsg(null);
    }
  }

  async function handleConfirmVaultDestroy(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setBusyMsg('Executando destruição irreversível das chaves do cofre...');
    try {
      const report = await destroyAllVaultKeys({
        session,
        masterPassword: destroyPassword,
        confirmationPhrase: destroyPhrase,
        includeSnapshots: destroyIncludeSnapshots,
      });
      setDestroyPassword('');
      setDestroyPhrase('');
      setDestroyModalOpen(false);
      setDestroyedReport(report);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMsg(null);
    }
  }

  async function handleConfirmDeviceSanitize(e: React.FormEvent) {
    e.preventDefault();
    if (!deviceModalTarget) return;
    setErrorMsg(null);
    setBusyMsg(`Avaliando autorização administrativa e evidências para ${deviceModalTarget.device.devicePath}...`);
    try {
      const res = await evaluateDeviceSanitization({
        session,
        deviceId: deviceModalTarget.device.id,
        operation: deviceModalTarget.operation,
        masterPassword: devicePassword,
        confirmationPhrase: devicePhrase,
      });
      onSessionChange(res.updatedSession);
      setReports((prev) => [res.report, ...prev]);
      setSelectedReport(res.report);
      setDeviceModalTarget(null);
      setDevicePassword('');
      setDevicePhrase('');
      setSection('reports');
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMsg(null);
    }
  }

  async function handleRecoverJournal() {
    setErrorMsg(null);
    setBusyMsg('Recuperando transações interrompidas no Write-Ahead Journal...');
    try {
      const res = await vaultApi.zeroTraceRecoverJournal(session.vaultId, session.sessionToken);
      setJournal(res.journal);
      setBusyMsg(`Recuperação concluída: ${res.recoveredCount} transação(ões) finalizada(s).`);
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  async function handleRunIndependentTests() {
    setRunningTests(true);
    try {
      const res = await runIndependentZeroTraceTests();
      setTestResults(res);
    } finally {
      setRunningTests(false);
    }
  }

  async function handleSaveDefensePolicy(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setBusyMsg('Atualizando política de temporizador 24h, anti-invasão e blindagem...');
    try {
      const updated = await VaultManager.updateDefensePolicy(session, {
        autoDestroyOnMaxAttempts,
        maxFailedAttempts,
        inactivityDaysLimit: 0,
        lockedInactivityHoursLimit,
        autoDestroyOnIntrusion,
        reactiveLayeringEnabled,
        wipeWholeVaultOnTrigger: true,
      });
      onSessionChange(updated);
      setBusyMsg('Política de defesa QuantumShield salva e registrada na auditoria.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  async function handleSimulateIntrusion() {
    setErrorMsg(null);
    setBusyMsg('Aplicando Defesa Hidra (+2 camadas ML-KEM-1024 + AES-256-GCM)...');
    try {
      const res = await VaultManager.simulateIntrusionDefense(session);
      onSessionChange(res.updatedSession);
      setBusyMsg(
        res.addedLayers > 0
          ? `Defesa Hidra acionada: +${res.addedLayers} camadas ML-KEM-1024 + AES-256-GCM empilhadas (camadas ativas no catálogo: ${res.totalReactiveLayers}).`
          : 'Limite máximo de camadas reativas atingido para este cofre.'
      );
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  async function handleConfirmPanicWipe(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setBusyMsg('Executando limpeza total sem rastros no dispositivo e no repositório...');
    try {
      const res = await VaultManager.panicWipeDeviceAndVault(
        session,
        panicPassword,
        panicPhrase
      );
      setPanicPassword('');
      setPanicPhrase('');
      setPanicModalOpen(false);
      setPanicResult(res);
    } catch (err) {
      setErrorMsg((err as Error).message);
    } finally {
      setBusyMsg(null);
    }
  }

  async function handleSaveDuressPassword(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setBusyMsg('Configurando senha de coação (pânico silencioso)...');
    try {
      const updated = await VaultManager.configureDuressPassword(
        session,
        duressCurrentMaster,
        duressNewPassword,
        false
      );
      onSessionChange(updated);
      setDuressCurrentMaster('');
      setDuressNewPassword('');
      setBusyMsg('Senha de coação ativada. Digitá-la no desbloqueio autodestrói o cofre sem rastros.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  async function handleClearDuressPassword() {
    setErrorMsg(null);
    setBusyMsg('Removendo senha de coação...');
    try {
      const updated = await VaultManager.configureDuressPassword(
        session,
        duressCurrentMaster,
        '',
        true
      );
      onSessionChange(updated);
      setDuressCurrentMaster('');
      setDuressNewPassword('');
      setBusyMsg('Senha de coação removida.');
    } catch (err) {
      setErrorMsg((err as Error).message);
    }
  }

  if (panicResult) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-sm font-medium text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="w-5 h-5 shrink-0" />
            <span>Autodestruição e Limpeza Total Concluídas Sem Rastros</span>
          </div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
            Dispositivo e Cofre Limpos Permanentemente
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            O diretório completo do cofre foi expurgado no servidor e todos os armazenamentos locais do navegador foram varridos. Nenhuma chave ou arquivo permanece recuperável.
          </p>
        </div>

        <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono space-y-1.5">
          <div>Arquivos e diretórios removidos no servidor: {panicResult.removedPaths}</div>
          <div>Caches locais limpos: {panicResult.clientTraces.clearedCaches}</div>
          <div>Bancos IndexedDB removidos: {panicResult.clientTraces.clearedDatabases}</div>
          <div>Armazenamento local / sessão zerados: {panicResult.clientTraces.clearedStorage ? 'Sim' : 'Parcial'}</div>
        </div>

        <div className="flex justify-end">
          <button
            type="button"
            onClick={onVaultDestroyed}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 text-white dark:text-slate-900 rounded-lg cursor-pointer"
          >
            <span>Concluir e Sair Sem Rastros</span>
          </button>
        </div>
      </div>
    );
  }

  if (destroyedReport) {
    return (
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 sm:p-8 space-y-6">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-sm font-medium text-emerald-700 dark:text-emerald-400">
            <ShieldCheck className="w-5 h-5 shrink-0" />
            <span>Chaves do Cofre Destruídas Permanentemente (NIST SP 800-88 Rev. 2 Purge)</span>
          </div>
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100">
            Relatório Final de Destruição Criptográfica
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Todas as DEKs AES-256-GCM, o chaveiro ML-KEM-1024 / ML-DSA-87 e os metadados cifrados foram destruídos e zeroizados da memória. Baixe este comprovante antes de encerrar a sessão.
          </p>
        </div>

        <div className="p-4 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono space-y-1.5">
          <div>Relatório: {destroyedReport.reportId}</div>
          <div>Padrão: {destroyedReport.standard} · Método: {destroyedReport.nistMethod}</div>
          <div>Resultado: {destroyedReport.outcomeStatus}</div>
          <div>SHA-256 do Relatório: {destroyedReport.reportSha256}</div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-4">
          <button
            type="button"
            onClick={() => downloadSanitizationReport(destroyedReport)}
            className="inline-flex items-center gap-2 px-4 py-2.5 text-sm font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 cursor-pointer"
          >
            <Download className="w-4 h-4" />
            <span>Baixar Relatório NIST SP 800-88 (.json)</span>
          </button>

          <button
            type="button"
            onClick={onVaultDestroyed}
            className="inline-flex items-center gap-2 px-5 py-2.5 text-sm font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 text-white dark:text-slate-900 rounded-lg cursor-pointer"
          >
            <span>Concluir e Encerrar Sessão</span>
          </button>
        </div>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Cabeçalho */}
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
            Quantum Zero Trace — Sanitização e Destruição Criptográfica
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Conformidade NIST SP 800-88 Rev. 2 para exclusão criptográfica individual, destruição de chaveiro e inspeção de dispositivos NVMe/ATA.
          </p>
        </div>

        <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg overflow-x-auto shrink-0">
          {(
            [
              { id: 'erasure', label: 'Exclusão Criptográfica' },
              { id: 'defense', label: 'Blindagem e Autodestruição' },
              { id: 'devices', label: 'Dispositivos' },
              { id: 'reports', label: 'Relatórios e Journal' },
              { id: 'tests', label: 'Testes Independentes' },
            ] as const
          ).map((t) => (
            <button
              key={t.id}
              type="button"
              onClick={() => setSection(t.id)}
              className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                section === t.id
                  ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                  : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {t.label}
            </button>
          ))}
        </div>
      </div>

      {/* Alerta de Journal Incompleto */}
      {incompleteJournal.length > 0 && (
        <div className="p-4 rounded-xl border border-amber-300 dark:border-amber-800 bg-amber-50 dark:bg-amber-950/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 text-sm text-amber-800 dark:text-amber-300">
            <AlertTriangle className="w-5 h-5 shrink-0" />
            <span>
              Detectada(s) {incompleteJournal.length} operação(ões) de sanitização interrompida(s) no journal.
            </span>
          </div>
          <button
            type="button"
            onClick={() => void handleRecoverJournal()}
            className="px-3.5 py-2 text-xs font-medium bg-amber-700 hover:bg-amber-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
          >
            Completar Recuperação Agora
          </button>
        </div>
      )}

      {busyMsg && (
        <div className="p-3.5 rounded-lg border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/40 text-sm text-blue-800 dark:text-blue-200">
          {busyMsg}
        </div>
      )}

      {errorMsg && (
        <div className="p-3.5 rounded-lg border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-sm text-red-700 dark:text-red-300">
          {errorMsg}
        </div>
      )}

      {/* SEÇÃO 1: EXCLUSÃO CRIPTOGRÁFICA INDIVIDUAL E DESTRUIÇÃO DO COFRE */}
      {section === 'erasure' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <section className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-200 dark:border-slate-800 space-y-1">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Exclusão Criptográfica Individual (NIST Purge)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                Remove a DEK AES-256-GCM e o encapsulamento ML-KEM-1024 exclusivos do arquivo, tornando blocos residuais ou remapeados matematicamente irrecuperáveis.
              </p>
            </div>

            {session.metadata.files.length === 0 ? (
              <div className="p-10 text-center text-sm text-slate-500 dark:text-slate-400">
                Nenhum arquivo armazenado no momento. Envie arquivos na aba Arquivos e Metadados para executar exclusões individuais.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800">
                {session.metadata.files.map((file) => (
                  <div
                    key={file.id}
                    className="p-4 flex items-center justify-between gap-4 hover:bg-slate-50 dark:hover:bg-slate-800/40"
                  >
                    <div className="min-w-0 space-y-1">
                      <div className="text-sm font-medium text-slate-900 dark:text-slate-100 truncate">
                        {file.name}
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {formatBytes(file.sizeBytes)} · Chave v{file.keyVersion} · SHA {file.sha256Hex.slice(0, 12)}…
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() => {
                        setPendingFileErase(file);
                        setFileEraseConfirmed(false);
                      }}
                      className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium border border-red-300 dark:border-red-900/70 text-red-700 dark:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/40 rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                      <span>Purgar Chave</span>
                    </button>
                  </div>
                ))}
              </div>
            )}
          </section>

          <section className="lg:col-span-5 space-y-6">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Destruição Total das Chaves do Cofre
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Destrói irreversivelmente o chaveiro ML-KEM-1024/ML-DSA-87, a KEK derivada e todas as DEKs do cofre. Exige autorização administrativa (senha mestra) e confirmação explícita.
                </p>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 space-y-1">
                <div>Arquivos expostos ao expurgo: <span className="font-mono text-slate-900 dark:text-slate-100">{session.metadata.files.length}</span></div>
                <div>Snapshots no servidor: <span className="font-mono text-slate-900 dark:text-slate-100">{session.envelope.snapshots.length}</span></div>
              </div>

              <button
                type="button"
                onClick={() => {
                  setDestroyPassword('');
                  setDestroyPhrase('');
                  setDestroyModalOpen(true);
                }}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium bg-red-700 hover:bg-red-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Flame className="w-4 h-4" />
                <span>Destruir Chaves do Cofre</span>
              </button>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Regra NIST SP 800-88 Rev. 2 para SSD / NVMe
              </h3>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                {evaluateSsdOverwritePolicy('SSD/NVMe').advisory}
              </p>
            </div>
          </section>
        </div>
      )}

      {/* SEÇÃO 1B: BLINDAGEM HIDRA (+2 CAMADAS PQC), E2EE POR COMPONENTE E AUTODESTRUIÇÃO */}
      {section === 'defense' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <section className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
            <div className="space-y-1">
              <div className="flex items-center gap-2 text-xs font-mono text-blue-700 dark:text-blue-400">
                <Layers className="w-4 h-4 shrink-0" />
                <span>QUANTUMSHIELD · DEFESA HIDRA PÓS-QUÂNTICA</span>
              </div>
              <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                Blindagem Reativa (+2 Camadas PQC por Tentativa de Quebra)
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Cada tentativa inválida de desbloqueio ou ataque aplica automaticamente +2 novos envelopes ML-KEM-1024 + AES-256-GCM sobre o catálogo e todos os arquivos. Todos os componentes do programa (Chaveiro, Metadados, Arquivos, Auditoria e Backups) permanecem selados ponta a ponta.
              </p>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-4 border-y border-slate-200 dark:border-slate-800 py-4 text-xs">
              <div className="space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Temporizador Bloqueado</div>
                <div className="text-lg font-semibold font-mono text-slate-900 dark:text-slate-100">
                  {(session.envelope.defensePolicy?.lockedInactivityHoursLimit ?? 24) > 0
                    ? `${session.envelope.defensePolicy?.lockedInactivityHoursLimit ?? 24}h`
                    : 'Off'}
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Camadas Hidra Ativas</div>
                <div className="text-lg font-semibold font-mono text-slate-900 dark:text-slate-100">
                  {session.envelope.metadataOnionLayers?.length ?? 0} ({session.envelope.defensePolicy?.reactiveLayersAdded ?? 0} acum.)
                </div>
              </div>
              <div className="space-y-1">
                <div className="text-slate-500 dark:text-slate-400">Falhas Registradas</div>
                <div className="text-lg font-semibold font-mono text-slate-900 dark:text-slate-100">
                  {session.envelope.defensePolicy?.failedAttempts ?? 0} / {session.envelope.defensePolicy?.maxFailedAttempts ?? 3}
                </div>
              </div>
            </div>

            <form onSubmit={handleSaveDefensePolicy} className="space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Limite de Tentativas Antes de Deletar Tudo
                  </label>
                  <select
                    value={maxFailedAttempts}
                    onChange={(e) => setMaxFailedAttempts(Number(e.target.value))}
                    className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value={1}>1 tentativa incorreta</option>
                    <option value={2}>2 tentativas incorretas</option>
                    <option value={3}>3 tentativas incorretas (Padrão)</option>
                  </select>
                </div>

                <div className="space-y-1.5">
                  <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                    Temporizador Quando Bloqueado
                  </label>
                  <select
                    value={lockedInactivityHoursLimit}
                    onChange={(e) => setLockedInactivityHoursLimit(Number(e.target.value))}
                    className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                  >
                    <option value={24}>24 horas bloqueado sem desbloqueio (Padrão)</option>
                    <option value={12}>12 horas bloqueado sem desbloqueio</option>
                    <option value={6}>6 horas bloqueado sem desbloqueio</option>
                    <option value={1}>1 hora bloqueado sem desbloqueio</option>
                    <option value={0}>Desativado</option>
                  </select>
                </div>
              </div>

              <div className="space-y-2.5 text-xs text-slate-700 dark:text-slate-300">
                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={reactiveLayeringEnabled}
                    onChange={(e) => setReactiveLayeringEnabled(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    Ativar Defesa Hidra (+2 camadas ML-KEM-1024 + AES-256-GCM sobre metadados e arquivos a cada erro de senha).
                  </span>
                </label>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoDestroyOnMaxAttempts}
                    onChange={(e) => setAutoDestroyOnMaxAttempts(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    Deletar tudo sem rastros ao errar a senha {maxFailedAttempts}x ou ao zerar o temporizador de {lockedInactivityHoursLimit}h bloqueado.
                  </span>
                </label>

                <label className="flex items-start gap-2.5 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={autoDestroyOnIntrusion}
                    onChange={(e) => setAutoDestroyOnIntrusion(e.target.checked)}
                    className="mt-0.5"
                  />
                  <span>
                    Deletar tudo imediatamente ao tentar invadir ou quebrar o programa (adulteração de assinatura, Proof-of-Work, repetição ou injeção).
                  </span>
                </label>
              </div>

              <div className="flex flex-wrap items-center gap-3 pt-2">
                <button
                  type="submit"
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Shield className="w-3.5 h-3.5" />
                  <span>Salvar Política de Proteção</span>
                </button>

                <button
                  type="button"
                  onClick={() => void handleSimulateIntrusion()}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <Layers className="w-3.5 h-3.5" />
                  <span>Simular Tentativa de Quebra (+2 Camadas PQC)</span>
                </button>
              </div>
            </form>
          </section>

          <section className="lg:col-span-5 space-y-6">
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
              <div className="space-y-1">
                <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                  Autodestruição Imediata Sem Rastros
                </h2>
                <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                  Aciona imediatamente a eliminação total do cofre no servidor e limpa todos os caches, bancos locais, armazenamento de sessão e service workers deste dispositivo, sem deixar vestígios recuperáveis.
                </p>
              </div>

              <button
                type="button"
                onClick={() => {
                  setPanicPassword('');
                  setPanicPhrase('');
                  setPanicModalOpen(true);
                }}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 text-sm font-medium bg-red-700 hover:bg-red-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Flame className="w-4 h-4" />
                <span>Autodestruir Tudo Sem Rastros</span>
              </button>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Senha de Coação (Pânico Silencioso)
                </h3>
                <span className="text-xs font-mono text-slate-600 dark:text-slate-300">
                  {session.envelope.duressConfigured ? 'Ativa' : 'Inativa'}
                </span>
              </div>
              <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
                Se for forçado a abrir o cofre, digite esta senha alternativa na tela de login para destruir o cofre e os vestígios locais silenciosamente.
              </p>

              <form onSubmit={handleSaveDuressPassword} className="space-y-3">
                <input
                  type="password"
                  value={duressCurrentMaster}
                  onChange={(e) => setDuressCurrentMaster(e.target.value)}
                  placeholder="Senha mestra atual (autorização)"
                  className="w-full h-9 px-3 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <input
                  type="password"
                  value={duressNewPassword}
                  onChange={(e) => setDuressNewPassword(e.target.value)}
                  placeholder="Nova senha de coação (mín. 8 caracteres)"
                  className="w-full h-9 px-3 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
                />
                <div className="flex flex-wrap gap-2">
                  <button
                    type="submit"
                    disabled={!duressCurrentMaster || duressNewPassword.length < 8}
                    className="flex-1 px-3 py-2 text-xs font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 disabled:opacity-40 text-white dark:text-slate-900 rounded-lg cursor-pointer"
                  >
                    {session.envelope.duressConfigured ? 'Atualizar Senha de Coação' : 'Ativar Senha de Coação'}
                  </button>
                  {session.envelope.duressConfigured && (
                    <button
                      type="button"
                      disabled={!duressCurrentMaster}
                      onClick={() => void handleClearDuressPassword()}
                      className="px-3 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 disabled:opacity-40 rounded-lg text-slate-700 dark:text-slate-200 cursor-pointer"
                    >
                      Remover
                    </button>
                  )}
                </div>
              </form>
            </div>

            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-2.5 text-xs text-slate-600 dark:text-slate-400">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Cifragem Ponta a Ponta por Componente
              </div>
              <p>Chaveiro: Argon2id + HKDF-SHA256 + AES-256-GCM (zero-knowledge)</p>
              <p>Arquivos: DEK AES-256-GCM + blocos 4 KiB + ML-KEM-1024 + ML-DSA-87</p>
              <p>Metadados e Auditoria: AES-256-GCM + cadeia SHA-256 + ML-DSA-87</p>
              <p>Camadas Reativas: empilhamento LIFO + PoW adaptativo QuantumShield</p>
            </div>
          </section>
        </div>
      )}

      {/* SEÇÃO 2: DETECÇÃO DE DISPOSITIVOS E SANITIZAÇÃO DE UNIDADE */}
      {section === 'devices' && (
        <div className="space-y-6">
          <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1 text-xs text-slate-600 dark:text-slate-400">
              <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Ambiente de Execução e Ferramentas de Hardware
              </div>
              <div className="font-mono">
                SO: {deviceInfo?.platform ?? 'Consultando...'} · Privilégio Admin:{' '}
                {deviceInfo?.isPrivilegedAdmin ? 'Sim (UID 0)' : `Não (UID ${deviceInfo?.processUid ?? 'N/A'})`} · nvme-cli:{' '}
                {deviceInfo?.tools.nvmeCliAvailable ? 'Presente' : 'Ausente'} · hdparm:{' '}
                {deviceInfo?.tools.hdparmAvailable ? 'Presente' : 'Ausente'}
              </div>
            </div>

            <button
              type="button"
              onClick={() => void loadZeroTraceState()}
              disabled={loadingDevices}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${loadingDevices ? 'animate-spin' : ''}`} />
              <span>Reinspecionar Dispositivos</span>
            </button>
          </div>

          {storageInfo && (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-5 space-y-2">
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Volume Ativo de Instalação: {storageInfo.mediaKind} · {storageInfo.deviceModel}
                </div>
                <span className="text-xs font-mono text-emerald-700 dark:text-emerald-400">
                  {storageInfo.filesystemType} ({storageInfo.mountPoint})
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs font-mono text-slate-600 dark:text-slate-400 pt-1">
                <div>Total do Volume: {formatBytes(storageInfo.totalBytes)}</div>
                <div>Disponível para Cofres: {formatBytes(storageInfo.availableBytes)}</div>
                <div>Pasta Opaca: {storageInfo.vaultRelativeDir ?? 'vault_data'} ({formatBytes(storageInfo.currentVaultBytes)})</div>
              </div>
            </div>
          )}

          {!deviceInfo || deviceInfo.devices.length === 0 ? (
            <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-8 text-center space-y-2">
              <HardDrive className="w-7 h-7 text-slate-400 mx-auto" />
              <p className="text-sm font-medium text-slate-900 dark:text-slate-100">
                Nenhum dispositivo de bloco físico direto exposto ao processo
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-xl mx-auto">
                Em ambientes virtualizados ou contêineres isolados sem acesso a /sys/block, comandos físicos NVMe Sanitize / ATA Secure Erase não podem ser comprovados. Utilize Exclusão Criptográfica nas chaves do cofre.
              </p>
            </div>
          ) : (
            <div className="space-y-4">
              {deviceInfo.devices.map((dev) => (
                <div
                  key={dev.id}
                  className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
                >
                  <div className="flex flex-col md:flex-row md:items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 text-base font-semibold text-slate-900 dark:text-slate-100">
                        <HardDrive className="w-4 h-4 text-slate-500 shrink-0" />
                        <span>{dev.devicePath}</span>
                        <span className="text-sm font-normal text-slate-500 dark:text-slate-400">
                          · {dev.model}
                        </span>
                      </div>
                      <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                        {dev.mediaKind} · Transporte {dev.transport} · {formatBytes(dev.sizeBytes)} ·{' '}
                        {dev.isMounted ? `Montado (${dev.mountPoints.join(', ')})` : 'Desmontado'}
                      </div>
                    </div>

                    <div className="text-xs font-medium whitespace-nowrap">
                      {dev.canProveSanitization ? (
                        <span className="inline-flex items-center gap-1.5 text-emerald-700 dark:text-emerald-400">
                          <ShieldCheck className="w-4 h-4" />
                          Comprovação de Hardware Elegível
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 text-amber-700 dark:text-amber-400">
                          <ShieldAlert className="w-4 h-4" />
                          Sanitização Física Não Comprovável Neste Ambiente
                        </span>
                      )}
                    </div>
                  </div>

                  {dev.nonProvableReasons.length > 0 && (
                    <div className="p-3.5 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-400 space-y-1">
                      <div className="font-medium text-slate-800 dark:text-slate-200">
                        Motivos de impossibilidade / bloqueio de comprovação:
                      </div>
                      <ul className="list-disc pl-4 space-y-0.5">
                        {dev.nonProvableReasons.map((r, i) => (
                          <li key={i}>{r}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  <div className="overflow-x-auto border border-slate-200 dark:border-slate-800 rounded-lg">
                    <table className="w-full text-left border-collapse text-xs">
                      <thead>
                        <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                          <th className="py-2.5 px-3">Operação</th>
                          <th className="py-2.5 px-3">NIST</th>
                          <th className="py-2.5 px-3">Estado</th>
                          <th className="py-2.5 px-3">Diagnóstico</th>
                          <th className="py-2.5 px-3 text-right">Ação</th>
                        </tr>
                      </thead>
                      <tbody className="divide-y divide-slate-200 dark:divide-slate-800">
                        {dev.capabilities.map((cap) => (
                          <tr key={cap.operation}>
                            <td className="py-2.5 px-3 font-medium text-slate-900 dark:text-slate-100 whitespace-nowrap">
                              {cap.label}
                            </td>
                            <td className="py-2.5 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                              {cap.nistCategory}
                            </td>
                            <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                              {cap.supportStatus}
                            </td>
                            <td className="py-2.5 px-3 text-slate-600 dark:text-slate-400">
                              {cap.reason}
                            </td>
                            <td className="py-2.5 px-3 text-right whitespace-nowrap">
                              {cap.operation !== 'CRYPTOGRAPHIC_ERASE' ? (
                                <button
                                  type="button"
                                  onClick={() => {
                                    setDevicePassword('');
                                    setDevicePhrase('');
                                    setDeviceModalTarget({
                                      device: dev,
                                      operation: cap.operation,
                                    });
                                  }}
                                  className="px-2.5 py-1 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-md hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 cursor-pointer"
                                >
                                  Auditar / Solicitar
                                </button>
                              ) : (
                                <button
                                  type="button"
                                  onClick={() => setSection('erasure')}
                                  className="px-2.5 py-1 text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline cursor-pointer"
                                >
                                  Usar no Cofre
                                </button>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* SEÇÃO 3: RELATÓRIOS NIST SP 800-88 REV. 2 E JOURNAL */}
      {section === 'reports' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          <div className="lg:col-span-5 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
            <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Relatórios Emitidos ({reports.length})
              </h2>
              <span className="text-xs font-mono text-slate-500 dark:text-slate-400">
                Journal: {journal.length}
              </span>
            </div>

            {reports.length === 0 ? (
              <div className="p-8 text-center text-xs text-slate-500 dark:text-slate-400">
                Nenhum relatório de sanitização gerado ainda para este cofre.
              </div>
            ) : (
              <div className="divide-y divide-slate-200 dark:divide-slate-800 max-h-[480px] overflow-y-auto">
                {reports.map((rep) => (
                  <button
                    key={rep.reportId}
                    type="button"
                    onClick={() => setSelectedReport(rep)}
                    className={`w-full text-left p-4 space-y-1 transition-colors cursor-pointer ${
                      selectedReport?.reportId === rep.reportId
                        ? 'bg-blue-50 dark:bg-blue-950/40'
                        : 'hover:bg-slate-50 dark:hover:bg-slate-800/40'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {rep.targetDescription}
                      </span>
                      <span
                        className={`font-mono shrink-0 ${
                          rep.proven
                            ? 'text-emerald-700 dark:text-emerald-400'
                            : 'text-amber-700 dark:text-amber-400'
                        }`}
                      >
                        {rep.proven ? 'COMPROVADO' : 'NÃO COMPROVADO'}
                      </span>
                    </div>
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {rep.scope} · {rep.nistMethod} · {new Date(rep.executedAt).toLocaleString('pt-BR')}
                    </div>
                  </button>
                ))}
              </div>
            )}
          </div>

          <div className="lg:col-span-7 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
            {!selectedReport ? (
              <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
                Selecione um relatório à esquerda para inspecionar as evidências, riscos residuais e assinatura criptográfica.
              </div>
            ) : (
              <>
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
                  <div className="space-y-1">
                    <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
                      {selectedReport.standard} · {selectedReport.reportId}
                    </div>
                    <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
                      {selectedReport.targetDescription}
                    </h2>
                  </div>

                  <button
                    type="button"
                    onClick={() => downloadSanitizationReport(selectedReport)}
                    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Baixar JSON</span>
                  </button>
                </div>

                {reportCheck && (
                  <div className="p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono flex flex-wrap gap-4">
                    <span className={reportCheck.hashValid ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600'}>
                      SHA-256: {reportCheck.hashValid ? 'Íntegro' : 'Inválido'}
                    </span>
                    <span>
                      ML-DSA-87:{' '}
                      {reportCheck.signatureValid === null
                        ? 'Evento de sistema'
                        : reportCheck.signatureValid
                        ? 'Assinatura Válida'
                        : 'Assinatura Inválida'}
                    </span>
                    <span className={reportCheck.noSecretsLeaked ? 'text-emerald-700 dark:text-emerald-400' : 'text-red-600'}>
                      Sem Vazamento de Chaves: {reportCheck.noSecretsLeaked ? 'Verificado' : 'Falha'}
                    </span>
                  </div>
                )}

                <div className="space-y-2 text-xs">
                  <div className="font-semibold text-slate-900 dark:text-slate-100">
                    Etapas Executadas
                  </div>
                  <ul className="list-disc pl-4 space-y-1 text-slate-600 dark:text-slate-300">
                    {selectedReport.stepsExecuted.map((s, i) => (
                      <li key={i}>{s}</li>
                    ))}
                  </ul>
                </div>

                {selectedReport.unverifiedOrBlockedFactors.length > 0 && (
                  <div className="space-y-2 text-xs p-3.5 rounded-lg border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 text-amber-900 dark:text-amber-200">
                    <div className="font-semibold">Fatores Não Comprovados / Ressalvas</div>
                    <ul className="list-disc pl-4 space-y-1">
                      {selectedReport.unverifiedOrBlockedFactors.map((f, i) => (
                        <li key={i}>{f}</li>
                      ))}
                    </ul>
                  </div>
                )}

                <div className="space-y-1.5 text-xs text-slate-600 dark:text-slate-400 border-t border-slate-200 dark:border-slate-800 pt-4">
                  <div>
                    <strong className="text-slate-800 dark:text-slate-200">Blocos Remapeados e Over-Provisioning:</strong>{' '}
                    {selectedReport.residualExposure.remappedAndOverprovisionedBlocks}
                  </div>
                  <div>
                    <strong className="text-slate-800 dark:text-slate-200">Backups e Snapshots:</strong>{' '}
                    {selectedReport.residualExposure.externalBackupsWarning}
                  </div>
                  <div>
                    <strong className="text-slate-800 dark:text-slate-200">Recuperação Shamir:</strong>{' '}
                    {selectedReport.residualExposure.shamirSharesWarning}
                  </div>
                </div>
              </>
            )}
          </div>
        </div>
      )}

      {/* SEÇÃO 4: TESTES INDEPENDENTES */}
      {section === 'tests' && (
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Suíte de Verificação Independente (Zero Trace)
              </h2>
              <p className="text-xs text-slate-600 dark:text-slate-400">
                Valida chaves por arquivo, irrecuperabilidade pós-purge, rejeição de sobrescrita em SSD, recuperação de journal e assinatura de relatórios.
              </p>
            </div>

            <button
              type="button"
              onClick={() => void handleRunIndependentTests()}
              disabled={runningTests}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-4 h-4" />
              <span>{runningTests ? 'Executando testes...' : 'Executar Suíte Completa'}</span>
            </button>
          </div>

          {testResults.length === 0 ? (
            <div className="p-8 text-center border border-dashed border-slate-200 dark:border-slate-800 rounded-lg text-sm text-slate-500 dark:text-slate-400">
              Clique em "Executar Suíte Completa" para rodar os 15 testes independentes em memória.
            </div>
          ) : (
            <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg">
              {testResults.map((t) => (
                <div
                  key={t.id}
                  className="p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
                >
                  <div className="space-y-1">
                    <div className="flex items-center gap-2 text-sm font-medium text-slate-900 dark:text-slate-100">
                      {t.passed ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-600 shrink-0" />
                      ) : (
                        <ShieldAlert className="w-4 h-4 text-red-600 shrink-0" />
                      )}
                      <span className="font-mono text-xs text-slate-500">{t.id}</span>
                      <span>{t.name}</span>
                    </div>
                    <p className="text-xs text-slate-600 dark:text-slate-400 pl-6">
                      {t.details}
                    </p>
                  </div>
                  <span className="text-xs font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                    {t.durationMs} ms
                  </span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* MODAL: CONFIRMAÇÃO EXPLÍCITA DE EXCLUSÃO CRIPTOGRÁFICA INDIVIDUAL */}
      {pendingFileErase && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleConfirmFileErase}
            className="w-full max-w-md bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Confirmar Exclusão Criptográfica
              </h2>
              <button
                type="button"
                onClick={() => setPendingFileErase(null)}
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-sm text-slate-600 dark:text-slate-400">
              A chave DEK AES-256-GCM e o encapsulamento ML-KEM-1024 de{' '}
              <strong className="text-slate-900 dark:text-slate-100">{pendingFileErase.name}</strong>{' '}
              serão destruídos permanentemente. Esta operação não pode ser desfeita.
            </p>

            <label className="flex items-start gap-2.5 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={fileEraseConfirmed}
                onChange={(e) => setFileEraseConfirmed(e.target.checked)}
                className="mt-0.5"
              />
              <span>
                Confirmo explicitamente a destruição irreversível da chave deste arquivo e entendo que snapshots anteriores preservam apenas cópias cifradas separadas.
              </span>
            </label>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setPendingFileErase(null)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={!fileEraseConfirmed}
                className="px-4 py-2 text-xs font-medium bg-red-700 hover:bg-red-800 disabled:opacity-40 text-white rounded-lg cursor-pointer"
              >
                Executar Purge Criptográfico
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: DESTRUIÇÃO TOTAL DAS CHAVES DO COFRE */}
      {destroyModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleConfirmVaultDestroy}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-red-700 dark:text-red-400">
                Autorização Administrativa — Destruir Chaves do Cofre
              </h2>
              <button
                type="button"
                onClick={() => setDestroyModalOpen(false)}
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Esta operação torna permanentemente irrecuperáveis todos os {session.metadata.files.length} arquivo(s), metadados e chaves ML-KEM-1024 / ML-DSA-87 do cofre <strong>{session.vaultName}</strong>.
            </p>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Senha Mestra (Autorização Administrativa)
              </label>
              <input
                type="password"
                value={destroyPassword}
                onChange={(e) => setDestroyPassword(e.target.value)}
                placeholder="Digite a senha mestra atual"
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Digite <code className="font-mono text-red-600 dark:text-red-400">DESTRUIR-{session.vaultId}</code> para confirmar
              </label>
              <input
                type="text"
                value={destroyPhrase}
                onChange={(e) => setDestroyPhrase(e.target.value)}
                placeholder={`DESTRUIR-${session.vaultId}`}
                className="w-full h-10 px-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <label className="flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={destroyIncludeSnapshots}
                onChange={(e) => setDestroyIncludeSnapshots(e.target.checked)}
              />
              <span>Incluir snapshots armazenados no servidor na destruição</span>
            </label>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setDestroyModalOpen(false)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={!destroyPassword || destroyPhrase !== `DESTRUIR-${session.vaultId}`}
                className="px-4 py-2 text-xs font-medium bg-red-700 hover:bg-red-800 disabled:opacity-40 text-white rounded-lg cursor-pointer"
              >
                Confirmar Destruição Irreversível
              </button>
            </div>
          </form>
        </div>
      )}

      {/* MODAL: AVALIAÇÃO / SOLICITAÇÃO DE SANITIZAÇÃO DE UNIDADE */}
      {deviceModalTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleConfirmDeviceSanitize}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Auditar Sanitização de Dispositivo — {deviceModalTarget.device.devicePath}
              </h2>
              <button
                type="button"
                onClick={() => setDeviceModalTarget(null)}
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Operação solicitada: <code className="font-mono">{deviceModalTarget.operation}</code>. Caso o sistema não possa executar com segurança ou comprovar o comando no firmware, o bloqueio preventivo será aplicado e um relatório honesto <strong>NAO_COMPROVADO</strong> será emitido.
            </p>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Senha Mestra (Autorização Administrativa)
              </label>
              <input
                type="password"
                value={devicePassword}
                onChange={(e) => setDevicePassword(e.target.value)}
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Digite <code className="font-mono">SANITIZAR-{deviceModalTarget.device.id}</code> para confirmar
              </label>
              <input
                type="text"
                value={devicePhrase}
                onChange={(e) => setDevicePhrase(e.target.value)}
                placeholder={`SANITIZAR-${deviceModalTarget.device.id}`}
                className="w-full h-10 px-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setDeviceModalTarget(null)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={!devicePassword || devicePhrase !== `SANITIZAR-${deviceModalTarget.device.id}`}
                className="px-4 py-2 text-xs font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-40 text-white rounded-lg cursor-pointer"
              >
                Verificar e Gerar Relatório
              </button>
            </div>
          </form>
        </div>
      )}
      {/* MODAL: AUTODESTRUIÇÃO TOTAL SEM RASTROS (PANIC WIPE) */}
      {panicModalOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/60 flex items-center justify-center p-4">
          <form
            onSubmit={handleConfirmPanicWipe}
            className="w-full max-w-lg bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4"
          >
            <div className="flex items-center justify-between gap-4">
              <h2 className="text-base font-semibold text-red-700 dark:text-red-400">
                Confirmar Autodestruição Total Sem Rastros
              </h2>
              <button
                type="button"
                onClick={() => setPanicModalOpen(false)}
                className="p-1 text-slate-500 hover:text-slate-900 dark:hover:text-slate-100 cursor-pointer"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <p className="text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
              Esta ação apaga permanentemente todos os arquivos, chaves, relatórios, snapshots e histórico do cofre <strong>{session.vaultName}</strong> no servidor e limpa todos os dados locais do navegador neste dispositivo.
            </p>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Senha Mestra (Autorização Administrativa)
              </label>
              <input
                type="password"
                value={panicPassword}
                onChange={(e) => setPanicPassword(e.target.value)}
                placeholder="Digite a senha mestra atual"
                className="w-full h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="space-y-1.5">
              <label className="block text-xs font-medium text-slate-700 dark:text-slate-300">
                Digite <code className="font-mono text-red-600 dark:text-red-400">LIMPAR-{session.vaultId}</code> para confirmar
              </label>
              <input
                type="text"
                value={panicPhrase}
                onChange={(e) => setPanicPhrase(e.target.value)}
                placeholder={`LIMPAR-${session.vaultId}`}
                className="w-full h-10 px-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
              />
            </div>

            <div className="flex justify-end gap-3 pt-2">
              <button
                type="button"
                onClick={() => setPanicModalOpen(false)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg text-slate-700 dark:text-slate-200 cursor-pointer"
              >
                Cancelar
              </button>
              <button
                type="submit"
                disabled={!panicPassword || panicPhrase !== `LIMPAR-${session.vaultId}`}
                className="px-4 py-2 text-xs font-medium bg-red-700 hover:bg-red-800 disabled:opacity-40 text-white rounded-lg cursor-pointer"
              >
                Limpar Tudo Sem Rastros
              </button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
