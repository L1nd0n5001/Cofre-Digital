import React, { useState } from 'react';
import {
  Check,
  Copy,
  KeyRound,
  RefreshCw,
  ShieldCheck,
  Split,
} from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import type { UnlockedVaultSession } from '../Gerenciador/types';
import { reconstructSecretShamir, type RecoveryShare } from '../../Chaves/Recuperacao';
import { sha256Hex } from '../../Criptografia/utils';

interface KeyManagementViewProps {
  session: UnlockedVaultSession;
  onSessionChange: (next: UnlockedVaultSession) => void;
}

export const KeyManagementView: React.FC<KeyManagementViewProps> = ({
  session,
  onSessionChange,
}) => {
  const [rotating, setRotating] = useState(false);
  const [rotateStatus, setRotateStatus] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<'kem' | 'dsa' | number | null>(null);

  // Gerador Shamir
  const [threshold, setThreshold] = useState(3);
  const [totalShares, setTotalShares] = useState(5);
  const [generatedShares, setGeneratedShares] = useState<RecoveryShare[]>([]);
  const [generatingShares, setGeneratingShares] = useState(false);

  // Teste de reconstrução Shamir
  const [testInput, setTestInput] = useState('');
  const [testResult, setTestResult] = useState<{
    valid: boolean;
    message: string;
  } | null>(null);

  async function handleRotateKeys() {
    setRotateStatus(null);
    setRotating(true);
    try {
      const updated = await VaultManager.rotateVaultKeys(session);
      onSessionChange(updated);
      setRotateStatus(
        `Chaves rotacionadas para v${updated.keyring.keyVersion}. Todas as DEKs foram re-encapsuladas com a nova chave ML-KEM-1024.`
      );
    } catch (err) {
      setRotateStatus(`Erro na rotação: ${(err as Error).message}`);
    } finally {
      setRotating(false);
    }
  }

  async function handleGenerateShares() {
    setGeneratingShares(true);
    try {
      const { shares, updatedSession } = await VaultManager.generateRecoveryShares(
        session,
        threshold,
        totalShares
      );
      onSessionChange(updatedSession);
      setGeneratedShares(shares);
    } finally {
      setGeneratingShares(false);
    }
  }

  async function handleTestReconstruction(e: React.FormEvent) {
    e.preventDefault();
    setTestResult(null);
    try {
      const lines = testInput
        .split(/\r?\n/)
        .map((l) => l.trim())
        .filter(Boolean);
      const { secret } = await reconstructSecretShamir(lines);
      const reconstructedFp = (await sha256Hex(secret)).slice(0, 16);
      const activeFp = (await sha256Hex(session.vaultWrappingKey)).slice(0, 16);
      secret.fill(0);

      if (reconstructedFp === activeFp) {
        setTestResult({
          valid: true,
          message: `Reconstrução bem-sucedida: chave mestra verificada (impressão ${reconstructedFp}).`,
        });
      } else {
        setTestResult({
          valid: false,
          message: 'Os fragmentos reconstruíram uma chave que não pertence a este cofre.',
        });
      }
    } catch (err) {
      setTestResult({
        valid: false,
        message: (err as Error).message,
      });
    }
  }

  return (
    <div className="space-y-8">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
            Gerenciador de Chaves e Recuperação por Limiar
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Inspecione o chaveiro pós-quântico ativo (Chaves/Gerenciador) e gere fragmentos Shamir em GF(256) (Chaves/Recuperacao).
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleRotateKeys()}
          disabled={rotating}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RefreshCw className={`w-4 h-4 ${rotating ? 'animate-spin' : ''}`} />
          <span>{rotating ? 'Rotacionando chaves...' : 'Rotacionar Chaves Pós-Quânticas'}</span>
        </button>
      </div>

      {rotateStatus && (
        <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-sm text-emerald-800 dark:text-emerald-300">
          {rotateStatus}
        </div>
      )}

      {/* Chaves Ativas */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Chave Pública ML-KEM-1024 (Encapsulamento)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                NIST FIPS 203 · 1.568 bytes · Versão v{session.keyring.keyVersion}
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(session.keyring.kemPublicKeyB64);
                setCopiedKey('kem');
                setTimeout(() => setCopiedKey(null), 1500);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedKey === 'kem' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'kem' ? 'Copiada' : 'Copiar Base64'}</span>
            </button>
          </div>

          <div className="space-y-1">
            <span className="text-xs text-slate-500 dark:text-slate-400">Impressão Digital SHA-256</span>
            <code className="block p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-900 dark:text-slate-100 break-all">
              {session.kemFingerprint}
            </code>
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center justify-between pt-1">
            <span>Última rotação</span>
            <span className="font-mono">{new Date(session.keyring.rotatedAt).toLocaleString('pt-BR')}</span>
          </div>
        </div>

        <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-4">
          <div className="flex items-start justify-between gap-4">
            <div className="space-y-1">
              <h2 className="text-base font-semibold text-slate-900 dark:text-slate-100">
                Chave Pública ML-DSA-87 (Assinatura)
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400">
                NIST FIPS 204 · 2.592 bytes · Versão v{session.keyring.keyVersion}
              </p>
            </div>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(session.keyring.dsaPublicKeyB64);
                setCopiedKey('dsa');
                setTimeout(() => setCopiedKey(null), 1500);
              }}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
            >
              {copiedKey === 'dsa' ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
              <span>{copiedKey === 'dsa' ? 'Copiada' : 'Copiar Base64'}</span>
            </button>
          </div>

          <div className="space-y-1">
            <span className="text-xs text-slate-500 dark:text-slate-400">Impressão Digital SHA-256</span>
            <code className="block p-3 rounded-lg bg-slate-50 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 text-xs font-mono text-slate-900 dark:text-slate-100 break-all">
              {session.dsaFingerprint}
            </code>
          </div>

          <div className="text-xs text-slate-500 dark:text-slate-400 flex items-center justify-between pt-1">
            <span>Parâmetros Argon2id</span>
            <span className="font-mono">
              {session.envelope.kdfParams.memorySizeKiB / 1024} MiB · {session.envelope.kdfParams.iterations} iter
            </span>
          </div>
        </div>
      </div>

      {/* Recuperação por Limiar Shamir */}
      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
          <div className="space-y-1">
            <h2 className="text-lg font-semibold text-slate-900 dark:text-slate-100">
              Recuperação por Limiar Shamir GF(256)
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400">
              Gere novos fragmentos K-de-N da chave de envoltório do cofre para guarda distribuída.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-3 shrink-0">
            <select
              value={threshold}
              onChange={(e) => {
                const nextT = Number(e.target.value);
                setThreshold(nextT);
                if (totalShares < nextT) setTotalShares(nextT);
              }}
              className="h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              <option value={2}>Limiar: 2</option>
              <option value={3}>Limiar: 3</option>
              <option value={4}>Limiar: 4</option>
            </select>

            <select
              value={totalShares}
              onChange={(e) => setTotalShares(Number(e.target.value))}
              className="h-10 px-3 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
            >
              {[3, 4, 5, 7]
                .filter((n) => n >= threshold)
                .map((n) => (
                  <option key={n} value={n}>
                    Total: {n} fragmentos
                  </option>
                ))}
            </select>

            <button
              type="button"
              onClick={() => void handleGenerateShares()}
              disabled={generatingShares}
              className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 text-white dark:text-slate-900 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Split className="w-4 h-4" />
              <span>{generatingShares ? 'Gerando...' : 'Gerar Fragmentos'}</span>
            </button>
          </div>
        </div>

        {generatedShares.length > 0 && (
          <div className="divide-y divide-slate-200 dark:divide-slate-800 border border-slate-200 dark:border-slate-800 rounded-lg overflow-hidden">
            {generatedShares.map((s) => (
              <div
                key={s.index}
                className="p-3.5 bg-slate-50 dark:bg-slate-950/60 flex flex-col sm:flex-row sm:items-center justify-between gap-3"
              >
                <div className="min-w-0 space-y-1">
                  <div className="text-xs text-slate-500 dark:text-slate-400">
                    Fragmento #{s.index} de {s.totalShares} (Limiar {s.threshold}) · Tag {s.fingerprint}
                  </div>
                  <code className="block text-xs font-mono text-slate-800 dark:text-slate-200 break-all">
                    {s.token}
                  </code>
                </div>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(s.token);
                    setCopiedKey(s.index);
                    setTimeout(() => setCopiedKey(null), 1500);
                  }}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-white dark:hover:bg-slate-800 text-slate-700 dark:text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                >
                  {copiedKey === s.index ? <Check className="w-3.5 h-3.5 text-emerald-600" /> : <Copy className="w-3.5 h-3.5" />}
                  <span>{copiedKey === s.index ? 'Copiado' : 'Copiar'}</span>
                </button>
              </div>
            ))}
          </div>
        )}

        {/* Verificador de Reconstrução */}
        <form onSubmit={handleTestReconstruction} className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-4">
            <label className="text-sm font-medium text-slate-800 dark:text-slate-200">
              Validar Conjunto de Fragmentos (Teste Local sem Alterar Senha)
            </label>
            {generatedShares.length >= threshold && (
              <button
                type="button"
                onClick={() =>
                  setTestInput(
                    generatedShares
                      .slice(0, threshold)
                      .map((s) => s.token)
                      .join('\n')
                  )
                }
                className="text-xs font-medium text-blue-700 dark:text-blue-400 hover:underline whitespace-nowrap cursor-pointer"
              >
                Preencher com {threshold} fragmentos gerados
              </button>
            )}
          </div>

          <textarea
            rows={3}
            value={testInput}
            onChange={(e) => setTestInput(e.target.value)}
            placeholder="Cole K fragmentos (um por linha) para validar a interpolação de Lagrange em GF(256)..."
            className="w-full p-3 text-xs font-mono rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-slate-900 dark:text-slate-100"
          />

          <div className="flex flex-wrap items-center justify-between gap-4">
            <button
              type="submit"
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium border border-slate-300 dark:border-slate-700 rounded-lg hover:bg-slate-50 dark:hover:bg-slate-800 text-slate-800 dark:text-slate-100 whitespace-nowrap shrink-0 cursor-pointer"
            >
              <KeyRound className="w-3.5 h-3.5" />
              <span>Testar Reconstrução</span>
            </button>

            {testResult && (
              <div
                className={`inline-flex items-center gap-2 text-xs font-medium ${
                  testResult.valid
                    ? 'text-emerald-700 dark:text-emerald-400'
                    : 'text-red-700 dark:text-red-400'
                }`}
              >
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>{testResult.message}</span>
              </div>
            )}
          </div>
        </form>
      </div>
    </div>
  );
};
