import React, { useMemo, useState } from 'react';
import { ShieldAlert, ShieldCheck } from 'lucide-react';
import { VaultManager } from '../Gerenciador/VaultManager';
import type {
  AuditEntry,
  AuditVerificationResult,
  UnlockedVaultSession,
} from '../Gerenciador/types';

interface AuditViewProps {
  session: UnlockedVaultSession;
}

const ACTION_LABELS: Record<AuditEntry['action'], string> = {
  COFRE_CRIADO: 'Cofre Criado',
  SESSAO_DESBLOQUEADA: 'Sessão Desbloqueada',
  TENTATIVA_SENHA_INVALIDA: 'Senha Incorreta',
  DEFESA_HIDRA_ATIVADA: 'Hidra +2 Camadas PQC',
  POLITICA_DEFESA_ATUALIZADA: 'Política de Defesa',
  SENHA_COACAO_CONFIGURADA: 'Senha de Coação',
  ARQUIVO_CIFRADO: 'Arquivo Cifrado',
  ARQUIVO_DECIFRADO: 'Arquivo Decifrado',
  ARQUIVO_REMOVIDO: 'Arquivo Removido',
  CHAVES_ROTACIONADAS: 'Chaves Rotacionadas',
  RECUPERACAO_GERADA: 'Recuperação Gerada',
  COFRE_RECUPERADO: 'Cofre Recuperado',
  BACKUP_EXPORTADO: 'Backup Exportado',
  BACKUP_RESTAURADO: 'Backup Restaurado',
  SESSAO_BLOQUEADA: 'Sessão Bloqueada',
  AMEACA_MALWARE_BLOQUEADA: 'Malware Bloqueado',
  VARREDURA_SEGURANCA: 'Varredura Anti-Malware',
  ALERTA_EXFILTRACAO: 'Alerta Anti-Exfiltração',
};

export const AuditView: React.FC<AuditViewProps> = ({ session }) => {
  const [filter, setFilter] = useState<'all' | 'files' | 'security'>('all');
  const [verification, setVerification] = useState<AuditVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const entries = useMemo(() => {
    const list = [...session.envelope.auditLog].reverse();
    if (filter === 'files') {
      return list.filter((e) =>
        ['ARQUIVO_CIFRADO', 'ARQUIVO_DECIFRADO', 'ARQUIVO_REMOVIDO'].includes(e.action)
      );
    }
    if (filter === 'security') {
      return list.filter((e) =>
        [
          'COFRE_CRIADO',
          'SESSAO_DESBLOQUEADA',
          'TENTATIVA_SENHA_INVALIDA',
          'DEFESA_HIDRA_ATIVADA',
          'POLITICA_DEFESA_ATUALIZADA',
          'SENHA_COACAO_CONFIGURADA',
          'CHAVES_ROTACIONADAS',
          'RECUPERACAO_GERADA',
          'COFRE_RECUPERADO',
          'BACKUP_EXPORTADO',
          'BACKUP_RESTAURADO',
          'SESSAO_BLOQUEADA',
          'AMEACA_MALWARE_BLOQUEADA',
          'VARREDURA_SEGURANCA',
          'ALERTA_EXFILTRACAO',
        ].includes(e.action)
      );
    }
    return list;
  }, [session.envelope.auditLog, filter]);

  async function handleVerifyLedger() {
    setVerifying(true);
    try {
      const res = await VaultManager.verifyAudit(session);
      setVerification(res);
    } finally {
      setVerifying(false);
    }
  }

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4">
        <div className="space-y-1">
          <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
            Livro de Auditoria Encadeado e Assinado
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Cada evento é encadeado por hash SHA-256 ao registro anterior e assinado com ML-DSA-87 contra adulteração retroativa.
          </p>
        </div>

        <button
          type="button"
          onClick={() => void handleVerifyLedger()}
          disabled={verifying}
          className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 disabled:opacity-50 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <ShieldCheck className="w-4 h-4" />
          <span>{verifying ? 'Verificando cadeia...' : 'Verificar Cadeia e Assinaturas'}</span>
        </button>
      </div>

      {verification && (
        <div
          className={`p-4 rounded-xl border text-sm flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${
            verification.valid
              ? 'border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-emerald-800 dark:text-emerald-300'
              : 'border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/40 text-red-800 dark:text-red-300'
          }`}
        >
          <div className="flex items-center gap-2.5 font-medium">
            {verification.valid ? (
              <ShieldCheck className="w-5 h-5 shrink-0" />
            ) : (
              <ShieldAlert className="w-5 h-5 shrink-0" />
            )}
            <span>
              {verification.valid
                ? `Cadeia íntegra: ${verification.checkedEntries} registro(s) verificado(s) sem violações.`
                : `Violação detectada: ${verification.brokenLinks.length} elo(s) quebrado(s), ${verification.invalidSignatures.length} assinatura(s) inválida(s).`}
            </span>
          </div>
          <span className="text-xs font-mono">
            Eventos de sistema: {verification.unsignedSystemEvents}
          </span>
        </div>
      )}

      <div className="bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl overflow-hidden">
        <div className="p-4 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-4">
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
            {entries.length} registro(s) exibido(s) · Cadeia v{session.keyring.keyVersion}
          </div>

          <div className="flex items-center gap-1 p-1 bg-slate-100 dark:bg-slate-800 rounded-lg">
            {(
              [
                { id: 'all', label: 'Todos' },
                { id: 'files', label: 'Arquivos' },
                { id: 'security', label: 'Segurança e Chaves' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilter(tab.id)}
                className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  filter === tab.id
                    ? 'bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 shadow-xs'
                    : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-3 px-4">Seq</th>
                <th className="py-3 px-4">Evento</th>
                <th className="py-3 px-4">Detalhes</th>
                <th className="py-3 px-4">Hash Encadeado</th>
                <th className="py-3 px-4">Prova</th>
                <th className="py-3 px-4 text-right">Data / Hora</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
              {entries.map((entry) => {
                const isFailure = entry.action === 'TENTATIVA_SENHA_INVALIDA';
                return (
                  <tr
                    key={entry.id}
                    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
                  >
                    <td className="py-2.5 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      #{entry.seq}
                    </td>
                    <td
                      className={`py-2.5 px-4 font-medium whitespace-nowrap ${
                        isFailure
                          ? 'text-red-700 dark:text-red-400'
                          : 'text-slate-900 dark:text-slate-100'
                      }`}
                    >
                      {ACTION_LABELS[entry.action] ?? entry.action}
                    </td>
                    <td className="py-2.5 px-4 text-slate-600 dark:text-slate-300 max-w-md">
                      {entry.details}
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {entry.entryHash.slice(0, 14)}…
                    </td>
                    <td className="py-2.5 px-4 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                      {entry.signatureB64 === 'SYSTEM_EVENT' ? 'SHA-256 Sistema' : 'ML-DSA-87'}
                    </td>
                    <td className="py-2.5 px-4 text-right font-mono text-slate-500 dark:text-slate-400 whitespace-nowrap">
                      {new Date(entry.timestamp).toLocaleString('pt-BR')}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
