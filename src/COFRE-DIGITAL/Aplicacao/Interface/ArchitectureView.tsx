import React, { useState } from 'react';
import { ArrowRight, Folder, FolderOpen } from 'lucide-react';
import type { UnlockedVaultSession, VaultTab } from '../Gerenciador/types';

interface ArchitectureViewProps {
  session: UnlockedVaultSession;
  onNavigateTab: (tab: VaultTab) => void;
}

interface ModuleSpec {
  id: string;
  path: string;
  title: string;
  summary: string;
  targetTab?: VaultTab;
  details: string[];
}

const MODULES: ModuleSpec[] = [
  {
    id: 'aplicacao-interface',
    path: 'COFRE-DIGITAL/Aplicacao/Interface',
    title: 'Interface Multiplataforma',
    summary: 'Camada responsiva desktop, tablet e móvel com controle de sessão em memória.',
    targetTab: 'arquivos',
    details: [
      'Layout adaptativo com barra lateral retrátil em telas móveis e tipografia tabular.',
      'Suporte nativo a tema claro e escuro sem armazenamento de segredos no DOM.',
    ],
  },
  {
    id: 'aplicacao-autenticacao',
    path: 'COFRE-DIGITAL/Aplicacao/Autenticacao',
    title: 'Autenticação Zero-Knowledge',
    summary: 'Desbloqueio por senha mestra Argon2id, criação de cofres e restauração .cofre.',
    details: [
      'O servidor recebe apenas o verificador derivado via HKDF, nunca a senha ou a KEK.',
      'Desbloqueio alternativo via reconstrução Shamir GF(256) com prova assinada ML-DSA-87.',
    ],
  },
  {
    id: 'aplicacao-gerenciador',
    path: 'COFRE-DIGITAL/Aplicacao/Gerenciador',
    title: 'Gerenciador Orquestrador (VaultManager)',
    summary: 'Coordena cifragem híbrida, rotação de chaves, sessões em RAM e comunicação API.',
    targetTab: 'arquivos',
    details: [
      'Mantém chaves privadas e token Bearer exclusivamente em memória React.',
      'Zeroiza buffers sensíveis (DEKs, segredos compartilhados e KEKs) após cada operação.',
    ],
  },
  {
    id: 'cripto-aes',
    path: 'COFRE-DIGITAL/Criptografia/AES256-GCM',
    title: 'AES-256-GCM Autenticado',
    summary: 'Cifragem simétrica via Web Crypto API com nonce CSPRNG de 96 bits e AAD.',
    targetTab: 'criptografia',
    details: [
      'Protege arquivos, catálogo de metadados e chaveiro com tag GCM de 128 bits.',
      'Vincula identificador do cofre e versão da chave no campo AAD contra substituição.',
    ],
  },
  {
    id: 'cripto-kem',
    path: 'COFRE-DIGITAL/Criptografia/ML-KEM-1024',
    title: 'ML-KEM-1024 (NIST FIPS 203)',
    summary: 'Mecanismo de encapsulamento de chaves pós-quântico de categoria 5.',
    targetTab: 'criptografia',
    details: [
      'Chave pública de 1.568 bytes e chave secreta de 3.168 bytes.',
      'Encapsula cada DEK de arquivo contra ataques futuros de computador quântico.',
    ],
  },
  {
    id: 'cripto-dsa',
    path: 'COFRE-DIGITAL/Criptografia/ML-DSA-87',
    title: 'ML-DSA-87 (NIST FIPS 204)',
    summary: 'Assinaturas digitais pós-quânticas para arquivos, auditoria e pacotes de backup.',
    targetTab: 'criptografia',
    details: [
      'Chave pública de 2.592 bytes e assinatura de 4.627 bytes.',
      'Garante autenticidade e não-repúdio de cada mutação no cofre.',
    ],
  },
  {
    id: 'cripto-argon',
    path: 'COFRE-DIGITAL/Criptografia/Argon2id',
    title: 'Argon2id + HKDF-SHA256',
    summary: 'Derivação de chaves resistente a GPU/ASIC executada em WebAssembly.',
    targetTab: 'criptografia',
    details: [
      'Separa criptograficamente a KEK local do verificador de autenticação enviado ao servidor.',
      'Configurável em 32 MiB ou 64 MiB com sal aleatório de 128 bits por cofre.',
    ],
  },
  {
    id: 'cripto-quantumshield',
    path: 'COFRE-DIGITAL/Criptografia/QuantumShield',
    title: 'QuantumShield (Hidra + Autodestruição)',
    summary: 'Cifragem ponta a ponta por componente, +2 camadas PQC por tentativa de quebra e limpeza sem rastros.',
    targetTab: 'zerotrace',
    details: [
      'Aplica +2 envelopes ML-KEM-1024 + AES-256-GCM empilhados a cada senha incorreta ou tentativa de intrusão.',
      'Executa autodestruição por limite de falhas ou inatividade e remove vestígios locais e em disco.',
    ],
  },
  {
    id: 'chaves-gerenciador',
    path: 'COFRE-DIGITAL/Chaves/Gerenciador',
    title: 'Gerenciador de Chaveiro',
    summary: 'Emissão, envolvimento por KEK e rotação completa de pares ML-KEM-1024 e ML-DSA-87.',
    targetTab: 'chaves',
    details: [
      'Permite rotação sem re-cifrar arquivos pesados, re-encapsulando apenas as DEKs.',
      'Controla versionamento monotonicamente crescente do chaveiro.',
    ],
  },
  {
    id: 'chaves-recuperacao',
    path: 'COFRE-DIGITAL/Chaves/Recuperacao',
    title: 'Recuperação por Limiar Shamir GF(256)',
    summary: 'Divisão da chave de envoltório em N fragmentos onde quaisquer K reconstroem o acesso.',
    targetTab: 'chaves',
    details: [
      'Polinômios gerados em GF(2^8) com polinômio redutor 0x11b e interpolação de Lagrange.',
      'Cada fragmento inclui checksum SHA-256 de verificação contra erros de digitação.',
    ],
  },
  {
    id: 'armaz-arquivos',
    path: 'COFRE-DIGITAL/Armazenamento/Arquivos',
    title: 'Armazenamento de Arquivos Cifrados',
    summary: 'Pipeline completo de cifragem híbrida por arquivo com verificação SHA-256 e ML-DSA-87.',
    targetTab: 'arquivos',
    details: [
      'Chave efêmera única de 256 bits por arquivo ou nota segura.',
      'Decifragem integralmente no cliente; servidor armazena apenas envelopes cifrados.',
    ],
  },
  {
    id: 'armaz-metadados',
    path: 'COFRE-DIGITAL/Armazenamento/Metadados',
    title: 'Catálogo de Metadados Cifrados',
    summary: 'Nomes, categorias, tamanhos e hashes armazenados cifrados em repouso.',
    targetTab: 'arquivos',
    details: [
      'O servidor não conhece nomes de arquivos, MIME types nem categorias do cofre.',
      'Atualizado atomicamente em cada inclusão ou remoção.',
    ],
  },
  {
    id: 'backup',
    path: 'COFRE-DIGITAL/Backup',
    title: 'Backup Portátil (.cofre.json)',
    summary: 'Exportação, snapshots no servidor e verificação criptográfica para portabilidade.',
    targetTab: 'backup',
    details: [
      'Pacote único autossuficiente com digest SHA-256 e assinatura ML-DSA-87 verificada no servidor.',
      'Permite migrar cofres completos entre ambientes distintos sem expor plaintext.',
    ],
  },
  {
    id: 'zerotrace',
    path: 'COFRE-DIGITAL/ZeroTrace',
    title: 'Quantum Zero Trace (NIST SP 800-88 Rev. 2)',
    summary: 'Sanitização, exclusão criptográfica individual, destruição de chaves e inspeção de dispositivos NVMe/ATA.',
    targetTab: 'zerotrace',
    details: [
      'Executa Cryptographic Erase por DEK individual ou destruição total do chaveiro com journal contra interrupções.',
      'Detecta dispositivos do host e emite relatórios verificáveis sem afirmar sanitização física sem evidência.',
    ],
  },
  {
    id: 'seguranca-antimalware',
    path: 'COFRE-DIGITAL/Seguranca',
    title: 'Escudo Anti-Malware e Anti-Ransomware',
    summary: 'Varredura pré-cifragem, quarentena automática, iscas canário em disco e guarda anti-exfiltração.',
    targetTab: 'antimalware',
    details: [
      'Bloqueia vírus, executáveis disfarçados por magic-bytes, macros VBA, scripts maliciosos e padrões de ransomware antes da cifragem.',
      'Monitora iscas canário .qbin e hashes SHA-256 em disco contra corrupção externa e revoga sessões em leitura anômala em massa.',
    ],
  },
  {
    id: 'auditoria',
    path: 'COFRE-DIGITAL/Auditoria',
    title: 'Auditoria Imutável Encadeada',
    summary: 'Livro-razão com encadeamento SHA-256 e assinaturas ML-DSA-87 por evento.',
    targetTab: 'auditoria',
    details: [
      'Registra criação, desbloqueios, falhas de senha, operações de arquivo e rotações.',
      'Verificador integrado recalcula toda a cadeia desde o hash gênese.',
    ],
  },
];

export const ArchitectureView: React.FC<ArchitectureViewProps> = ({
  session,
  onNavigateTab,
}) => {
  const [selectedId, setSelectedId] = useState(MODULES[0].id);
  const selected = MODULES.find((m) => m.id === selectedId) ?? MODULES[0];

  return (
    <div className="space-y-6">
      <div className="space-y-1">
        <h1 className="text-2xl font-semibold text-slate-900 dark:text-slate-100 text-balance">
          Arquitetura Modular COFRE-DIGITAL
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400">
          Mapeamento direto da estrutura de diretórios e módulos em execução neste cofre ({session.vaultName}).
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <div className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-4 divide-y divide-slate-200 dark:divide-slate-800">
          {MODULES.map((mod) => {
            const active = mod.id === selected.id;
            return (
              <button
                key={mod.id}
                type="button"
                onClick={() => setSelectedId(mod.id)}
                className={`w-full text-left py-2.5 px-3 rounded-lg flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/50 text-blue-900 dark:text-blue-200'
                    : 'hover:bg-slate-50 dark:hover:bg-slate-800/50 text-slate-700 dark:text-slate-300'
                }`}
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {active ? (
                    <FolderOpen className="w-4 h-4 text-blue-700 dark:text-blue-400 shrink-0" />
                  ) : (
                    <Folder className="w-4 h-4 text-slate-400 shrink-0" />
                  )}
                  <span className="font-mono text-xs truncate">{mod.path}</span>
                </div>
                <span className="text-xs text-slate-500 dark:text-slate-400 whitespace-nowrap shrink-0">
                  {mod.title.split(' ')[0]}
                </span>
              </button>
            );
          })}
        </div>

        <div className="lg:col-span-6 bg-white dark:bg-slate-900 border border-slate-200 dark:border-slate-800 rounded-xl p-6 space-y-5">
          <div className="space-y-1.5">
            <div className="text-xs font-mono text-slate-500 dark:text-slate-400">
              {selected.path}
            </div>
            <h2 className="text-xl font-semibold text-slate-900 dark:text-slate-100">
              {selected.title}
            </h2>
            <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              {selected.summary}
            </p>
          </div>

          <ul className="space-y-2.5 text-sm text-slate-700 dark:text-slate-300 border-t border-slate-200 dark:border-slate-800 pt-4">
            {selected.details.map((line, i) => (
              <li key={i} className="leading-relaxed">
                {line}
              </li>
            ))}
          </ul>

          {selected.targetTab && (
            <div className="pt-2">
              <button
                type="button"
                onClick={() => onNavigateTab(selected.targetTab!)}
                className="inline-flex items-center gap-2 px-4 py-2 text-sm font-medium bg-blue-700 hover:bg-blue-800 text-white rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Abrir Módulo na Interface</span>
                <ArrowRight className="w-4 h-4" />
              </button>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
