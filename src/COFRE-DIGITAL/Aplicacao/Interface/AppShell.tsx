import React, { useState } from 'react';
import {
  Archive,
  Cpu,
  FileLock2,
  Flame,
  FolderTree,
  KeyRound,
  Lock,
  Menu,
  Moon,
  ScrollText,
  ShieldCheck,
  Sun,
  X,
} from 'lucide-react';
import type { UnlockedVaultSession, VaultTab } from '../Gerenciador/types';

interface AppShellProps {
  session: UnlockedVaultSession;
  activeTab: VaultTab;
  onSelectTab: (tab: VaultTab) => void;
  onLockVault: () => void;
  autoLockMinutes: number;
  remainingLockSeconds: number;
  onChangeAutoLockMinutes: (mins: number) => void;
  isDark: boolean;
  onToggleTheme: () => void;
  children: React.ReactNode;
}

const NAV_ITEMS: Array<{
  id: VaultTab;
  label: string;
  modulePath: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  {
    id: 'arquivos',
    label: 'Arquivos e Metadados',
    modulePath: 'Armazenamento',
    icon: FileLock2,
  },
  {
    id: 'antimalware',
    label: 'Escudo Anti-Malware',
    modulePath: 'Seguranca',
    icon: ShieldCheck,
  },
  {
    id: 'chaves',
    label: 'Chaves e Recuperação',
    modulePath: 'Chaves',
    icon: KeyRound,
  },
  {
    id: 'criptografia',
    label: 'Motor Criptográfico',
    modulePath: 'Criptografia',
    icon: Cpu,
  },
  {
    id: 'zerotrace',
    label: 'Quantum Zero Trace',
    modulePath: 'ZeroTrace',
    icon: Flame,
  },
  {
    id: 'backup',
    label: 'Backups Portáteis',
    modulePath: 'Backup',
    icon: Archive,
  },
  {
    id: 'auditoria',
    label: 'Auditoria Assinada',
    modulePath: 'Auditoria',
    icon: ScrollText,
  },
  {
    id: 'arquitetura',
    label: 'Estrutura do Programa',
    modulePath: 'COFRE-DIGITAL',
    icon: FolderTree,
  },
];

export const AppShell: React.FC<AppShellProps> = ({
  session,
  activeTab,
  onSelectTab,
  onLockVault,
  autoLockMinutes,
  remainingLockSeconds,
  onChangeAutoLockMinutes,
  isDark,
  onToggleTheme,
  children,
}) => {
  const [mobileOpen, setMobileOpen] = useState(false);

  const currentNav = NAV_ITEMS.find((n) => n.id === activeTab) ?? NAV_ITEMS[0];
  const mins = String(Math.floor(remainingLockSeconds / 60)).padStart(2, '0');
  const secs = String(remainingLockSeconds % 60).padStart(2, '0');

  const sidebarContent = (
    <div className="flex flex-col h-full justify-between p-4">
      <div className="space-y-6">
        <div className="px-2 space-y-1">
          <div className="text-xs text-slate-500 dark:text-slate-400">
            Cofre ativo · v{session.keyring.keyVersion}
          </div>
          <div className="font-display text-base font-semibold text-slate-900 dark:text-slate-100 truncate">
            {session.vaultName}
          </div>
          <div className="text-xs font-mono text-slate-500 dark:text-slate-400 truncate">
            {session.metadata.files.length} arquivo(s) · {session.envelope.auditLog.length} eventos
          </div>
        </div>

        <nav aria-label="Módulos do Cofre" className="space-y-1">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = activeTab === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => {
                  onSelectTab(item.id);
                  setMobileOpen(false);
                }}
                className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors text-left cursor-pointer ${
                  active
                    ? 'bg-blue-700 text-white'
                    : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <span className="truncate">{item.label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-2">
        <div className="px-3 py-2 rounded-lg bg-slate-50 dark:bg-slate-950/70 border border-slate-200 dark:border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="text-slate-500 dark:text-slate-400">Bloqueio Auto</span>
            <span className="font-mono text-slate-900 dark:text-slate-100 tabular-nums">
              {autoLockMinutes > 0 ? `${mins}:${secs}` : 'Desligado'}
            </span>
          </div>
          <select
            aria-label="Tempo de bloqueio automático"
            value={autoLockMinutes}
            onChange={(e) => onChangeAutoLockMinutes(Number(e.target.value))}
            className="w-full h-8 px-2 text-xs rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200"
          >
            <option value={1}>Inatividade: 1 min</option>
            <option value={5}>Inatividade: 5 min</option>
            <option value={15}>Inatividade: 15 min</option>
            <option value={0}>Inatividade: Desativado</option>
          </select>
          <div className="text-[11px] font-mono text-slate-500 dark:text-slate-400">
            Pós-bloqueio: apaga em {session.envelope.defensePolicy?.lockedInactivityHoursLimit ?? 24}h ·{' '}
            {session.envelope.defensePolicy?.maxFailedAttempts ?? 3} erros
          </div>
        </div>

        <button
          type="button"
          onClick={onToggleTheme}
          className="w-full flex items-center justify-between px-3 py-2.5 text-xs font-medium text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 rounded-lg transition-colors cursor-pointer"
        >
          <span>{isDark ? 'Alternar para Claro' : 'Alternar para Escuro'}</span>
          {isDark ? <Sun className="w-4 h-4 shrink-0" /> : <Moon className="w-4 h-4 shrink-0" />}
        </button>
      </div>
    </div>
  );

  return (
    <div className="min-h-screen bg-slate-50 dark:bg-slate-950 flex flex-col">
      {/* Top Bar Contract: exatamente 3 zonas separadas por gap-8 */}
      <header className="sticky top-0 z-30 h-16 border-b border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
        <div className="h-full px-4 sm:px-6 flex items-center justify-between gap-8">
          <div className="flex items-center gap-3 min-w-0">
            <button
              type="button"
              onClick={() => setMobileOpen((v) => !v)}
              aria-label="Abrir navegação"
              className="lg:hidden inline-flex items-center justify-center w-10 h-10 rounded-lg border border-slate-200 dark:border-slate-700 text-slate-700 dark:text-slate-200 cursor-pointer"
            >
              {mobileOpen ? <X className="w-5 h-5" /> : <Menu className="w-5 h-5" />}
            </button>
            <span className="font-display text-lg font-semibold tracking-tight text-slate-900 dark:text-slate-100 whitespace-nowrap shrink-0">
              Cofre Digital
            </span>
          </div>

          <div className="hidden md:flex items-center gap-2 text-sm text-slate-500 dark:text-slate-400 truncate">
            <span>{session.vaultName}</span>
            <span aria-hidden="true">/</span>
            <span>{currentNav.modulePath}</span>
            <span aria-hidden="true">/</span>
            <span className="text-slate-900 dark:text-slate-100 font-medium">{currentNav.label}</span>
          </div>

          <button
            type="button"
            onClick={onLockVault}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium bg-slate-900 hover:bg-slate-800 dark:bg-slate-100 dark:hover:bg-slate-200 text-white dark:text-slate-900 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Lock className="w-3.5 h-3.5" />
            <span>Bloquear Cofre</span>
          </button>
        </div>
      </header>

      <div className="flex-1 flex relative">
        {/* Sidebar Desktop (260px) */}
        <aside className="hidden lg:block w-[260px] shrink-0 border-r border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900">
          {sidebarContent}
        </aside>

        {/* Drawer Mobile */}
        {mobileOpen && (
          <div className="lg:hidden fixed inset-0 top-16 z-40 flex">
            <div className="w-[270px] bg-white dark:bg-slate-900 border-r border-slate-200 dark:border-slate-800 h-full">
              {sidebarContent}
            </div>
            <button
              type="button"
              aria-label="Fechar navegação"
              onClick={() => setMobileOpen(false)}
              className="flex-1 bg-slate-950/40"
            />
          </div>
        )}

        {/* Viewport Principal */}
        <main className="flex-1 min-w-0 p-4 sm:p-6 lg:p-8">
          <div className="max-w-6xl mx-auto space-y-6">{children}</div>
        </main>
      </div>
    </div>
  );
};
