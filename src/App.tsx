/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useEffect, useState } from 'react';
import { AuthScreen } from './COFRE-DIGITAL/Aplicacao/Autenticacao/AuthScreen';
import { AppShell } from './COFRE-DIGITAL/Aplicacao/Interface/AppShell';
import { VaultExplorerView } from './COFRE-DIGITAL/Aplicacao/Interface/VaultExplorerView';
import { KeyManagementView } from './COFRE-DIGITAL/Aplicacao/Interface/KeyManagementView';
import { CryptoLabView } from './COFRE-DIGITAL/Aplicacao/Interface/CryptoLabView';
import { BackupView } from './COFRE-DIGITAL/Aplicacao/Interface/BackupView';
import { AuditView } from './COFRE-DIGITAL/Aplicacao/Interface/AuditView';
import { ArchitectureView } from './COFRE-DIGITAL/Aplicacao/Interface/ArchitectureView';
import { VaultManager } from './COFRE-DIGITAL/Aplicacao/Gerenciador/VaultManager';
import type {
  UnlockedVaultSession,
  VaultTab,
} from './COFRE-DIGITAL/Aplicacao/Gerenciador/types';

export default function App() {
  const [isDark, setIsDark] = useState(false);
  const [session, setSession] = useState<UnlockedVaultSession | null>(null);
  const [activeTab, setActiveTab] = useState<VaultTab>('arquivos');
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
  }, [isDark]);

  function handleUnlocked(unlocked: UnlockedVaultSession, infoMessage?: string) {
    setSession(unlocked);
    setActiveTab('arquivos');
    setBannerMsg(infoMessage ?? null);
  }

  function handleLockVault() {
    VaultManager.lockSession(session);
    setSession(null);
    setBannerMsg(null);
  }

  if (!session) {
    return (
      <AuthScreen
        isDark={isDark}
        onToggleTheme={() => setIsDark((d) => !d)}
        onUnlocked={handleUnlocked}
      />
    );
  }

  return (
    <AppShell
      session={session}
      activeTab={activeTab}
      onSelectTab={(tab) => {
        setActiveTab(tab);
        setBannerMsg(null);
      }}
      onLockVault={handleLockVault}
      isDark={isDark}
      onToggleTheme={() => setIsDark((d) => !d)}
    >
      {bannerMsg && (
        <div className="p-3.5 rounded-lg border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/40 text-sm text-emerald-800 dark:text-emerald-300 flex items-center justify-between gap-4">
          <span>{bannerMsg}</span>
          <button
            type="button"
            onClick={() => setBannerMsg(null)}
            className="text-xs font-medium underline whitespace-nowrap shrink-0 cursor-pointer"
          >
            Dispensar
          </button>
        </div>
      )}

      {activeTab === 'arquivos' && (
        <VaultExplorerView session={session} onSessionChange={setSession} />
      )}
      {activeTab === 'chaves' && (
        <KeyManagementView session={session} onSessionChange={setSession} />
      )}
      {activeTab === 'criptografia' && <CryptoLabView session={session} />}
      {activeTab === 'backup' && (
        <BackupView session={session} onSessionChange={setSession} />
      )}
      {activeTab === 'auditoria' && <AuditView session={session} />}
      {activeTab === 'arquitetura' && (
        <ArchitectureView session={session} onNavigateTab={setActiveTab} />
      )}
    </AppShell>
  );
}
