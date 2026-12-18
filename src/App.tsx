/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { useCallback, useEffect, useRef, useState } from 'react';
import { AuthScreen } from './COFRE-DIGITAL/Aplicacao/Autenticacao/AuthScreen';
import { AppShell } from './COFRE-DIGITAL/Aplicacao/Interface/AppShell';
import { VaultExplorerView } from './COFRE-DIGITAL/Aplicacao/Interface/VaultExplorerView';
import { KeyManagementView } from './COFRE-DIGITAL/Aplicacao/Interface/KeyManagementView';
import { CryptoLabView } from './COFRE-DIGITAL/Aplicacao/Interface/CryptoLabView';
import { BackupView } from './COFRE-DIGITAL/Aplicacao/Interface/BackupView';
import { AuditView } from './COFRE-DIGITAL/Aplicacao/Interface/AuditView';
import { ArchitectureView } from './COFRE-DIGITAL/Aplicacao/Interface/ArchitectureView';
import { ZeroTraceView } from './COFRE-DIGITAL/Aplicacao/Interface/ZeroTraceView';
import { MalwareShieldView } from './COFRE-DIGITAL/Aplicacao/Interface/MalwareShieldView';
import { VaultManager } from './COFRE-DIGITAL/Aplicacao/Gerenciador/VaultManager';
import { inspectRuntimeIntegrity } from './COFRE-DIGITAL/Seguranca/MalwareShield';
import type {
  UnlockedVaultSession,
  VaultTab,
} from './COFRE-DIGITAL/Aplicacao/Gerenciador/types';

export default function App() {
  const [isDark, setIsDark] = useState(false);
  const [session, setSession] = useState<UnlockedVaultSession | null>(null);
  const [activeTab, setActiveTab] = useState<VaultTab>('arquivos');
  const [bannerMsg, setBannerMsg] = useState<string | null>(null);
  const [autoLockMinutes, setAutoLockMinutes] = useState<number>(5);
  const [remainingSeconds, setRemainingSeconds] = useState<number>(300);
  const [screenPrivacyEnabled, setScreenPrivacyEnabled] = useState<boolean>(true);
  const [privacyHidden, setPrivacyHidden] = useState<boolean>(false);
  const lastActivityRef = useRef<number>(Date.now());

  useEffect(() => {
    document.documentElement.classList.toggle('dark', isDark);
  }, [isDark]);

  useEffect(() => {
    if (!session || !screenPrivacyEnabled) {
      setPrivacyHidden(false);
      return;
    }
    const onVisibility = () => {
      setPrivacyHidden(document.visibilityState === 'hidden');
    };
    document.addEventListener('visibilitychange', onVisibility);
    return () => {
      document.removeEventListener('visibilitychange', onVisibility);
      setPrivacyHidden(false);
    };
  }, [session, screenPrivacyEnabled]);

  const handleLockVault = useCallback(() => {
    setSession((current) => {
      VaultManager.lockSession(current);
      return null;
    });
    setBannerMsg(null);
  }, []);

  useEffect(() => {
    if (!session) return;
    const onUnload = () => {
      VaultManager.lockSession(session);
    };
    window.addEventListener('pagehide', onUnload);
    window.addEventListener('beforeunload', onUnload);
    return () => {
      window.removeEventListener('pagehide', onUnload);
      window.removeEventListener('beforeunload', onUnload);
    };
  }, [session]);

  useEffect(() => {
    if (!session || autoLockMinutes <= 0) {
      setRemainingSeconds(0);
      return;
    }

    const totalSec = autoLockMinutes * 60;
    lastActivityRef.current = Date.now();
    setRemainingSeconds(totalSec);

    const markActivity = () => {
      lastActivityRef.current = Date.now();
    };
    window.addEventListener('pointerdown', markActivity, { passive: true });
    window.addEventListener('keydown', markActivity, { passive: true });
    window.addEventListener('scroll', markActivity, { passive: true });

    const interval = window.setInterval(() => {
      const elapsedSec = Math.floor((Date.now() - lastActivityRef.current) / 1000);
      const left = Math.max(0, totalSec - elapsedSec);
      setRemainingSeconds(left);
      if (left === 0) {
        handleLockVault();
      }
    }, 1000);

    return () => {
      window.removeEventListener('pointerdown', markActivity);
      window.removeEventListener('keydown', markActivity);
      window.removeEventListener('scroll', markActivity);
      window.clearInterval(interval);
    };
  }, [session, autoLockMinutes, handleLockVault]);

  function handleUnlocked(unlocked: UnlockedVaultSession, infoMessage?: string) {
    lastActivityRef.current = Date.now();
    const rt = inspectRuntimeIntegrity();
    setSession(unlocked);
    setActiveTab('arquivos');
    if (!rt.intact) {
      setBannerMsg(
        'Alerta de Runtime: possível interceptação detectada no navegador. Recomenda-se verificar a aba Escudo Anti-Malware.'
      );
    } else {
      setBannerMsg(infoMessage ?? null);
    }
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
      autoLockMinutes={autoLockMinutes}
      remainingLockSeconds={remainingSeconds}
      onChangeAutoLockMinutes={setAutoLockMinutes}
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

      {privacyHidden && (
        <div className="fixed inset-0 z-[100] bg-slate-950 flex flex-col items-center justify-center p-6 text-center space-y-2">
          <div className="text-base font-semibold text-slate-100">
            Tela Protegida pelo Escudo Anti-Captura
          </div>
          <p className="text-xs text-slate-400">
            O conteúdo do cofre é ocultado automaticamente enquanto a aba está em segundo plano.
          </p>
        </div>
      )}

      {activeTab === 'arquivos' && (
        <VaultExplorerView session={session} onSessionChange={setSession} />
      )}
      {activeTab === 'antimalware' && (
        <MalwareShieldView
          session={session}
          onSessionChange={setSession}
          screenPrivacyEnabled={screenPrivacyEnabled}
          onToggleScreenPrivacy={setScreenPrivacyEnabled}
        />
      )}
      {activeTab === 'chaves' && (
        <KeyManagementView session={session} onSessionChange={setSession} />
      )}
      {activeTab === 'criptografia' && <CryptoLabView session={session} />}
      {activeTab === 'zerotrace' && (
        <ZeroTraceView
          session={session}
          onSessionChange={setSession}
          onVaultDestroyed={() => {
            setSession(null);
            setBannerMsg(null);
          }}
        />
      )}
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
