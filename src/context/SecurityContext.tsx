import React, { createContext, useContext, useMemo } from 'react';
import {
  AuthWorkspaceProvider,
  useAuthWorkspace,
  type AuthWorkspaceContextValue,
  type DeepScanProgress,
} from './AuthWorkspaceContext';
import {
  LockSecurityProvider,
  useLockSecurity,
  type LockSecurityContextValue,
} from './LockSecurityContext';
import {
  MonitoringAlertsProvider,
  useMonitoringAlerts,
  type MonitoringAlertsContextValue,
} from './MonitoringAlertsContext';
import {
  ToastUiProvider,
  useToastUi,
  type LiveToast,
  type ServerCapabilities,
} from './ToastUiContext';
import type { ThemeMode } from '../types/security';

export type { DeepScanProgress, LiveToast, ServerCapabilities };
export { useAuthWorkspace, useLockSecurity, useMonitoringAlerts, useToastUi };

export interface SecurityContextValue
  extends Omit<AuthWorkspaceContextValue, 'toggleTheme'>,
    Omit<
      LockSecurityContextValue,
      'syncLockAuthBridge' | 'setVaultSessionPassphrase'
    >,
    Omit<
      MonitoringAlertsContextValue,
      | 'setAlerts'
      | 'seenAlertIdsRef'
      | 'setMonitoringSettings'
      | 'setRadioSilence'
      | 'setRevokedGoogleScopes'
      | 'setManagedAppAccess'
      | 'syncMonitoringAuthBridge'
    > {
  theme: ThemeMode;
  toasts: LiveToast[];
  serverCapabilities: ServerCapabilities;
  pushToast: (toast: Omit<LiveToast, 'id'>) => void;
  dismissToast: (id: string) => void;
  toggleTheme: () => Promise<void>;
  setVaultSessionPassphrase: (passphrase: string | null) => void;
}

const SecurityContext = createContext<SecurityContextValue | null>(null);

function SecurityFacadeProvider({ children }: { children: React.ReactNode }) {
  const ui = useToastUi();
  const lock = useLockSecurity();
  const monitoring = useMonitoringAlerts();
  const workspace = useAuthWorkspace();

  const value = useMemo<SecurityContextValue>(
    () => ({
      // ToastUiContext
      theme: ui.theme,
      toasts: ui.toasts,
      serverCapabilities: ui.serverCapabilities,
      pushToast: ui.pushToast,
      dismissToast: ui.dismissToast,
      // LockSecurityContext
      isAppLocked: lock.isAppLocked,
      lockNonce: lock.lockNonce,
      lockoutState: lock.lockoutState,
      webAuthnAvailable: lock.webAuthnAvailable,
      passkeyRegistered: lock.passkeyRegistered,
      pinEnabled: lock.pinEnabled,
      pinLength: lock.pinLength,
      lockSetupModalOpen: lock.lockSetupModalOpen,
      hardwareKeys: lock.hardwareKeys,
      requireHardwareKeyWithPin: lock.requireHardwareKeyWithPin,
      travelModeEnabled: lock.travelModeEnabled,
      vaultSessionPassphrase: lock.vaultSessionPassphrase,
      setVaultSessionPassphrase: lock.setVaultSessionPassphrase,
      openLockSetupModal: lock.openLockSetupModal,
      closeLockSetupModal: lock.closeLockSetupModal,
      setupPinLock: lock.setupPinLock,
      removePinLock: lock.removePinLock,
      lockWorkspaceNow: lock.lockWorkspaceNow,
      unlockWorkspaceWithPin: lock.unlockWorkspaceWithPin,
      unlockWorkspaceWithPassphrase: lock.unlockWorkspaceWithPassphrase,
      unlockWorkspaceWithPasskey: lock.unlockWorkspaceWithPasskey,
      verifyPinFactorOnly: lock.verifyPinFactorOnly,
      unlockWorkspaceWithHardwareKey: lock.unlockWorkspaceWithHardwareKey,
      registerHardwareKey: lock.registerHardwareKey,
      recordHardwareKeyTestResult: lock.recordHardwareKeyTestResult,
      removeHardwareKey: lock.removeHardwareKey,
      setRequireHardwareKeyWithPin: lock.setRequireHardwareKeyWithPin,
      enablePasskeyLock: lock.enablePasskeyLock,
      disablePasskeyLock: lock.disablePasskeyLock,
      recordVaultLockoutFailure: lock.recordVaultLockoutFailure,
      resetVaultLockout: lock.resetVaultLockout,
      toggleTravelMode: lock.toggleTravelMode,
      // MonitoringAlertsContext
      alerts: monitoring.alerts,
      monitoringSettings: monitoring.monitoringSettings,
      pushPermission: monitoring.pushPermission,
      liveAlertBanner: monitoring.liveAlertBanner,
      focusedAlertId: monitoring.focusedAlertId,
      radioSilence: monitoring.radioSilence,
      radioSilenceBusy: monitoring.radioSilenceBusy,
      revokedGoogleScopes: monitoring.revokedGoogleScopes,
      managedDevices: monitoring.managedDevices,
      managedAppAccess: monitoring.managedAppAccess,
      externalSecurityProofs: monitoring.externalSecurityProofs,
      verifyingProofService: monitoring.verifyingProofService,
      updateAlertStatus: monitoring.updateAlertStatus,
      resolveAllActiveAlerts: monitoring.resolveAllActiveAlerts,
      logPasswordBreachAlert: monitoring.logPasswordBreachAlert,
      dismissLiveAlertBanner: monitoring.dismissLiveAlertBanner,
      openAlertInJournal: monitoring.openAlertInJournal,
      clearFocusedAlertId: monitoring.clearFocusedAlertId,
      updateMonitoringSettings: monitoring.updateMonitoringSettings,
      requestPushPermission: monitoring.requestPushPermission,
      triggerTestPushAlert: monitoring.triggerTestPushAlert,
      activateRadioSilence: monitoring.activateRadioSilence,
      deactivateRadioSilence: monitoring.deactivateRadioSilence,
      revokeAllGoogleAccess: monitoring.revokeAllGoogleAccess,
      addManagedAppAccess: monitoring.addManagedAppAccess,
      toggleAppPermission: monitoring.toggleAppPermission,
      revokeAppAccess: monitoring.revokeAppAccess,
      restoreAppAccess: monitoring.restoreAppAccess,
      revokeAllAppAccess: monitoring.revokeAllAppAccess,
      removeManagedAppAccess: monitoring.removeManagedAppAccess,
      verifyAccountSecurityViaGmail: monitoring.verifyAccountSecurityViaGmail,
      addManagedDevice: monitoring.addManagedDevice,
      toggleDeviceCap: monitoring.toggleDeviceCap,
      toggleDeviceApp: monitoring.toggleDeviceApp,
      revokeDeviceSession: monitoring.revokeDeviceSession,
      revokeAllOtherDeviceSessions: monitoring.revokeAllOtherDeviceSessions,
      removeManagedDevice: monitoring.removeManagedDevice,
      // AuthWorkspaceContext
      user: workspace.user,
      authReady: workspace.authReady,
      isSigningIn: workspace.isSigningIn,
      authError: workspace.authError,
      syncingCloud: workspace.syncingCloud,
      isCloudConnected: workspace.isCloudConnected,
      profile: workspace.profile,
      brokers: workspace.brokers,
      services: workspace.services,
      socialAudits: workspace.socialAudits,
      vaultItems: workspace.vaultItems,
      scoreHistory: workspace.scoreHistory,
      summary: workspace.summary,
      lastFullScanAt: workspace.lastFullScanAt,
      isScanning: workspace.isScanning,
      scanProgress: workspace.scanProgress,
      googleServices: workspace.googleServices,
      googleWorkspaceConnected: workspace.googleWorkspaceConnected,
      auditingGoogleServices: workspace.auditingGoogleServices,
      unsealedTwoFactorSecret: workspace.unsealedTwoFactorSecret,
      signInWithGoogle: workspace.signInWithGoogle,
      requestGoogleWorkspaceAccess: workspace.requestGoogleWorkspaceAccess,
      syncGoogleWorkspaceServices: workspace.syncGoogleWorkspaceServices,
      signOutAccount: workspace.signOutAccount,
      toggleTheme: workspace.toggleTheme,
      runFullSecurityScan: workspace.runFullSecurityScan,
      runRealVerificationScan: workspace.runRealVerificationScan,
      updateBrokerStatus: workspace.updateBrokerStatus,
      removeAllExposedBrokers: workspace.removeAllExposedBrokers,
      addCustomBroker: workspace.addCustomBroker,
      removeBroker: workspace.removeBroker,
      addConnectedService: workspace.addConnectedService,
      removeConnectedService: workspace.removeConnectedService,
      hardenServicePassword: workspace.hardenServicePassword,
      toggleService2FA: workspace.toggleService2FA,
      addMonitoredIdentifier: workspace.addMonitoredIdentifier,
      removeMonitoredIdentifier: workspace.removeMonitoredIdentifier,
      updateUnifiedProfile: workspace.updateUnifiedProfile,
      updateNotificationPrefs: workspace.updateNotificationPrefs,
      addSocialPlatformAudit: workspace.addSocialPlatformAudit,
      hardenSocialCheck: workspace.hardenSocialCheck,
      hardenAllSocialChecks: workspace.hardenAllSocialChecks,
      updateExtensionConfig: workspace.updateExtensionConfig,
      saveTwoFactorSetup: workspace.saveTwoFactorSetup,
      saveVaultVerifier: workspace.saveVaultVerifier,
      addVaultItem: workspace.addVaultItem,
      deleteVaultItem: workspace.deleteVaultItem,
      hardenAllWeakPasswords: workspace.hardenAllWeakPasswords,
      enableAllServices2FA: workspace.enableAllServices2FA,
      enableAllExtensionRules: workspace.enableAllExtensionRules,
      batchImportPasswordAudit: workspace.batchImportPasswordAudit,
      driveBackupConfig: workspace.driveBackupConfig,
      driveBackups: workspace.driveBackups,
      driveBackupBusy: workspace.driveBackupBusy,
      driveBackupDue: workspace.driveBackupDue,
      updateDriveBackupConfig: workspace.updateDriveBackupConfig,
      runEncryptedDriveBackup: workspace.runEncryptedDriveBackup,
      refreshDriveBackups: workspace.refreshDriveBackups,
      restoreFromDriveBackup: workspace.restoreFromDriveBackup,
      rotatedPasswords: workspace.rotatedPasswords,
      clearRotatedPasswords: workspace.clearRotatedPasswords,
      darkWebResults: workspace.darkWebResults,
      darkWebScanning: workspace.darkWebScanning,
      autoSetup2FA: workspace.autoSetup2FA,
      autoRegenerateWeakPasswords: workspace.autoRegenerateWeakPasswords,
      runDarkWebAudit: workspace.runDarkWebAudit,
      runBrokerAutoScan: workspace.runBrokerAutoScan,
      gdprDispatches: workspace.gdprDispatches,
      gdprSending: workspace.gdprSending,
      gdprSyncingReplies: workspace.gdprSyncingReplies,
      sendGdprAutoBatch: workspace.sendGdprAutoBatch,
      syncGdprGmailReplies: workspace.syncGdprGmailReplies,
      encryptedTotpBundle: workspace.encryptedTotpBundle,
      saveEncryptedTotpBundle: workspace.saveEncryptedTotpBundle,
      gmailAutoDiscoveryBusy: workspace.gmailAutoDiscoveryBusy,
      lastGmailAutoDiscoveryAt: workspace.lastGmailAutoDiscoveryAt,
      overdueGdprCount: workspace.overdueGdprCount,
      runGmailAutoDiscovery: workspace.runGmailAutoDiscovery,
    }),
    [ui, lock, monitoring, workspace]
  );

  return <SecurityContext.Provider value={value}>{children}</SecurityContext.Provider>;
}

export function SecurityProvider({ children }: { children: React.ReactNode }) {
  return (
    <ToastUiProvider>
      <LockSecurityProvider>
        <MonitoringAlertsProvider>
          <AuthWorkspaceProvider>
            <SecurityFacadeProvider>{children}</SecurityFacadeProvider>
          </AuthWorkspaceProvider>
        </MonitoringAlertsProvider>
      </LockSecurityProvider>
    </ToastUiProvider>
  );
}

export function useSecurity(): SecurityContextValue {
  const ctx = useContext(SecurityContext);
  if (!ctx) throw new Error('useSecurity doit être utilisé dans SecurityProvider');
  return ctx;
}
