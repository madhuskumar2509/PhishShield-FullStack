import { useState } from 'react';
import { AppRoute, WorkspaceShell } from './components/WorkspaceShell';
import { AuthProvider, useAuth } from './context/AuthContext';
import { AdminPage } from './pages/AdminPage';
import { AlertsPage } from './pages/AlertsPage';
import { AuthPage } from './pages/AuthPage';
import { BrandGuardPage } from './pages/BrandGuardPage';
import { DashboardPage } from './pages/DashboardPage';
import { HistoryPage } from './pages/HistoryPage';
import { LabPage } from './pages/LabPage';
import { LandingPage } from './pages/LandingPage';
import { MessageAnalyzerPage } from './pages/MessageAnalyzerPage';
import { ModelIntelPage } from './pages/ModelIntelPage';
import { ProfilePage } from './pages/ProfilePage';
import { QrScannerPage } from './pages/QrScannerPage';
import { ReportsPage } from './pages/ReportsPage';
import { ThreatIntelPage } from './pages/ThreatIntelPage';
import { UrlScannerPage } from './pages/UrlScannerPage';

const PAGE_TITLES: Record<AppRoute, string> = {
  landing: 'PhishShield',
  login: 'Sign In',
  register: 'Register',
  dashboard: 'Security Command Centre',
  scanner: 'Phishing URL Scanner',
  brandguard: 'BrandGuard Impersonation Detector',
  messages: 'Email & SMS Phishing Analyzer',
  qr: 'QuishGuard QR Threat Scanner',
  'threat-intel': 'Threat Intelligence Workspace',
  'model-intel': 'Machine Learning Intelligence',
  lab: 'ShieldMart & E-Commerce Security Lab',
  reports: 'Threat Reporting Centre',
  history: 'Scan History & Reports',
  alerts: 'Security Alerts',
  profile: 'Analyst Profile',
  admin: 'Administrator Console',
};

function PhishShieldRouter() {
  const { passwordRecoveryMode } = useAuth();
  const [route, setRoute] = useState<AppRoute>('landing');
  const [prefillScanUrl, setPrefillScanUrl] = useState<string | null>(null);

  const openScanInWorkspace = (url: string) => {
    setPrefillScanUrl(url);
    setRoute('scanner');
  };

  if (passwordRecoveryMode) {
    return <AuthPage initialMode="update-password" onNavigate={setRoute} />;
  }

  if (route === 'landing') {
    return (
      <LandingPage
        onNavigate={setRoute}
        onOpenScanInWorkspace={openScanInWorkspace}
      />
    );
  }

  if (route === 'login' || route === 'register') {
    return <AuthPage initialMode={route} onNavigate={setRoute} />;
  }

  return (
    <WorkspaceShell
      activeRoute={route}
      onNavigate={setRoute}
      pageTitle={PAGE_TITLES[route]}
    >
      {route === 'dashboard' && (
        <DashboardPage
          onNavigate={setRoute}
          onOpenScanInWorkspace={openScanInWorkspace}
        />
      )}
      {route === 'scanner' && (
        <UrlScannerPage
          prefillUrl={prefillScanUrl}
          onClearPrefill={() => setPrefillScanUrl(null)}
        />
      )}
      {route === 'brandguard' && <BrandGuardPage />}
      {route === 'messages' && (
        <MessageAnalyzerPage onOpenScanInWorkspace={openScanInWorkspace} />
      )}
      {route === 'qr' && (
        <QrScannerPage onOpenScanInWorkspace={openScanInWorkspace} />
      )}
      {route === 'threat-intel' && <ThreatIntelPage />}
      {route === 'model-intel' && <ModelIntelPage />}
      {route === 'lab' && <LabPage />}
      {route === 'reports' && <ReportsPage onNavigate={setRoute} />}
      {route === 'history' && (
        <HistoryPage
          onNavigate={setRoute}
          onOpenScanInWorkspace={openScanInWorkspace}
        />
      )}
      {route === 'alerts' && <AlertsPage onNavigate={setRoute} />}
      {route === 'profile' && <ProfilePage onNavigate={setRoute} />}
      {route === 'admin' && <AdminPage />}
    </WorkspaceShell>
  );
}

export default function App() {
  return (
    <AuthProvider>
      <PhishShieldRouter />
    </AuthProvider>
  );
}
