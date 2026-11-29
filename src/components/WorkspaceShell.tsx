import React, { useState } from 'react';
import {
  Activity,
  Bell,
  ChevronLeft,
  ChevronRight,
  Cpu,
  FileWarning,
  Globe2,
  History,
  LogOut,
  MailWarning,
  Menu,
  Moon,
  QrCode,
  SearchCode,
  ShieldAlert,
  ShieldCheck,
  ShoppingBag,
  Sun,
  User,
  Wrench,
  X,
} from 'lucide-react';
import { useAuth } from '../context/AuthContext';
import { PhishShieldLogo } from './PhishShieldLogo';

export type AppRoute =
  | 'landing'
  | 'login'
  | 'register'
  | 'dashboard'
  | 'scanner'
  | 'brandguard'
  | 'messages'
  | 'qr'
  | 'threat-intel'
  | 'model-intel'
  | 'lab'
  | 'reports'
  | 'history'
  | 'alerts'
  | 'profile'
  | 'admin';

interface NavItem {
  route: AppRoute;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
  adminOnly?: boolean;
}

const NAV_GROUPS: Array<{ title: string; items: NavItem[] }> = [
  {
    title: 'Operations',
    items: [
      { route: 'dashboard', label: 'Command Centre', icon: Activity },
      { route: 'scanner', label: 'URL Scanner', icon: SearchCode },
      { route: 'brandguard', label: 'BrandGuard', icon: ShieldCheck },
      { route: 'messages', label: 'Email & SMS', icon: MailWarning },
      { route: 'qr', label: 'QuishGuard QR', icon: QrCode },
    ],
  },
  {
    title: 'Intelligence',
    items: [
      { route: 'threat-intel', label: 'Threat Intel', icon: Globe2 },
      { route: 'model-intel', label: 'Model Intel', icon: Cpu },
      { route: 'history', label: 'Scan History', icon: History },
      { route: 'reports', label: 'Threat Reports', icon: FileWarning },
    ],
  },
  {
    title: 'E-Commerce Lab',
    items: [
      { route: 'lab', label: 'ShieldMart Lab', icon: ShoppingBag },
    ],
  },
  {
    title: 'System',
    items: [
      { route: 'alerts', label: 'Security Alerts', icon: Bell },
      { route: 'profile', label: 'Profile', icon: User },
      { route: 'admin', label: 'Admin Console', icon: Wrench, adminOnly: true },
    ],
  },
];

export function WorkspaceShell({
  activeRoute,
  onNavigate,
  pageTitle,
  children,
}: {
  activeRoute: AppRoute;
  onNavigate: (route: AppRoute) => void;
  pageTitle: string;
  children: React.ReactNode;
}) {
  const { user, theme, toggleTheme, unreadNotifications, logout } = useAuth();
  const [collapsed, setCollapsed] = useState(false);
  const [mobileOpen, setMobileOpen] = useState(false);

  const handleNav = (route: AppRoute) => {
    onNavigate(route);
    setMobileOpen(false);
  };

  const sidebarContent = (
    <div className="flex flex-col h-full">
      <div className="h-16 px-4 flex items-center justify-between border-b border-slate-200 dark:border-slate-800/90 shrink-0">
        <button
          onClick={() => handleNav('landing')}
          className="flex items-center gap-2.5 text-left focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500 rounded-md"
        >
          <PhishShieldLogo className="w-7 h-7 shrink-0" />
          {!collapsed && (
            <span className="font-display font-bold text-base tracking-tight text-slate-900 dark:text-slate-50 whitespace-nowrap">
              PhishShield
            </span>
          )}
        </button>
        <button
          onClick={() => setCollapsed((c) => !c)}
          className="hidden lg:inline-flex p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
          aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
        >
          {collapsed ? <ChevronRight className="w-4 h-4" /> : <ChevronLeft className="w-4 h-4" />}
        </button>
      </div>

      <nav className="flex-1 overflow-y-auto px-3 py-4 space-y-5">
        {NAV_GROUPS.map((group) => {
          const visibleItems = group.items.filter(
            (it) => !it.adminOnly || user?.role === 'admin'
          );
          if (visibleItems.length === 0) return null;
          return (
            <div key={group.title}>
              {!collapsed && (
                <div className="px-2.5 mb-1.5 text-[11px] font-semibold tracking-wider text-slate-400 dark:text-slate-500">
                  {group.title}
                </div>
              )}
              <div className="space-y-0.5">
                {visibleItems.map((item) => {
                  const Icon = item.icon;
                  const active = activeRoute === item.route;
                  return (
                    <button
                      key={item.route}
                      onClick={() => handleNav(item.route)}
                      title={collapsed ? item.label : undefined}
                      className={`w-full flex items-center gap-3 px-2.5 py-2 rounded-md text-sm font-medium transition-colors whitespace-nowrap ${
                        active
                          ? 'bg-blue-600/10 text-blue-600 dark:bg-blue-500/15 dark:text-cyan-300'
                          : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800/60'
                      }`}
                    >
                      <Icon className="w-4 h-4 shrink-0" />
                      {!collapsed && <span className="truncate">{item.label}</span>}
                      {!collapsed && item.route === 'alerts' && unreadNotifications > 0 && (
                        <span className="ml-auto font-mono text-xs tabular-nums text-blue-600 dark:text-cyan-400">
                          {unreadNotifications}
                        </span>
                      )}
                    </button>
                  );
                })}
              </div>
            </div>
          );
        })}
      </nav>

      <div className="p-3 border-t border-slate-200 dark:border-slate-800/90 shrink-0">
        {user ? (
          <button
            onClick={async () => {
              await logout();
              handleNav('landing');
            }}
            className="w-full flex items-center gap-3 px-2.5 py-2 rounded-md text-sm font-medium text-slate-600 dark:text-slate-400 hover:text-red-600 dark:hover:text-red-400 hover:bg-slate-100 dark:hover:bg-slate-800/60 transition-colors"
          >
            <LogOut className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Sign Out</span>}
          </button>
        ) : (
          <button
            onClick={() => handleNav('login')}
            className="w-full flex items-center gap-3 px-2.5 py-2 rounded-md text-sm font-medium text-blue-600 dark:text-cyan-400 hover:bg-blue-50 dark:hover:bg-slate-800/60 transition-colors"
          >
            <ShieldAlert className="w-4 h-4 shrink-0" />
            {!collapsed && <span>Sign In</span>}
          </button>
        )}
      </div>
    </div>
  );

  return (
    <div className="min-h-screen flex bg-slate-50 dark:bg-[#0B0F17] text-slate-900 dark:text-slate-100">
      {/* Desktop Sidebar */}
      <aside
        className={`hidden lg:block shrink-0 border-r border-slate-200 dark:border-slate-800/90 bg-white dark:bg-[#0F1522] transition-all duration-200 ${
          collapsed ? 'w-[72px]' : 'w-60'
        }`}
      >
        <div className="sticky top-0 h-screen">{sidebarContent}</div>
      </aside>

      {/* Mobile Sidebar Drawer */}
      {mobileOpen && (
        <div className="fixed inset-0 z-50 lg:hidden flex">
          <div className="fixed inset-0 bg-black/50" onClick={() => setMobileOpen(false)} />
          <aside className="relative w-64 max-w-[80vw] bg-white dark:bg-[#0F1522] border-r border-slate-200 dark:border-slate-800 z-10">
            <button
              onClick={() => setMobileOpen(false)}
              className="absolute top-4 right-3 p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:text-slate-400"
              aria-label="Close menu"
            >
              <X className="w-4 h-4" />
            </button>
            {sidebarContent}
          </aside>
        </div>
      )}

      {/* Main Content Area */}
      <div className="flex-1 min-w-0 flex flex-col">
        <header className="sticky top-0 z-30 h-16 px-4 sm:px-6 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#0B0F17]/95 backdrop-blur-sm flex items-center justify-between gap-4">
          <div className="flex items-center gap-3 min-w-0">
            <button
              onClick={() => setMobileOpen(true)}
              className="lg:hidden p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300"
              aria-label="Open navigation"
            >
              <Menu className="w-4 h-4" />
            </button>
            <div className="flex items-center gap-2 text-sm min-w-0">
              <span className="text-slate-400 dark:text-slate-500 hidden sm:inline">PhishShield</span>
              <span className="text-slate-300 dark:text-slate-700 hidden sm:inline">/</span>
              <h1 className="font-display font-semibold text-slate-900 dark:text-slate-50 truncate">
                {pageTitle}
              </h1>
            </div>
          </div>

          <div className="flex items-center gap-2 sm:gap-3 shrink-0">
            <button
              onClick={toggleTheme}
              className="p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              aria-label={theme === 'dark' ? 'Switch to light mode' : 'Switch to dark mode'}
            >
              {theme === 'dark' ? <Sun className="w-4 h-4" /> : <Moon className="w-4 h-4" />}
            </button>

            {user && (
              <button
                onClick={() => onNavigate('alerts')}
                className="relative p-2 rounded-md border border-slate-200 dark:border-slate-800 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
                aria-label="Security Alerts"
              >
                <Bell className="w-4 h-4" />
                {unreadNotifications > 0 && (
                  <span className="absolute -top-1 -right-1 min-w-[16px] h-4 px-1 rounded-sm bg-blue-600 text-white font-mono text-[10px] leading-4 text-center tabular-nums">
                    {unreadNotifications}
                  </span>
                )}
              </button>
            )}

            {user ? (
              <button
                onClick={() => onNavigate('profile')}
                className="flex items-center gap-2 px-3 py-1.5 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800/70 transition-colors"
              >
                {user.avatarUrl ? (
                  <img
                    src={user.avatarUrl}
                    alt={user.name}
                    className="w-6 h-6 rounded-sm object-cover shrink-0"
                  />
                ) : (
                  <span className="w-6 h-6 rounded-sm bg-blue-600/15 text-blue-600 dark:bg-cyan-400/15 dark:text-cyan-300 font-display font-bold text-xs flex items-center justify-center">
                    {user.name.slice(0, 1).toUpperCase()}
                  </span>
                )}
                <span className="hidden sm:inline text-xs font-medium text-slate-800 dark:text-slate-200 max-w-[130px] truncate">
                  {user.name}
                </span>
              </button>
            ) : (
              <button
                onClick={() => onNavigate('login')}
                className="px-4 py-2 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-semibold transition-colors whitespace-nowrap"
              >
                Sign In
              </button>
            )}
          </div>
        </header>

        <main className="flex-1 p-4 sm:p-6 lg:p-8 max-w-[1440px] w-full mx-auto">
          {children}
        </main>
      </div>
    </div>
  );
}
