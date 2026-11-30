import { useState } from 'react';
import { Link, NavLink, Navigate, Outlet, useLocation } from 'react-router-dom';
import { Activity, LogOut, Menu, Radar, ScanSearch, ShieldCheck, SlidersHorizontal, X } from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { cn } from '../../lib/format';
import { Spinner } from '../ui/primitives';

const NAV = [
  { to: '/', label: 'Scanner', icon: ScanSearch, end: true, admin: false },
  { to: '/radar', label: 'Scam Radar', icon: Radar, end: false, admin: false },
  { to: '/admin/telemetry', label: 'SOC Telemetry', icon: Activity, end: false, admin: true },
  { to: '/admin/policies', label: 'Policies', icon: SlidersHorizontal, end: false, admin: true },
];

function TopNav() {
  const { user, isAdmin, logout } = useAuth();
  const [open, setOpen] = useState(false);
  const items = NAV.filter((n) => !n.admin || isAdmin);

  const link = (mobile: boolean) =>
    ({ isActive }: { isActive: boolean }) =>
      cn(
        'flex items-center gap-2 rounded-lg px-3 py-2 text-sm font-medium transition-colors',
        isActive ? 'bg-white/10 text-white' : 'text-slate-300 hover:bg-white/5 hover:text-white',
        mobile && 'w-full',
      );

  return (
    <header className="sticky top-0 z-40 bg-navy text-white">
      <div className="mx-auto flex h-16 max-w-7xl items-center gap-4 px-4 sm:px-6">
        <Link to="/" className="flex items-center gap-2 font-heading text-lg font-bold tracking-tight">
          <span className="grid h-8 w-8 place-items-center rounded-lg bg-primary">
            <ShieldCheck className="h-5 w-5" aria-hidden />
          </span>
          ScamShield <span className="text-primary-ring">AI</span>
        </Link>

        <nav className="ml-6 hidden items-center gap-1 md:flex" aria-label="Main">
          {items.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={link(false)}>
              <Icon className="h-4 w-4" aria-hidden />
              {label}
            </NavLink>
          ))}
        </nav>

        <div className="ml-auto hidden items-center gap-3 md:flex">
          <div className="text-right leading-tight">
            <p className="text-sm font-medium">{user?.displayName}</p>
            <p className="font-mono text-[11px] uppercase tracking-wider text-slate-400">{user?.role === 'SOC_ADMIN' ? 'SOC Admin' : 'User'}</p>
          </div>
          <button onClick={() => void logout()} className="rounded-lg p-2 text-slate-300 hover:bg-white/10 hover:text-white" aria-label="Sign out" title="Sign out">
            <LogOut className="h-4 w-4" />
          </button>
        </div>

        <button className="ml-auto rounded-lg p-2 md:hidden" onClick={() => setOpen((o) => !o)} aria-label="Toggle menu" aria-expanded={open}>
          {open ? <X className="h-5 w-5" /> : <Menu className="h-5 w-5" />}
        </button>
      </div>

      {open && (
        <nav className="border-t border-white/10 px-4 pb-4 pt-2 md:hidden" aria-label="Mobile">
          {items.map(({ to, label, icon: Icon, end }) => (
            <NavLink key={to} to={to} end={end} className={link(true)} onClick={() => setOpen(false)}>
              <Icon className="h-4 w-4" aria-hidden />
              {label}
            </NavLink>
          ))}
          <button onClick={() => void logout()} className="mt-2 flex w-full items-center gap-2 rounded-lg px-3 py-2 text-sm text-slate-300 hover:bg-white/5">
            <LogOut className="h-4 w-4" /> Sign out ({user?.email})
          </button>
        </nav>
      )}
    </header>
  );
}

export function AppShell() {
  return (
    <div className="flex min-h-screen flex-col">
      <TopNav />
      <main className="mx-auto w-full max-w-7xl flex-1 px-4 py-8 sm:px-6">
        <Outlet />
      </main>
      <footer className="border-t border-line py-6 text-center text-xs text-slate-400">
        ScamShield AI · Personal data is redacted before analysis and encrypted at rest.
      </footer>
    </div>
  );
}

/** Gate for signed-in routes (and optionally SOC admins only). */
export function RequireAuth({ admin = false }: { admin?: boolean }) {
  const { status, isAdmin } = useAuth();
  const location = useLocation();
  if (status === 'loading') return <Spinner label="Restoring your session…" className="min-h-[50vh]" />;
  if (status === 'anonymous') return <Navigate to="/login" replace state={{ from: location.pathname }} />;
  if (admin && !isAdmin) return <Navigate to="/" replace />;
  return <Outlet />;
}
