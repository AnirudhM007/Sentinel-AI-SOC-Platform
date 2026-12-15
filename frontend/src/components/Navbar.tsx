import { Shield } from 'lucide-react';

interface NavbarProps {
  activeTab: string;
  setActiveTab: (tab: string) => void;
  mockMode: boolean;
}

const pages = [
  ['dashboard', 'Overview'], ['alerts', 'Alerts'], ['logs', 'Logs'],
  ['investigation', 'Investigations'], ['scenarios', 'Import & demos'], ['settings', 'Settings'],
];

export function Navbar({ activeTab, setActiveTab, mockMode }: NavbarProps) {
  return (
    <header className="sticky top-0 z-40 bg-canvas border-b border-white/10">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 flex flex-wrap items-center justify-between gap-x-5 lg:h-16">
        <button onClick={() => setActiveTab('dashboard')} className="flex items-center gap-2 py-3 text-lg tracking-tight font-semibold">
          <Shield size={20} className="text-emerald-300" /> Sentinel AI
        </button>
        <nav aria-label="Main" className="order-last lg:order-none flex w-full lg:w-auto gap-1 flex-wrap sm:flex-nowrap pb-2 lg:pb-0">
          {pages.map(([id, label]) => (
            <button key={id} aria-current={activeTab === id ? 'page' : undefined}
              onClick={() => setActiveTab(id)}
              className="whitespace-nowrap px-2 sm:px-3 py-2 text-sm font-medium text-zinc-400 rounded-lg hover:bg-white/5 hover:text-white aria-[current=page]:bg-emerald-300/10 aria-[current=page]:text-emerald-300">
              {label}
            </button>
          ))}
        </nav>
        <span className="text-xs text-zinc-400 flex items-center gap-2">
          <span className="size-1.5 rounded-full bg-current" />{mockMode ? 'Mock reasoning' : 'Online reasoning'}
        </span>
      </div>
    </header>
  );
}
