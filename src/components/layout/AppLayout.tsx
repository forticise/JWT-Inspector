import { useState, type ReactNode } from 'react';
import { Link, NavLink } from 'react-router-dom';
import { Lock, Menu, Moon, Shield, Sun, X } from 'lucide-react';
import { useTheme } from '../../context/ThemeContext';

const NAV_ITEMS = [
  { to: '/', label: 'Inspector', end: true },
  { to: '/jwks', label: 'JWKS' },
  { to: '/compare', label: 'Compare' },
  { to: '/generator', label: 'Generator' },
  { to: '/timestamps', label: 'Timestamps' },
  { to: '/docs', label: 'Docs' },
];

export function AppLayout({ children }: { children: ReactNode }) {
  const { theme, toggleTheme } = useTheme();
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);

  return (
    <div className="min-h-screen flex flex-col bg-slate-50 text-slate-900 dark:bg-[#070c17] dark:text-slate-100 transition-colors duration-150">
      <header className="sticky top-0 z-40 border-b border-slate-200 dark:border-slate-800/90 bg-white/95 dark:bg-[#070c17]/95 backdrop-blur-sm">
        <div className="mx-auto flex h-14 max-w-[1440px] items-center justify-between gap-4 px-4 sm:px-6 lg:px-8">
          {/* Brand zone */}
          <Link
            to="/"
            className="flex items-center gap-2.5 whitespace-nowrap shrink-0 group focus-visible:rounded"
            aria-label="Forticise JWT Inspector Home"
          >
            <span className="flex h-8 w-8 items-center justify-center rounded-lg border border-cyan-500/30 bg-blue-600/10 dark:bg-cyan-500/10 text-blue-600 dark:text-cyan-400">
              <Shield className="h-4 w-4" aria-hidden="true" />
            </span>
            <span className="flex items-baseline gap-2">
              <span className="text-sm font-bold tracking-wider text-slate-900 dark:text-white">
                FORTICISE
              </span>
              <span className="hidden sm:inline text-sm font-medium text-slate-500 dark:text-slate-400">
                JWT Inspector
              </span>
            </span>
          </Link>

          {/* Primary navigation */}
          <nav
            aria-label="Primary"
            className="hidden md:flex items-center gap-1 lg:gap-2"
          >
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                className={({ isActive }) =>
                  `relative px-3 py-1.5 text-sm font-medium whitespace-nowrap shrink-0 rounded-md transition-colors ${
                    isActive
                      ? 'text-blue-600 dark:text-cyan-400 bg-blue-50 dark:bg-cyan-500/10'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800/60'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>

          {/* Controls zone */}
          <div className="flex items-center gap-3 shrink-0">
            <div
              className="hidden xl:flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap"
              title="Your JWT data stays in your browser. Forticise does not receive your token."
            >
              <Lock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
              <span>Local-only processing</span>
            </div>

            <button
              type="button"
              onClick={toggleTheme}
              className="inline-flex h-9 w-9 items-center justify-center rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white transition-colors"
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} mode`}
            >
              {theme === 'dark' ? (
                <Sun className="h-4 w-4" aria-hidden="true" />
              ) : (
                <Moon className="h-4 w-4" aria-hidden="true" />
              )}
            </button>

            <button
              type="button"
              onClick={() => setMobileMenuOpen((prev) => !prev)}
              className="inline-flex md:hidden h-9 w-9 items-center justify-center rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 text-slate-700 dark:text-slate-200"
              aria-label="Toggle navigation menu"
              aria-expanded={mobileMenuOpen}
            >
              {mobileMenuOpen ? <X className="h-4 w-4" /> : <Menu className="h-4 w-4" />}
            </button>
          </div>
        </div>

        {/* Mobile navigation drawer */}
        {mobileMenuOpen && (
          <nav
            aria-label="Mobile"
            className="md:hidden border-t border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] px-4 py-3 flex flex-col gap-1"
          >
            {NAV_ITEMS.map((item) => (
              <NavLink
                key={item.to}
                to={item.to}
                end={item.end}
                onClick={() => setMobileMenuOpen(false)}
                className={({ isActive }) =>
                  `px-3 py-2.5 rounded-md text-sm font-medium ${
                    isActive
                      ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-600 dark:text-cyan-400'
                      : 'text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'
                  }`
                }
              >
                {item.label}
              </NavLink>
            ))}
          </nav>
        )}
      </header>

      <main className="flex-1 mx-auto w-full max-w-[1440px] px-4 sm:px-6 lg:px-8 py-6">
        {children}
      </main>

      <footer className="border-t border-slate-200 dark:border-slate-800/80 bg-white dark:bg-[#070c17] mt-auto">
        <div className="mx-auto max-w-[1440px] px-4 sm:px-6 lg:px-8 py-5 flex flex-col sm:flex-row items-start sm:items-center justify-between gap-3 text-xs text-slate-500 dark:text-slate-400">
          <div className="flex items-center gap-2">
            <Lock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
            <span>
              Your JWT data stays in your browser. Forticise does not receive your token.
            </span>
          </div>
          <div className="flex items-center gap-4 flex-wrap">
            <Link to="/docs" className="hover:text-slate-900 dark:hover:text-slate-200 transition-colors">
              Documentation
            </Link>
            <span aria-hidden="true">·</span>
            <span>MIT License</span>
            <span aria-hidden="true">·</span>
            <span>Forticise JWT Inspector</span>
          </div>
        </div>
      </footer>
    </div>
  );
}
