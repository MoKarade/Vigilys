import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  AlertTriangle,
  Compass,
  Database,
  KeyRound,
  Lock,
  Search,
  Shield,
  Sliders,
  Sparkles,
  Wifi,
  X,
} from 'lucide-react';
import { useSecurity } from '../context/SecurityContext';
import type { NavSection, ToolTab } from '../types/security';
import { ModalDialog } from './ModalDialog';

interface QuickSearchModalProps {
  open: boolean;
  onClose: () => void;
  onNavigate: (section: NavSection, tool?: ToolTab) => void;
}

interface SearchEntry {
  id: string;
  label: string;
  subtitle: string;
  group: string;
  section: NavSection;
  tool?: ToolTab;
  icon: React.ComponentType<{ className?: string }>;
}

const STATIC_ENTRIES: SearchEntry[] = [
  {
    id: 'nav_overview',
    label: 'Accueil',
    subtitle: 'Bilan simple, priorité du moment et vos 17 sites',
    group: 'Navigation',
    section: 'overview',
    icon: Compass,
  },
  {
    id: 'nav_journal',
    label: 'Alertes & fuites',
    subtitle: 'Ce qui demande votre attention expliqué en français simple',
    group: 'Navigation',
    section: 'journal',
    icon: AlertTriangle,
  },
  {
    id: 'tool_phishing',
    label: 'Vérifier un lien ou message',
    subtitle: 'Repérer une arnaque (SMS, colis, faux site) avant de cliquer',
    group: 'Outils',
    section: 'tools',
    tool: 'phishing',
    icon: Sparkles,
  },
  {
    id: 'tool_vault',
    label: 'Codes de connexion & coffre',
    subtitle: 'Codes à 6 chiffres, notes privées et sauvegarde de secours',
    group: 'Outils',
    section: 'tools',
    tool: 'vault',
    icon: Lock,
  },
  {
    id: 'tool_passwords',
    label: 'Mots de passe',
    subtitle: 'Trouver les mots de passe trop faibles ou utilisés partout',
    group: 'Outils',
    section: 'tools',
    tool: 'passwords',
    icon: KeyRound,
  },
  {
    id: 'tool_network',
    label: 'Mes 17 sites & Wi-Fi',
    subtitle: 'Vérifier si vos sites sont en ligne et votre connexion sûre',
    group: 'Outils',
    section: 'tools',
    tool: 'network',
    icon: Wifi,
  },
  {
    id: 'nav_connect',
    label: 'Mes comptes reliés',
    subtitle: 'Google, Gmail et liste de vos comptes suivis',
    group: 'Outils',
    section: 'connect',
    icon: Shield,
  },
  {
    id: 'nav_control',
    label: 'Appareils & accès',
    subtitle: 'Voir qui est connecté et couper l’accès en cas de vol',
    group: 'Outils',
    section: 'control',
    icon: Sliders,
  },
  {
    id: 'tool_privacy',
    label: 'Vie privée & blocage pub',
    subtitle: 'Effacer vos coordonnées en ligne et bloquer les traqueurs',
    group: 'Plus d’outils',
    section: 'tools',
    tool: 'privacy',
    icon: Database,
  },
  {
    id: 'tool_files',
    label: 'Nettoyer un fichier ou une photo',
    subtitle: 'Retirer le lieu et les infos cachées avant d’envoyer une image',
    group: 'Plus d’outils',
    section: 'tools',
    tool: 'files',
    icon: Sliders,
  },
];

export function QuickSearchModal({ open, onClose, onNavigate }: QuickSearchModalProps) {
  const { services, alerts, brokers, vaultItems } = useSecurity();
  const [query, setQuery] = useState('');
  const [selectedIndex, setSelectedIndex] = useState(0);
  const inputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (open) {
      setQuery('');
      setSelectedIndex(0);
    }
  }, [open]);

  const allEntries = useMemo<SearchEntry[]>(() => {
    const dynamic: SearchEntry[] = [
      ...services.map((s) => ({
        id: `svc_${s.id}`,
        label: s.name,
        subtitle: `${s.category} · ${s.accountEmail || 'Compte suivi'}`,
        group: 'Comptes',
        section: 'connect' as NavSection,
        icon: Shield,
      })),
      ...alerts
        .filter((a) => a.status === 'active')
        .map((a) => ({
          id: `alt_${a.id}`,
          label: a.title,
          subtitle: `${a.source} · ${a.identifier}`,
          group: 'Alertes',
          section: 'journal' as NavSection,
          icon: AlertTriangle,
        })),
      ...brokers.map((b) => ({
        id: `brk_${b.id}`,
        label: b.name,
        subtitle: `Courtier RGPD · ${b.region}`,
        group: 'Courtiers',
        section: 'tools' as NavSection,
        tool: 'privacy' as ToolTab,
        icon: Database,
      })),
      ...vaultItems.map((v) => ({
        id: `vlt_${v.id}`,
        label: v.title,
        subtitle: `Coffre chiffré · ${v.category}`,
        group: 'Coffre',
        section: 'tools' as NavSection,
        tool: 'vault' as ToolTab,
        icon: Lock,
      })),
    ];
    return [...STATIC_ENTRIES, ...dynamic];
  }, [alerts, brokers, services, vaultItems]);

  const results = useMemo(() => {
    const q = query.trim().toLowerCase();
    if (!q) return allEntries.slice(0, 9);
    return allEntries
      .filter(
        (item) =>
          item.label.toLowerCase().includes(q) ||
          item.subtitle.toLowerCase().includes(q) ||
          item.group.toLowerCase().includes(q)
      )
      .slice(0, 12);
  }, [allEntries, query]);

  useEffect(() => {
    setSelectedIndex(0);
  }, [query]);

  const selectEntry = (entry: SearchEntry) => {
    onNavigate(entry.section, entry.tool);
    onClose();
  };

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (results.length === 0) return;
    if (e.key === 'ArrowDown') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev + 1) % results.length);
    } else if (e.key === 'ArrowUp') {
      e.preventDefault();
      setSelectedIndex((prev) => (prev - 1 + results.length) % results.length);
    } else if (e.key === 'Enter') {
      e.preventDefault();
      const target = results[selectedIndex] || results[0];
      if (target) selectEntry(target);
    }
  };

  return (
    <ModalDialog
      open={open}
      onClose={onClose}
      labelledBy="quick-search-title"
      initialFocusRef={inputRef}
      maxWidthClass="max-w-lg"
    >
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-2">
          <h2 id="quick-search-title" className="text-xs font-mono uppercase tracking-wide text-[var(--text-muted)]">
            Recherche rapide · Ctrl+K
          </h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Fermer la recherche"
            className="text-[var(--text-muted)] hover:text-[var(--text-primary)] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        <div className="relative">
          <Search
            className="w-4 h-4 text-[var(--text-muted)] absolute left-3.5 top-1/2 -translate-y-1/2"
            aria-hidden="true"
          />
          <input
            ref={inputRef}
            type="text"
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            onKeyDown={handleKeyDown}
            placeholder="Aller à un outil, compte, alerte, site ou coffre…"
            aria-label="Rechercher dans Vigilys"
            className="w-full pl-10 pr-4 py-2.5 text-sm rounded-2xl border border-[var(--border-strong)] bg-[var(--bg-canvas)] text-[var(--text-primary)] focus:outline-none focus:border-[var(--accent)]"
          />
        </div>

        {results.length === 0 ? (
          <p className="py-6 text-center text-xs text-[var(--text-muted)]">
            Aucun résultat pour « {query} ».
          </p>
        ) : (
          <ul className="max-h-72 overflow-y-auto divide-y divide-[var(--border-subtle)] pr-1">
            {results.map((item, idx) => {
              const Icon = item.icon;
              const active = idx === selectedIndex;
              return (
                <li key={item.id}>
                  <button
                    type="button"
                    onClick={() => selectEntry(item)}
                    className={`w-full px-3 py-2.5 rounded-xl flex items-center justify-between gap-3 text-left transition-colors cursor-pointer ${
                      active
                        ? 'bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--text-primary)]'
                        : 'hover:bg-[var(--bg-elevated)] text-[var(--text-primary)]'
                    }`}
                  >
                    <div className="flex items-center gap-3 min-w-0">
                      <Icon className="w-4 h-4 text-[var(--accent)] shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <p className="text-xs font-semibold truncate">{item.label}</p>
                        <p className="text-[11px] text-[var(--text-muted)] truncate">
                          {item.subtitle}
                        </p>
                      </div>
                    </div>
                    <span className="px-2 py-0.5 rounded-full text-[10px] font-mono bg-[var(--bg-elevated)] text-[var(--text-muted)] shrink-0">
                      {item.group}
                    </span>
                  </button>
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </ModalDialog>
  );
}
