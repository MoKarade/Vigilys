import React from 'react';
import { HelpCircle } from 'lucide-react';

interface PlainExplanationCardProps {
  title: string;
  purpose: string;
  impact: string;
}

export function PlainExplanationCard({ title, purpose, impact }: PlainExplanationCardProps) {
  return (
    <section
      aria-label={title}
      className="rounded-2xl border border-[var(--border-subtle)] bg-[var(--bg-surface)] px-4 py-3.5 sm:px-5 sm:py-4 flex items-start gap-3"
    >
      <span className="w-8 h-8 rounded-full bg-[#0F7A57]/12 dark:bg-[#38C693]/15 text-[var(--accent)] flex items-center justify-center shrink-0 mt-0.5">
        <HelpCircle className="w-4 h-4" aria-hidden="true" />
      </span>
      <div className="space-y-1 min-w-0 text-xs leading-relaxed">
        <p className="font-semibold text-[var(--text-primary)] text-sm">{title}</p>
        <p className="text-[var(--text-secondary)]">
          <strong className="font-semibold text-[var(--text-primary)]">À quoi ça sert : </strong>
          {purpose}
        </p>
        <p className="text-[var(--text-muted)]">
          <strong className="font-semibold text-[var(--text-secondary)]">Pourquoi c’est important : </strong>
          {impact}
        </p>
      </div>
    </section>
  );
}
