import React from 'react';
import { ShieldAlert } from 'lucide-react';

interface State {
  hasError: boolean;
  message: string;
}

export class ErrorBoundary extends React.Component<{ children: React.ReactNode }, State> {
  constructor(props: { children: React.ReactNode }) {
    super(props);
    this.state = { hasError: false, message: '' };
  }

  static getDerivedStateFromError(error: Error): State {
    return {
      hasError: true,
      message: error?.message || 'Une erreur inattendue est survenue.',
    };
  }

  componentDidCatch(error: Error) {
    console.error('Vigilys ErrorBoundary:', error);
  }

  render() {
    if (this.state.hasError) {
      return (
        <div className="min-h-screen flex items-center justify-center bg-[#FBF9F5] dark:bg-[#0E0D0C] p-6">
          <div className="max-w-lg w-full bg-white dark:bg-[#161513] border border-[#E7E1D6] dark:border-[#2E2A25] rounded-3xl p-8 shadow-xl">
            <div className="flex items-center gap-3 text-[#B83824] dark:text-[#E57A61] mb-4">
              <ShieldAlert className="w-6 h-6 shrink-0" aria-hidden="true" />
              <h1 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
                Incident d&apos;affichage détecté
              </h1>
            </div>
            <p className="text-sm text-[#5C554D] dark:text-[#A39B8F] mb-6 leading-relaxed">
              Votre espace de sécurité a rencontré une erreur technique. Vos données chiffrées restent intactes sur votre appareil.
            </p>
            <button
              type="button"
              onClick={() => window.location.reload()}
              className="px-5 py-2.5 text-sm font-semibold rounded-full bg-[#1F5E43] text-white hover:bg-[#174A34] dark:bg-[#38C693] dark:text-[#0E0D0C] dark:hover:bg-[#2FB483] transition-colors cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
            >
              Recharger l&apos;application
            </button>
          </div>
        </div>
      );
    }
    return this.props.children;
  }
}
