interface GoogleSignInButtonProps {
  onClick: () => void;
  disabled?: boolean;
  label?: string;
  compact?: boolean;
  fullWidth?: boolean;
}

export function GoogleSignInButton({
  onClick,
  disabled = false,
  label = 'Connecter Google',
  compact = false,
  fullWidth = false,
}: GoogleSignInButtonProps) {
  return (
    <button
      type="button"
      onClick={onClick}
      disabled={disabled}
      className={`${
        fullWidth ? 'w-full' : ''
      } inline-flex items-center justify-center gap-2.5 ${
        compact ? 'px-3.5 py-2 text-xs' : 'px-5 py-2.5 text-sm'
      } rounded-full font-medium bg-white hover:bg-[#FAF8F4] dark:bg-[#25221E] dark:hover:bg-[#2E2A25] text-[#1F1D1A] dark:text-[#F2EFE9] border border-[#DDD6C9] dark:border-[#3A352E] transition-colors whitespace-nowrap shrink-0 disabled:opacity-60 cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#2D6A4F] dark:focus-visible:ring-[#74C69D]`}
    >
      <svg
        width="16"
        height="16"
        viewBox="0 0 24 24"
        aria-hidden="true"
        className="shrink-0"
      >
        <path
          fill="#4285F4"
          d="M23.49 12.27c0-.79-.07-1.54-.19-2.27H12v4.51h6.47a5.53 5.53 0 0 1-2.4 3.63v3h3.88c2.27-2.09 3.54-5.17 3.54-8.87z"
        />
        <path
          fill="#34A853"
          d="M12 24c3.24 0 5.95-1.07 7.94-2.91l-3.88-3c-1.07.72-2.45 1.15-4.06 1.15-3.12 0-5.77-2.11-6.72-4.95H1.28v3.09A12 12 0 0 0 12 24z"
        />
        <path
          fill="#FBBC05"
          d="M5.28 14.29a7.2 7.2 0 0 1 0-4.58V6.62H1.28a12 12 0 0 0 0 10.76l4-3.09z"
        />
        <path
          fill="#EA4335"
          d="M12 4.77c1.76 0 3.34.61 4.58 1.8l3.43-3.43C17.95 1.19 15.24 0 12 0A12 12 0 0 0 1.28 6.62l4 3.09C6.23 6.88 8.88 4.77 12 4.77z"
        />
      </svg>
      <span>{label}</span>
    </button>
  );
}
