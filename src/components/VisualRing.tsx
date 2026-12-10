import React from 'react';

interface VisualRingProps {
  value: number | null;
  size?: number;
  strokeWidth?: number;
  label?: string;
  sublabel?: string;
  icon?: React.ReactNode;
  onClick?: () => void;
  ariaLabel?: string;
}

export function getScoreStrokeClass(value: number | null): string {
  if (value === null) return 'stroke-[#DDD6C9] dark:stroke-[#332F29]';
  if (value >= 80) return 'stroke-[#1F5E43] dark:stroke-[#38C693]';
  if (value >= 55) return 'stroke-[#A66B14] dark:stroke-[#E9B44C]';
  return 'stroke-[#B83824] dark:stroke-[#E57A61]';
}

export function getScoreTextClass(value: number | null): string {
  if (value === null) return 'text-[#5C554D] dark:text-[#A39B8F]';
  if (value >= 80) return 'text-[#1F5E43] dark:text-[#74C69D]';
  if (value >= 55) return 'text-[#8F5A0C] dark:text-[#E9B44C]';
  return 'text-[#B83824] dark:text-[#E57A61]';
}

export function VisualRing({
  value,
  size = 76,
  strokeWidth = 6,
  label,
  sublabel,
  icon,
  onClick,
  ariaLabel,
}: VisualRingProps) {
  const radius = (size - strokeWidth) / 2;
  const circumference = 2 * Math.PI * radius;
  const progress = value === null ? 0 : Math.max(0, Math.min(100, value));
  const dashOffset = circumference - (circumference * progress) / 100;

  const ring = (
    <div
      className="relative inline-flex items-center justify-center shrink-0"
      style={{ width: size, height: size }}
    >
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${size} ${size}`}
        className="-rotate-90 overflow-visible"
        aria-hidden="true"
      >
        {size >= 100 && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius + 6}
            fill="none"
            strokeWidth="1"
            strokeDasharray="3 6"
            className={`${
              value === null
                ? 'stroke-[#1F5E43]/25 dark:stroke-[#38C693]/25'
                : getScoreStrokeClass(value)
            } vigilys-halo-breathe`}
            style={{ opacity: value === null ? 0.35 : 0.28 }}
          />
        )}
        <circle
          cx={size / 2}
          cy={size / 2}
          r={radius}
          fill="none"
          strokeWidth={strokeWidth}
          className="stroke-[#E7E1D6] dark:stroke-[#24211D]"
        />
        {value !== null && (
          <circle
            cx={size / 2}
            cy={size / 2}
            r={radius}
            fill="none"
            strokeWidth={strokeWidth}
            strokeLinecap="round"
            strokeDasharray={circumference}
            strokeDashoffset={dashOffset}
            className={`${getScoreStrokeClass(value)} transition-[stroke-dashoffset,stroke] duration-700 vigilys-ease-out`}
          />
        )}
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center">
        {icon ? (
          icon
        ) : (
          <span
            className={`font-display tabular-nums leading-none ${
              size >= 140 ? 'text-5xl font-medium' : size >= 90 ? 'text-2xl font-medium' : 'text-sm font-semibold'
            } ${
              value === null
                ? 'text-[#5C554D] dark:text-[#A39B8F]'
                : 'text-[#1F1D1A] dark:text-[#F2EFE9]'
            }`}
          >
            {value === null ? '—' : value}
          </span>
        )}
        {sublabel && (
          <span className="text-[11px] font-medium text-[#5C554D] dark:text-[#A39B8F] mt-1">
            {sublabel}
          </span>
        )}
      </div>
    </div>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        aria-label={ariaLabel || label}
        className="group flex flex-col items-center gap-2 p-3 rounded-2xl hover:bg-[#FAF8F4] dark:hover:bg-[#191815] transition-all duration-200 hover:scale-[1.03] active:scale-[0.98] cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693]"
      >
        {ring}
        {label && (
          <span className="text-xs font-medium text-[#4D473F] dark:text-[#CFC8BC] group-hover:text-[#1F1D1A] dark:group-hover:text-white whitespace-nowrap transition-colors">
            {label}
          </span>
        )}
      </button>
    );
  }

  return (
    <div className="flex flex-col items-center gap-2">
      {ring}
      {label && (
        <span className="text-xs font-medium text-[#4D473F] dark:text-[#CFC8BC] whitespace-nowrap">
          {label}
        </span>
      )}
    </div>
  );
}
