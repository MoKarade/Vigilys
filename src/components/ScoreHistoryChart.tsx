import React, { useEffect, useState } from 'react';
import {
  Area,
  AreaChart,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { ScoreSnapshot } from '../types/security';

export type ScoreHistoryRange = 7 | 14 | 30;

export interface ScoreHistoryChartProps {
  data: ScoreSnapshot[];
  range: ScoreHistoryRange;
  onRangeChange: (range: ScoreHistoryRange) => void;
}

function useIsDarkTheme(): boolean {
  const [isDark, setIsDark] = useState<boolean>(() =>
    typeof document !== 'undefined'
      ? document.documentElement.classList.contains('dark')
      : true
  );

  useEffect(() => {
    if (typeof document === 'undefined' || typeof MutationObserver === 'undefined') {
      return;
    }
    const root = document.documentElement;
    const update = () => setIsDark(root.classList.contains('dark'));
    update();
    const observer = new MutationObserver(update);
    observer.observe(root, { attributes: true, attributeFilter: ['class'] });
    return () => observer.disconnect();
  }, []);

  return isDark;
}

export function ScoreHistoryChart({
  data,
  range,
  onRangeChange,
}: ScoreHistoryChartProps) {
  const isDark = useIsDarkTheme();

  if (data.length === 0) return null;

  const strokeColor = isDark ? '#38C693' : '#1F5E43';
  const tickColor = isDark ? '#A39B8F' : '#5C554D';
  const refLineColor = isDark ? '#38C693' : '#2D6A4F';

  return (
    <section aria-label="Évolution réelle du score" className="pt-7 space-y-4">
      <div className="flex items-center justify-between gap-4">
        <div className="flex items-baseline gap-3">
          <h2 className="font-display text-lg font-medium text-[#1F1D1A] dark:text-[#F2EFE9]">
            Évolution
          </h2>
          <span className="text-xs font-mono tabular-nums text-[#5C554D] dark:text-[#A39B8F]">
            {data.length} mesure{data.length > 1 ? 's' : ''}
          </span>
        </div>

        <div className="flex items-center gap-1 shrink-0" role="group" aria-label="Période du graphique">
          {([7, 14, 30] as const).map((days) => (
            <button
              key={days}
              type="button"
              onClick={() => onRangeChange(days)}
              aria-pressed={range === days}
              className={`px-2.5 py-1 text-xs font-medium rounded-full transition-colors font-mono tabular-nums cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-[#1F5E43] dark:focus-visible:ring-[#38C693] ${
                range === days
                  ? 'bg-[#1F1D1A] text-[#FAF8F4] dark:bg-[#26231F] dark:text-[#F2EFE9]'
                  : 'text-[#5C554D] hover:text-[#1F1D1A] dark:text-[#A39B8F] dark:hover:text-[#F2EFE9]'
              }`}
            >
              {days}j
            </button>
          ))}
        </div>
      </div>

      <div className="h-52 w-full" data-testid="thirty-day-score-chart">
        <ResponsiveContainer width="100%" height="100%">
          <AreaChart
            data={data}
            margin={{ top: 10, right: 12, left: -20, bottom: 0 }}
          >
            <defs>
              <linearGradient id="humanSageFill" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor={strokeColor} stopOpacity={isDark ? 0.28 : 0.22} />
                <stop offset="95%" stopColor={strokeColor} stopOpacity={0} />
              </linearGradient>
            </defs>
            <XAxis
              dataKey="dateLabel"
              tick={{ fontSize: 11, fill: tickColor }}
              axisLine={false}
              tickLine={false}
            />
            <YAxis
              domain={[0, 100]}
              ticks={[0, 50, 100]}
              tick={{ fontSize: 11, fill: tickColor }}
              axisLine={false}
              tickLine={false}
            />
            <ReferenceLine
              y={80}
              stroke={refLineColor}
              strokeDasharray="4 4"
              strokeOpacity={0.45}
            />
            <Tooltip
              content={({ active, payload }) => {
                if (!active || !payload || payload.length === 0) return null;
                const pt = payload[0].payload as ScoreSnapshot;
                return (
                  <div className="rounded-xl border border-[#DDD6C9] dark:border-[#3A352E] bg-white dark:bg-[#161513] px-3 py-2 text-xs shadow-lg">
                    <p className="text-[#5C554D] dark:text-[#A39B8F]">{pt.fullDate}</p>
                    <p className="font-display text-base font-medium text-[#1F1D1A] dark:text-[#F2EFE9] tabular-nums">
                      {pt.score}/100
                    </p>
                  </div>
                );
              }}
            />
            <Area
              type="monotone"
              dataKey="score"
              stroke={strokeColor}
              strokeWidth={2.5}
              fill="url(#humanSageFill)"
              dot={{ r: 4, fill: strokeColor, strokeWidth: 0 }}
              isAnimationActive={false}
            />
          </AreaChart>
        </ResponsiveContainer>
      </div>
    </section>
  );
}

export default ScoreHistoryChart;
