import { useMemo } from 'react';
import QRCode from 'qrcode';

interface LocalQrCodeProps {
  value: string;
  size?: number;
  label?: string;
}

/**
 * 100% offline, local React SVG QR Code renderer.
 * Never contacts external QR APIs and never uses raw HTML injection,
 * ensuring TOTP secrets stay strictly on the user's device.
 */
export function LocalQrCode({ value, size = 148, label = 'QR Code 2FA' }: LocalQrCodeProps) {
  const matrix = useMemo(() => {
    try {
      const qr = QRCode.create(value, { errorCorrectionLevel: 'M' });
      const count = qr.modules.size;
      const cells: Array<{ x: number; y: number }> = [];
      for (let y = 0; y < count; y++) {
        for (let x = 0; x < count; x++) {
          if (qr.modules.get(x, y)) {
            cells.push({ x, y });
          }
        }
      }
      return { count, cells };
    } catch {
      return null;
    }
  }, [value]);

  if (!matrix) return null;

  const quiet = 2;
  const viewSize = matrix.count + quiet * 2;

  return (
    <div className="inline-flex items-center justify-center p-3 rounded-2xl bg-white border border-[#E7E1D6] dark:border-[#3A352E]">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${viewSize} ${viewSize}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <rect width={viewSize} height={viewSize} fill="#FFFFFF" />
        {matrix.cells.map((c) => (
          <rect
            key={`${c.x}-${c.y}`}
            x={c.x + quiet}
            y={c.y + quiet}
            width={1}
            height={1}
            fill="#1F1D1A"
          />
        ))}
      </svg>
    </div>
  );
}
