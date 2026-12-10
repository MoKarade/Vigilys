import { useMemo } from 'react';
import QRCode from 'qrcode';

interface LocalQrCodeProps {
  value: string;
  size?: number;
  label?: string;
}

/**
 * 100% offline, local React SVG QR Code renderer using a single combined SVG path.
 * Never contacts external QR APIs and never uses raw HTML injection,
 * ensuring TOTP secrets stay strictly on the user's device.
 */
export function LocalQrCode({ value, size = 148, label = 'QR Code 2FA' }: LocalQrCodeProps) {
  const qrData = useMemo(() => {
    try {
      const qr = QRCode.create(value, { errorCorrectionLevel: 'M' });
      const count = qr.modules.size;
      const quiet = 2;
      const segments: string[] = [];
      for (let y = 0; y < count; y++) {
        for (let x = 0; x < count; x++) {
          if (qr.modules.get(x, y)) {
            segments.push(`M${x + quiet},${y + quiet}h1v1h-1z`);
          }
        }
      }
      return {
        viewSize: count + quiet * 2,
        pathData: segments.join(''),
      };
    } catch {
      return null;
    }
  }, [value]);

  if (!qrData) return null;

  return (
    <div className="inline-flex items-center justify-center p-3 rounded-2xl bg-white border border-[#E7E1D6] dark:border-[#3A352E]">
      <svg
        width={size}
        height={size}
        viewBox={`0 0 ${qrData.viewSize} ${qrData.viewSize}`}
        role="img"
        aria-label={label}
        shapeRendering="crispEdges"
      >
        <rect width={qrData.viewSize} height={qrData.viewSize} fill="#FFFFFF" />
        <path d={qrData.pathData} fill="#1F1D1A" />
      </svg>
    </div>
  );
}
