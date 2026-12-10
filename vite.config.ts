import tailwindcss from '@tailwindcss/vite';
import react from '@vitejs/plugin-react';
import path from 'path';
import { defineConfig } from 'vite';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': path.resolve(import.meta.dirname, '.'),
    },
  },
  build: {
    rollupOptions: {
      output: {
        manualChunks(id) {
          const normalized = id.replace(/\\/g, '/');
          if (
            normalized.includes('/node_modules/firebase/') ||
            normalized.includes('/node_modules/@firebase/')
          ) {
            return 'firebase';
          }
          if (
            normalized.includes('/node_modules/recharts/') ||
            normalized.includes('/node_modules/d3-')
          ) {
            return 'recharts';
          }
        },
      },
    },
  },
});
