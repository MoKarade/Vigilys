#!/usr/bin/env node
/**
 * Bundles pure TypeScript Vigilys domain engines from src/utils/*
 * into cloudrun/proxy/engines.bundle.mjs (Node 24 ESM, zero external npm dependencies).
 */
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import esbuild from 'esbuild';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const entryFile = path.join(__dirname, 'engines-entry.ts');
const outFile = path.join(__dirname, 'engines.bundle.mjs');

await esbuild.build({
  entryPoints: [entryFile],
  outfile: outFile,
  bundle: true,
  platform: 'node',
  target: 'node24',
  format: 'esm',
  sourcemap: false,
  minify: false,
  logLevel: 'info',
});
