import { defineConfig } from 'tsup';

/** Bundles ESM + CJS + .d.ts. Minification keeps the <3KB-gzip budget. */
export default defineConfig({
  entry: ['src/index.ts'],
  format: ['esm', 'cjs'],
  dts: true,
  minify: true,
  sourcemap: false,
  clean: true,
  treeshake: true,
  bundle: true,
  splitting: false,
  platform: 'neutral',
  target: 'es2022',
});
