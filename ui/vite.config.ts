import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import path from 'path';

function normalizeBasePath(value: string) {
  const trimmed = value.trim();
  if (trimmed === '' || trimmed === '/') {
    return '/';
  }

  return `/${trimmed.replace(/^\/+|\/+$/g, '')}/`;
}

function buildProxy(target: string) {
  const proxyPaths = ['/v1', '/assets', '/dashboard', '/healthz', '/readyz', '/block', '/metrics'];

  return Object.fromEntries(
    proxyPaths.map((path) => [
      path,
      {
        target,
        changeOrigin: true,
        secure: false,
        headers: {
          Origin: target,
        },
      },
    ]),
  );
}

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const apiOrigin = env.SAFE_ZONE_UI_API_ORIGIN || 'http://127.0.0.1:8080';
  const basePath = normalizeBasePath(env.SAFE_ZONE_UI_BASE_PATH || '/app/');

  return {
    base: basePath,
    assetsInclude: ['**/*.lottie'],
    plugins: [react()],
    resolve: {
      alias: {
        '@': path.resolve(__dirname, './src'),
      },
    },
    server: {
      host: '127.0.0.1',
      port: 5173,
      strictPort: true,
      proxy: buildProxy(apiOrigin),
    },
    preview: {
      host: '127.0.0.1',
      port: 4173,
      strictPort: true,
    },
    build: {
      outDir: 'dist',
      // Source maps ship the original TypeScript inside the production
      // binary (embedded via internal/api/app) and are served publicly, so
      // they stay off unless explicitly requested for debugging a release.
      sourcemap: process.env.SAFE_ZONE_UI_SOURCEMAPS === 'true' ? 'hidden' : false,
      target: 'es2022',
      // Manual chunks only for libraries the entry itself needs, so they
      // stay cached across app deploys. Recharts must NOT be grouped:
      // the grouped chunk also absorbed the bundler's shared CJS helper,
      // which made every entry chunk preload all of recharts on cold
      // load. Default splitting keeps recharts in the lazy Telemetry route.
      rolldownOptions: {
        output: {
          manualChunks(id: string) {
            const normalized = id.replace(/\\/g, '/');
            if (
              normalized.includes('/node_modules/react/') ||
              normalized.includes('/node_modules/react-dom/') ||
              normalized.includes('/node_modules/react-router-dom/') ||
              normalized.includes('/node_modules/scheduler/')
            ) {
              return 'vendor-react';
            }
            if (normalized.includes('/node_modules/framer-motion/')) {
              return 'vendor-motion';
            }
            return undefined;
          },
        },
      },
    },
  };
});
