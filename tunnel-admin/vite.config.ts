import { defineConfig, loadEnv } from 'vite'
import react from '@vitejs/plugin-react'

// tunnel-admin is a standalone frontend project (decoupled from tunnel-server).
// VITE_API_BASE: API base URL at runtime (empty = same origin via reverse proxy).
// VITE_DEV_API_TARGET: backend target for the local dev server proxy.
// loadEnv reads .env / .env.local / .env.development / .env.dev into the config.
export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '')
  const devTarget = env.VITE_DEV_API_TARGET || 'https://127.0.0.1:8443'
  return {
    base: './',
    plugins: [react()],
    define: {
      __API_BASE__: JSON.stringify(env.VITE_API_BASE || ''),
    },
    build: {
      outDir: 'dist',
      emptyOutDir: true,
      sourcemap: false,
    },
    server: {
      host: '127.0.0.1',
      port: 5173,
      proxy: mode === 'development' ? {
        '/api': { target: devTarget, secure: false, changeOrigin: true },
      } : undefined,
    },
  }
})
