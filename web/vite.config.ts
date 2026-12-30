import { defineConfig, loadEnv } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), '');
  const target = env.VITE_API_TARGET || 'http://127.0.0.1:7446';
  return {
    base: '/ui/',
    plugins: [react(), tailwindcss()],
    build: { outDir: 'dist', emptyOutDir: true, target: 'es2022' },
    server: {
      port: 5173,
      proxy: {
        '/cyberstrike.v1.ControlService': { target, changeOrigin: true },
        '/api': { target, changeOrigin: true, ws: true },
      },
    },
  };
});
