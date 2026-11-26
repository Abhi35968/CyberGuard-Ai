import react from '@vitejs/plugin-react';
import { defineConfig, loadEnv } from 'vite';

export default defineConfig(({ mode }) => {
  const env = loadEnv(mode, process.cwd(), 'BACKEND_');
  return {
    plugins: [react()],
    server: {
      host: '127.0.0.1',
      strictPort: true,
      cors: false,
      proxy: { '/api': { target: env.BACKEND_URL || 'http://127.0.0.1:8000', changeOrigin: false } },
    },
  };
});
