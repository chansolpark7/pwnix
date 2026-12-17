import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

// Dev: `PWNIX_API=http://127.0.0.1:8765 npm run dev`, then open /?token=<server token>.
const api = process.env.PWNIX_API || 'http://127.0.0.1:8765';

export default defineConfig({
  base: '/',
  plugins: [react()],
  server: {
    proxy: {
      '/api': { target: api, changeOrigin: true },  // server checks Host = 127.0.0.1
    },
  },
  build: {
    outDir: '../pwnix/analyzer/web/dist',
    emptyOutDir: true,
    assetsDir: 'assets',
    sourcemap: false,
    chunkSizeWarningLimit: 1500,
    rollupOptions: {
      output: {
        entryFileNames: 'assets/[name]-[hash].js',
        chunkFileNames: 'assets/[name]-[hash].js',
        assetFileNames: 'assets/[name]-[hash][extname]',
      },
    },
  },
});
