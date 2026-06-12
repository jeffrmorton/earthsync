import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';
import tailwindcss from '@tailwindcss/vite';
import { resolve } from 'path';

export default defineConfig({
  plugins: [react(), tailwindcss()],
  resolve: {
    alias: {
      '@': resolve(__dirname, 'src'),
    },
  },
  server: {
    port: 3080,
    proxy: {
      // Backend host port is env-driven (compose publishes ${PORT:-3001}:3000);
      // default matches the compose default so `pnpm dev` works out of the box.
      '/api': `http://localhost:${process.env.EARTHSYNC_API_PORT ?? '3001'}`,
      '/ws': {
        target: `ws://localhost:${process.env.EARTHSYNC_API_PORT ?? '3001'}`,
        // No path rewrite: the server's websocket route is /ws/data itself —
        // stripping the /ws prefix made Starlette 403 every dev WS handshake.
        ws: true,
      },
      '/health': `http://localhost:${process.env.EARTHSYNC_API_PORT ?? '3001'}`,
      '/metrics': `http://localhost:${process.env.EARTHSYNC_API_PORT ?? '3001'}`,
      '/key-exchange': 'http://localhost:3000',
    },
  },
  build: {
    target: 'es2025',
  },
});
