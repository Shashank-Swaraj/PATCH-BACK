import { fileURLToPath } from 'node:url';
import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

const here = (relative) => fileURLToPath(new URL(relative, import.meta.url));

// The playground runs the same engine as the CLI, straight from ../src.
// Nothing is sent to a server: analysis happens in the browser.
export default defineConfig({
  base: process.env.VITE_BASE ?? '/',
  plugins: [react()],
  resolve: {
    alias: {
      '@engine': here('../src/index.js'),
      '@benchmark': here('../benchmark'),
    },
  },
  server: { fs: { allow: [here('..')] } },
  build: {
    outDir: 'dist',
    sourcemap: true,
    // Babel and CodeMirror are large but cached separately from the app code.
    chunkSizeWarningLimit: 800,
    rolldownOptions: {
      output: {
        // Separate long-lived vendor chunks so a playground change does not re-download Babel.
        codeSplitting: {
          groups: [
            { name: 'babel', test: /node_modules[\\/]@babel[\\/]/ },
            { name: 'editor', test: /node_modules[\\/](@codemirror|@lezer|@uiw|crelt|style-mod|w3c-keyname)[\\/]/ },
            { name: 'react', test: /node_modules[\\/](react|react-dom|scheduler)[\\/]/ },
          ],
        },
      },
    },
  },
});
