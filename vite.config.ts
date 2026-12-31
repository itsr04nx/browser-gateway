import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import { resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const rootDir = fileURLToPath(new URL('.', import.meta.url));
const page = process.env.UI_PAGE || 'portal';

// Each page is built separately and its JS/CSS inlined into the HTML.
// This preserves the legacy delivery model (one self-contained document
// per route): nginx exposes only explicit gateway locations per host,
// so /assets/* would not reach the gateway on internal/auth hosts and
// no nginx or auth change is needed. Rollback stays "remove dist/".
function inlineSingleFile(): Plugin {
  return {
    name: 'inline-single-file',
    enforce: 'post',
    generateBundle(_options, bundle) {
      for (const item of Object.values(bundle)) {
        if (item.type !== 'asset' || !item.fileName.endsWith('.html')) continue;
        let html = String(item.source);
        for (const [fileName, asset] of Object.entries(bundle)) {
          if (fileName === item.fileName) continue;
          const code = asset.type === 'chunk' ? asset.code : String(asset.source);
          if (fileName.endsWith('.js')) {
            const safe = code.replaceAll('</script', '<\\/script');
            html = html.replace(
              new RegExp(`<script[^>]*src="[^"]*${fileName.split('/').pop()}"[^>]*></script>`),
              () => `<script type="module">${safe}</script>`,
            );
            delete bundle[fileName];
          } else if (fileName.endsWith('.css')) {
            const safe = code.replaceAll('</style', '<\\/style');
            html = html.replace(
              new RegExp(`<link[^>]*href="[^"]*${fileName.split('/').pop()}"[^>]*>`),
              () => `<style>${safe}</style>`,
            );
            delete bundle[fileName];
          }
        }
        item.source = html;
      }
    },
  };
}

export default defineConfig({
  root: 'ui',
  plugins: [react(), inlineSingleFile()],
  build: {
    outDir: '../dist',
    emptyOutDir: false,
    assetsInlineLimit: 100_000_000,
    chunkSizeWarningLimit: 2000,
    rollupOptions: {
      input: resolve(rootDir, 'ui', `${page}.html`),
      output: { inlineDynamicImports: true },
    },
  },
});
