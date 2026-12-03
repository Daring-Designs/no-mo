import { defineConfig } from 'astro/config';
import sitemap from '@astrojs/sitemap';

export default defineConfig({
  site: 'https://no-mo.org',
  trailingSlash: 'always',
  integrations: [sitemap()],
});
