import { defineConfig } from 'astro/config';
import { satteri } from '@astrojs/markdown-satteri';
import starlight from '@astrojs/starlight';
import markdown from 'starlight-md-txt';
import { site, base } from './navigation.mjs';
import sidebar from './.sidebar.json' with { type: 'json' };
import satteriAdmonitions from './src/satteri-admonitions.mjs';

export default defineConfig({
  site, base,
  markdown: {
    processor: satteri({
      mdastPlugins: [satteriAdmonitions()],
    }),
  },
  integrations: [
    starlight({
      title: 'authchad',
      logo: { light: './src/light.svg', dark: './src/dark.svg' },
      favicon: '/favicon.svg',
      social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/audiochad/authchad' }],
      sidebar,
      components: { Footer: './src/Footer.astro', SiteTitle: './src/SiteTitle.astro' },
      customCss: ['./src/brand/tokens.css', './src/theme.css'],
      plugins: [markdown({ alternateLink: true, absoluteLinks: true })],
    }),
  ],
});
