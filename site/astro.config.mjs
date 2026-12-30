// @ts-check
import starlight from '@astrojs/starlight';
import { defineConfig } from 'astro/config';
import starlightLinksValidator from 'starlight-links-validator';
import starlightSidebarTopics from 'starlight-sidebar-topics';

/**
 * nezumitori 的說明網站，純靜態，部署在 GitHub Pages（https://exptechtw.github.io/nezumitori/）。
 * 外觀沿用 ExpTech 的設計系統（exptech-web 的 src/styles/global.css），色票與字型見 src/styles/theme.css。
 *
 * 網站放在子路徑 /nezumitori/ 底下：文件之間的連結一律寫含子路徑的絕對路徑（/nezumitori/guide/check/）。
 * starlight-links-validator 會把相對路徑當成錯誤，絕對路徑則會逐一檢查目標頁與錨點。
 */
export default defineConfig({
	site: 'https://exptechtw.github.io',
	base: '/nezumitori',
	trailingSlash: 'always',
	integrations: [
		starlight({
			title: 'nezumitori',
			description: '針對特定 Windows 遠控木馬的檢查、清除與監看工具，第一個支援的是 server_rs。',
			logo: { src: './src/assets/logo.svg', alt: 'nezumitori' },
			favicon: '/favicon.svg',
			components: { Hero: './src/components/Hero.astro' },
			// 分享預覽的圖與 og 標籤（src/routeData.ts）
			routeMiddleware: './src/routeData.ts',
			defaultLocale: 'root',
			locales: { root: { label: '繁體中文', lang: 'zh-TW' } },
			social: [{ icon: 'github', label: 'GitHub', href: 'https://github.com/ExpTechTW/nezumitori' }],
			customCss: ['@fontsource-variable/plus-jakarta-sans', './src/styles/theme.css'],
			expressiveCode: {
				themes: ['one-dark-pro', 'one-light'],
				styleOverrides: { borderRadius: '0.75rem', codeFontFamily: 'var(--font-mono)', uiFontFamily: 'var(--font-sans)' },
			},
			plugins: [
				starlightLinksValidator(),
				starlightSidebarTopics(
					[
						{
							label: '使用教學',
							link: '/guide/',
							icon: 'open-book',
							items: [{ autogenerate: { directory: 'guide' } }],
						},
						{
							label: '研究報告',
							link: '/research/',
							icon: 'magnifier',
							items: [{ autogenerate: { directory: 'research' } }],
						},
						{
							label: '關於',
							link: '/about/',
							icon: 'information',
							items: ['about'],
						},
					],
					{ exclude: ['/'] },
				),
			],
		}),
	],
});
