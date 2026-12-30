/**
 * 分享預覽（Open Graph／Twitter card）。Starlight 本身會輸出 og:title、og:description 等，但沒有分享圖，
 * 這裡補上，並修正幾個預設值：
 * - og:image、twitter:image：依頁面所在區塊選 public/og/ 的圖（scripts/make-og.mjs 產生）。
 * - og:title：首頁用首頁的大標題，其他頁加上「| nezumitori」，和 <title> 一致。
 * - og:type：首頁是 website。
 * - og:locale：Starlight 填的是 zh-TW，Open Graph 的格式是 zh_TW。
 */
import { defineRouteMiddleware } from '@astrojs/starlight/route-data';

const OG_SIZE = { width: '1200', height: '630' };

const CARDS = {
	home: { file: 'home.png', alt: '在 LINE、Email 收到這種檔案，又用電腦打開了嗎？nezumitori 能免費檢查和清除 server_rs 遠控木馬' },
	guide: { file: 'guide.png', alt: 'nezumitori 使用教學：一步一步檢查、清除 server_rs 遠控木馬' },
	research: { file: 'research.png', alt: 'nezumitori 研究報告：server_rs 遠控木馬完整技術分析' },
} as const;

const HOME_TITLE = '在 LINE、Email 收到這種檔案，又用電腦打開了嗎？';

const REPLACED = new Set([
	'og:title',
	'og:type',
	'og:locale',
	'og:image',
	'og:image:width',
	'og:image:height',
	'og:image:alt',
	'twitter:image',
	'twitter:image:alt',
]);

export const onRequest = defineRouteMiddleware((context) => {
	const route = context.locals.starlightRoute;
	const id = route.id;
	const isHome = id === '' || id === 'index';
	const card = id === 'guide' || id.startsWith('guide/') ? CARDS.guide : id === 'research' || id.startsWith('research/') ? CARDS.research : CARDS.home;

	const site = context.site ?? new URL('https://exptechtw.github.io');
	const base = import.meta.env.BASE_URL.replace(/\/$/, '');
	const image = new URL(`${base}/og/${card.file}`, site).href;
	const title = isHome ? HOME_TITLE : `${route.entry.data.title} | nezumitori`;

	route.head = route.head.filter((tag) => {
		if (tag.tag !== 'meta') return true;
		const key = tag.attrs?.property ?? tag.attrs?.name;
		return !(typeof key === 'string' && REPLACED.has(key));
	});

	const og = (property: string, content: string) => ({ tag: 'meta' as const, attrs: { property, content } });
	const tw = (name: string, content: string) => ({ tag: 'meta' as const, attrs: { name, content } });
	route.head.push(
		og('og:title', title),
		og('og:type', isHome ? 'website' : 'article'),
		og('og:locale', 'zh_TW'),
		og('og:image', image),
		og('og:image:width', OG_SIZE.width),
		og('og:image:height', OG_SIZE.height),
		og('og:image:alt', card.alt),
		tw('twitter:image', image),
		tw('twitter:image:alt', card.alt),
	);
});
