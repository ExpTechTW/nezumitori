// 產生 res/app.ico：紫底白貓，和網站的標誌、分頁圖示相同。
//   32 px 以上用網站標誌 site/src/assets/logo.svg（拿放大鏡的貓），
//   24 px 以下用分頁圖示 site/public/favicon.svg（同一隻貓，沒有放大鏡，小尺寸比較清楚）。
// ICO 內每個尺寸存成 PNG（Windows Vista 起支援）。exe、視窗標題列與工作列的圖示都來自這個檔案（res/app.rc）。
//
// 用法：先在 site/ 執行 bun install（借用網站的 sharp 把 SVG 轉成 PNG），再在 server-rs/ 執行
//   node res/make_icon.mjs [預覽.png]
import { readFileSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';

const here = new URL('.', import.meta.url);
const repo = new URL('../../', import.meta.url);
const sharp = createRequire(new URL('site/package.json', repo))('sharp');

const big = readFileSync(new URL('site/src/assets/logo.svg', repo));
const small = readFileSync(new URL('site/public/favicon.svg', repo));
const sizes = [16, 20, 24, 32, 40, 48, 64, 96, 128, 256];

const pngs = [];
for (const size of sizes) {
	const svg = size <= 24 ? small : big;
	// density 讓 librsvg 直接以目標解析度繪製，不是先畫小圖再放大
	const png = await sharp(svg, { density: (72 * size) / 64 })
		.resize(size, size)
		.png({ compressionLevel: 9 })
		.toBuffer();
	pngs.push({ size, png });
}

// ICONDIR + ICONDIRENTRY × n + 影像資料
const header = Buffer.alloc(6 + 16 * pngs.length);
header.writeUInt16LE(0, 0);
header.writeUInt16LE(1, 2);
header.writeUInt16LE(pngs.length, 4);
let offset = header.length;
pngs.forEach(({ size, png }, i) => {
	const e = 6 + 16 * i;
	header.writeUInt8(size >= 256 ? 0 : size, e);
	header.writeUInt8(size >= 256 ? 0 : size, e + 1);
	header.writeUInt8(0, e + 2);
	header.writeUInt8(0, e + 3);
	header.writeUInt16LE(1, e + 4);
	header.writeUInt16LE(32, e + 6);
	header.writeUInt32LE(png.length, e + 8);
	header.writeUInt32LE(offset, e + 12);
	offset += png.length;
});
const ico = Buffer.concat([header, ...pngs.map((p) => p.png)]);
writeFileSync(new URL('app.ico', here), ico);
console.log(`res/app.ico：${sizes.join('、')} px，${ico.length} bytes`);

// 預覽：所有尺寸排成一列（實際大小）
const preview = process.argv[2];
if (preview) {
	const gap = 16;
	const width = sizes.reduce((sum, s) => sum + s + gap, gap);
	const height = 256 + gap * 2;
	let x = gap;
	const layers = pngs.map(({ size, png }) => {
		const layer = { input: png, left: x, top: gap + 256 - size };
		x += size + gap;
		return layer;
	});
	await sharp({ create: { width, height, channels: 4, background: '#f3f4f7' } }).composite(layers).png().toFile(preview);
	console.log(`預覽：${preview}`);
}
