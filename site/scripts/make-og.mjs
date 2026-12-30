// 產生分享圖（Open Graph／Twitter card，1200×630）到 public/og/：
//   home.png（首頁、關於）、guide.png（使用教學）、research.png（研究報告）。
// 哪一頁用哪張圖由 src/routeData.ts 決定；卡片上的文字改了，要重新執行這支腳本並 commit 產生的圖。
//
// 用法：在 site/ 執行 node scripts/make-og.mjs
// 需要本機的 Chrome 或 Chromium（建置與 CI 不需要）。找不到時用環境變數 CHROME_PATH 指定。
import { execFileSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { homedir, tmpdir } from 'node:os';
import { join } from 'node:path';
import sharp from 'sharp';

const W = 1200;
const H = 630;
const root = new URL('..', import.meta.url).pathname;

function findChrome() {
	if (process.env.CHROME_PATH) return process.env.CHROME_PATH;
	const candidates = [
		'/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
		'/Applications/Chromium.app/Contents/MacOS/Chromium',
		'/usr/bin/google-chrome',
		'/usr/bin/chromium',
	];
	const pw = join(homedir(), 'Library/Caches/ms-playwright');
	if (existsSync(pw)) {
		for (const dir of readdirSync(pw).sort().reverse()) {
			candidates.push(join(pw, dir, 'chrome-mac/headless_shell'));
			candidates.push(join(pw, dir, 'chrome-mac/Chromium.app/Contents/MacOS/Chromium'));
		}
	}
	const found = candidates.find((p) => existsSync(p));
	if (!found) throw new Error('找不到 Chrome 或 Chromium，請用 CHROME_PATH 指定執行檔');
	return found;
}

const logo = readFileSync(join(root, 'src/assets/logo.svg'), 'utf8');
const jakarta = readFileSync(
	join(root, 'node_modules/@fontsource-variable/plus-jakarta-sans/files/plus-jakarta-sans-latin-wght-normal.woff2'),
).toString('base64');

const alert = '<svg viewBox="0 0 24 24"><path d="M12 3l10 18H2z"/><path d="M12 10v5M12 18v.5"/></svg>';
const zip =
	'<svg viewBox="0 0 24 24"><path d="M6 2.5h8l4.5 4.5v14.5H6z"/><path d="M14 2.5V7h4.5"/><path d="M10 5h2M10 8h2M10 11h2M10 14h2"/></svg>';

/** 三張卡片的內容。文字要和網站一致（首頁標題、教學步驟、研究資料的數量）。 */
const cards = {
	home: `
		<span class="pill pill--red">${alert}釣魚壓縮檔正透過 LINE、Email 散布</span>
		<h1>在 LINE、Email 收到這種檔案，<br>又用電腦打開了嗎？</h1>
		<div class="file">${zip}<span>2026年第四期違規違紀人員稽查名單公示，請在電腦端查閱.zip</span></div>`,
	guide: `
		<span class="pill">使用教學</span>
		<h1>一步一步檢查、清除<br><span class="latin">server_rs</span> 遠控木馬</h1>
		<p class="sub">每個步驟都有截圖，不懂電腦也能照著做。</p>
		<ol class="steps"><li>下載工具</li><li>檢查電腦</li><li>清除木馬</li><li>更改密碼</li></ol>`,
	research: `
		<span class="pill">研究報告</span>
		<h1><span class="latin">server_rs</span> 遠控木馬<br>完整技術分析</h1>
		<p class="sub">感染鏈、載入器、C2、持久化、變種與動態分析全部公開。</p>
		<ul class="chips"><li>入侵指標 48 筆</li><li>Sigma 規則 14 條</li><li>ATT&amp;CK 對照</li></ul>`,
};

const page = (body) => `<!doctype html>
<html lang="zh-Hant-TW"><meta charset="utf-8">
<style>
@font-face { font-family: 'Jakarta'; src: url(data:font/woff2;base64,${jakarta}) format('woff2'); font-weight: 200 800; }
* { box-sizing: border-box; margin: 0; padding: 0; }
html, body { width: ${W}px; height: ${H}px; overflow: hidden; }
body {
	position: relative;
	font-family: 'Jakarta', 'PingFang TC', 'Noto Sans TC', sans-serif;
	color: #1f2330;
	background:
		radial-gradient(circle at 100% 0, #e6e0ff 0, rgb(249 250 252 / 0) 520px),
		#f9fafc;
}
body::before { content: ''; position: absolute; inset: 0 0 auto; height: 10px; background: #6c47e8; }
.rings { position: absolute; right: -140px; top: -140px; width: 560px; height: 560px; }
.rings circle { fill: none; stroke: #6c47e8; stroke-width: 2; }
main { position: absolute; left: 80px; right: 80px; top: 70px; display: flex; flex-direction: column; align-items: flex-start; gap: 26px; }
.pill { display: inline-flex; align-items: center; gap: 10px; padding: 8px 20px; border-radius: 999px; background: #ece8fd; color: #5a37d6; font-size: 25px; font-weight: 700; }
.pill--red { background: #fde8e8; color: #c3241d; }
.pill svg { width: 26px; height: 26px; fill: none; stroke: currentColor; stroke-width: 2.2; stroke-linejoin: round; stroke-linecap: round; }
h1 { font-size: 62px; line-height: 1.28; font-weight: 800; letter-spacing: 0.01em; }
.latin { font-family: 'Jakarta', sans-serif; }
.sub { margin-top: -6px; font-size: 29px; color: #545b6b; }
.file { display: flex; align-items: center; gap: 14px; padding: 16px 24px; border: 2px solid #f1c9c7; border-radius: 16px; background: #fff; font-size: 26px; font-weight: 700; box-shadow: 0 6px 18px rgb(31 35 48 / 0.06); }
.file svg { flex: none; width: 34px; height: 34px; fill: none; stroke: #d0302a; stroke-width: 1.8; stroke-linejoin: round; }
.steps, .chips { display: flex; gap: 14px; list-style: none; counter-reset: step; }
.steps li, .chips li { display: flex; align-items: center; gap: 10px; padding: 10px 20px; border: 2px solid #e1dcf8; border-radius: 14px; background: #fff; font-size: 25px; font-weight: 700; }
.steps li::before { counter-increment: step; content: counter(step); display: grid; place-items: center; width: 34px; height: 34px; border-radius: 50%; background: #6c47e8; color: #fff; font-family: 'Jakarta'; font-size: 19px; }
footer { position: absolute; left: 80px; right: 80px; bottom: 0; height: 128px; display: flex; align-items: center; gap: 22px; border-top: 2px solid #e6e8ee; }
footer .logo { flex: none; width: 76px; height: 76px; }
footer .logo svg { width: 100%; height: 100%; display: block; }
.brand { display: flex; flex-direction: column; gap: 6px; }
.name { display: flex; align-items: baseline; gap: 14px; }
.name b { font-family: 'Jakarta'; font-size: 36px; font-weight: 800; color: #1f2330; }
.name .ja { font-family: 'Hiragino Sans', 'Hiragino Kaku Gothic ProN', 'PingFang TC', sans-serif; font-size: 27px; font-weight: 600; color: #3b3f4c; }
.name .zh { padding: 2px 12px; border-radius: 8px; background: #ece8fd; color: #5a37d6; font-size: 21px; font-weight: 700; }
.tagline { font-size: 23px; color: #6b7180; white-space: nowrap; }
.url { margin-left: auto; align-self: center; white-space: nowrap; font-family: 'Jakarta'; font-size: 23px; font-weight: 700; color: #6c47e8; }
</style>
<body>
<svg class="rings" viewBox="0 0 560 560">
	<circle cx="280" cy="280" r="90" stroke-opacity=".22"/><circle cx="280" cy="280" r="160" stroke-opacity=".15"/>
	<circle cx="280" cy="280" r="230" stroke-opacity=".09"/><circle cx="280" cy="280" r="276" stroke-opacity=".05"/>
</svg>
<main>${body}</main>
<footer>
	<div class="logo">${logo}</div>
	<div class="brand">
		<div class="name"><b>nezumitori</b><span class="ja" lang="ja">鼠捕り</span><span class="zh">捕鼠器</span></div>
		<div class="tagline">遠控木馬（RAT）就是老鼠，免費、開源、不用安裝</div>
	</div>
	<div class="url">exptechtw.github.io/nezumitori</div>
</footer>
</body></html>`;

const chrome = findChrome();
const tmp = mkdtempSync(join(tmpdir(), 'nezumitori-og-'));
const outDir = join(root, 'public/og');
mkdirSync(outDir, { recursive: true });

try {
	for (const [name, body] of Object.entries(cards)) {
		const html = join(tmp, `${name}.html`);
		const shot = join(tmp, `${name}.png`);
		writeFileSync(html, page(body));
		execFileSync(
			chrome,
			[
				'--headless',
				'--disable-gpu',
				'--hide-scrollbars',
				'--force-device-scale-factor=1',
				`--window-size=${W},${H}`,
				'--virtual-time-budget=3000',
				`--screenshot=${shot}`,
				`file://${html}`,
			],
			{ stdio: 'ignore' },
		);
		const out = join(outDir, `${name}.png`);
		await sharp(shot).resize(W, H, { fit: 'cover', position: 'top' }).png({ compressionLevel: 9, palette: true, colours: 256 }).toFile(out);
		console.log(`public/og/${name}.png`);
	}
} finally {
	rmSync(tmp, { recursive: true, force: true });
}
