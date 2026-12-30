# nezumitori · 鼠捕り

[![License: AGPL-3.0-only](https://img.shields.io/badge/license-AGPL--3.0--only-blue)](LICENSE)
[![Docs](https://img.shields.io/badge/docs-exptechtw.github.io%2Fnezumitori-7c3aed)](https://exptechtw.github.io/nezumitori/)

nezumitori 是針對特定 Windows 遠控木馬（RAT）家族的檢查、清除與監看工具。名稱取自日文的「鼠捕り」（捕鼠器），RAT 剛好也是老鼠的意思。

每個木馬家族各有一個子專案和一個 exe，只認得自己負責的那一隻，不能取代一般的防毒軟體。檢查項目來自靜態分析，以及在隔離實驗室實際執行樣本後觀察到的行為。

| 文件 | 對象 | 內容 |
|---|---|---|
| [使用教學](https://exptechtw.github.io/nezumitori/guide/) | 一般使用者 | 下載、檢查、看懂結果、清除、重新開機、監看與清除後的帳號處理，每個步驟都有截圖 |
| [研究報告](https://exptechtw.github.io/nezumitori/research/) | 資安人員、研究員 | 樣本、感染鏈、載入器、payload、持久化、C2、變種、動態分析、IOC、ATT&CK、偵測規則、工具判斷邏輯 |

| 項目 | 說明 |
|---|---|
| 作者 | [whes1015](https://github.com/whes1015)。身邊有人的電腦中了這隻木馬，因此製作這個工具，之後會利用課餘時間持續維護 |
| 開源 | 原始碼以 AGPL-3.0-only 公開，可以免費使用。工具不連網，也不會上傳任何資料 |
| 免責聲明 | 工具只認得特定木馬家族，沒有發現不代表電腦安全。清除會修改系統設定，請只在你有權管理的電腦上使用，風險由使用者自行承擔，詳見[授權與免責](#授權與免責) |
| 樣本收集 | 新樣本歡迎寄到 whes1015@gmail.com，請先壓成加密 ZIP（密碼 `infected`）並放上雲端硬碟，再寄連結，詳見[回報新樣本與問題](#回報新樣本與問題) |

## 支援的木馬家族

| 子專案 | 木馬 | 版本 | 功能 |
|---|---|---|---|
| [`server-rs/`](server-rs/) | server_rs：Rust 撰寫的遠控木馬，以「違規違紀人員稽查名單公示」「稅務審查通告」等釣魚壓縮檔散布 | 2.1.1 | 檢查、清除、監看（DNS 查詢與 C2 連線）。Windows 10／11，單一 exe，有視窗介面與命令列兩種用法 |

## 快速開始

1. 從 [Releases](https://github.com/ExpTechTW/nezumitori/releases) 下載對應的 exe，核對 Release 說明裡的 SHA-256。
2. 點兩下執行，在 UAC 視窗按「是」，再按「開始檢查」。檢查只讀取資料，不會修改任何東西。
3. 判定是「確認感染」時，先拔掉網路線再按「清除木馬」，並依照指示重新開機、再檢查一次。

完整步驟見[使用教學](https://exptechtw.github.io/nezumitori/guide/)，命令列參數與結束代碼見 [`server-rs/README.md`](server-rs/README.md)。

使用前請注意：

- 只在你有權管理的電腦上使用。清除會結束程序、刪除排程工作、隔離檔案並修改 Defender 設定。
- 沒有發現，只代表沒有找到「這一隻」木馬的已知痕跡，不代表電腦安全。木馬取得過 SYSTEM 權限，高風險電腦請以重灌為準。
- exe 沒有數位簽章，而且內含木馬的特徵字串，可能被 SmartScreen 或防毒軟體攔下。請先核對雜湊。

## 研究資料

| 資料 | 格式 | 位置 |
|---|---|---|
| 入侵指標（雜湊、路徑、排程工作、網域、埠） | CSV、JSON | [`server_rs-iocs.csv`](https://exptechtw.github.io/nezumitori/iocs/server_rs-iocs.csv)、[`server_rs-iocs.json`](https://exptechtw.github.io/nezumitori/iocs/server_rs-iocs.json) |
| 偵測規則 | Sigma（14 條） | [`site/public/rules/`](site/public/rules/)，說明見[偵測與獵捕](https://exptechtw.github.io/nezumitori/research/detection/) |
| ATT&CK 對照 | 網頁 | [ATT&CK 對照](https://exptechtw.github.io/nezumitori/research/attack/) |
| 工具每一項檢查的條件與等級 | 網頁 | [nezumitori 的判斷邏輯](https://exptechtw.github.io/nezumitori/research/tool-logic/) |

規則與查詢都依隔離實驗室的觀察撰寫，尚未在正式環境大量驗證，部署前請先回溯測試。

## 回報新樣本與問題

新樣本或新變種歡迎寄到 whes1015@gmail.com。請把檔案壓成加密 ZIP（密碼 `infected`），放上雲端硬碟後寄連結，直接夾帶會被郵件服務擋下。信裡請附上釣魚附件的主題、取得方式和檢查報告（`report-*.txt`）。

工具問題、誤報或漏報，請開 [Issue](https://github.com/ExpTechTW/nezumitori/issues) 並附上報告檔和 Windows 版本。

**不要在 Issue 等公開場合附上木馬檔案**，也不要寄送 `quarantine.zip` 或 `.hlp` 鍵盤側錄檔，裡面是受害者打過的字，可能有帳號密碼和對話。

## 專案結構

```text
nezumitori/
├── Cargo.toml      # workspace：每個木馬家族一個 crate
├── server-rs/      # nezumitori-server-rs.exe（Rust + Slint）
└── site/           # 說明網站（Astro + Starlight），部署到 GitHub Pages
```

## 建置

### 工具

在 macOS 上交叉編譯成 Windows exe，需要 Rust 1.95 以上（edition 2024）。

```sh
rustup target add x86_64-pc-windows-gnu
brew install mingw-w64
cargo test --release
cargo build --release --target x86_64-pc-windows-gnu
```

輸出在 `target/x86_64-pc-windows-gnu/release/`，每個子專案各一個 exe，細節見各子專案 README 的「從原始碼建置」。

### 網站

```sh
cd site
bun install
bun run dev      # 本機預覽 http://localhost:4321/nezumitori/
bun run build    # 輸出到 site/dist/，同時檢查所有站內連結
```

推送到 `main` 且 `site/` 有變動時，GitHub Actions 會自動建置並部署到 GitHub Pages。

分享預覽用的圖放在 `site/public/og/`（首頁、使用教學、研究報告各一張），哪一頁用哪張由 `site/src/routeData.ts` 決定。改了卡片上的文字後，在 `site/` 執行 `node scripts/make-og.mjs` 重新產生並 commit，這一步需要本機的 Chrome 或 Chromium。

## 授權與免責

本專案以 [GNU Affero General Public License v3.0（AGPL-3.0-only）](LICENSE) 釋出。視窗介面使用 [Slint](https://slint.dev)，採用 Slint 免權利金授權（Royalty-free License 2.0），因此程式的「關於」視窗會顯示 Slint 的標誌。

工具依照現有樣本和實驗結果撰寫，不保證能找到所有變種，也不保證清除後電腦完全安全。使用後造成的任何損失由使用者自行承擔。
