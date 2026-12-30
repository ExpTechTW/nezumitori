# nezumitori · 鼠捕り

針對特定 Windows 遠控木馬（RAT）家族的排查、清除與監看工具。鼠捕り是捕鼠器：RAT 的英文就是老鼠。

每個木馬家族是一個子專案、一個 exe，只認得那一隻木馬，不是一般的防毒軟體。檢查項目來自在隔離實驗室實際執行樣本後觀察到的行為。

| 子專案 | 木馬 | 版本 | 說明 |
|---|---|---|---|
| [`server-rs/`](server-rs/) | server_rs：以「違規違紀人員稽查名單」「稅務審查通告」等釣魚附件散布 | 2.1.1 | 檢查、清除、監看 DNS 與 C2 連線。Windows 10／11，單一 exe，視窗與命令列都能用 |

## 下載與使用

從 [Releases](https://github.com/ExpTechTW/nezumitori/releases) 下載對應的 exe，核對 Release 說明裡的 SHA-256 後執行。步驟、判定、清除範圍與入侵指標寫在各子專案的 README，例如 [`server-rs/README.md`](server-rs/README.md)。

使用前請注意：

- 只在你有權管理的電腦上使用。清除會結束程序、刪除排程工作、隔離檔案並修改 Defender 設定。
- 沒有發現，只代表沒有找到「這一隻」木馬的痕跡，不代表電腦安全。
- exe 沒有數位簽章，而且內含木馬的特徵字串，可能被 SmartScreen 或防毒軟體攔下。請先核對雜湊。

## 回報新變種

開 issue 時請提供：檔案的 SHA-256、安裝資料夾、排程工作名稱與資料夾、C2 網域與埠、釣魚附件的主題。

**請不要附上木馬檔案、隔離區的壓縮檔或鍵盤側錄檔**：側錄檔裡是受害者打過的字，可能有帳號密碼與對話。

## 建置

在 macOS 上交叉編譯成 Windows exe（Rust 1.95 以上，edition 2024）：

```sh
rustup target add x86_64-pc-windows-gnu
brew install mingw-w64
cargo test --release
cargo build --release --target x86_64-pc-windows-gnu
```

輸出在 `target/x86_64-pc-windows-gnu/release/`，每個子專案一個 exe。細節見各子專案 README 的「從原始碼建置」。

## 授權

本專案以 [GNU Affero General Public License v3.0（AGPL-3.0-only）](LICENSE) 釋出。介面使用 [Slint](https://slint.dev)，採用 Slint 免權利金授權（Royalty-free License 2.0），所以程式的「關於」視窗有 Slint 的標誌。
