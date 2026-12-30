//! 已知指標：來自 2026-12-29 在隔離實驗室實際引爆樣本的結果（與 triage.ps1 相同），
//! 2026-12-30 依一台實際感染電腦（另一批誘餌）補充：誘餌 exe 檔名與排程工作資料夾會變。

pub const TOOL_VERSION: &str = "2.1.2 Rust (2026-12-30)";

/// 木馬安裝資料夾（refcount.ini 是 OneDrive 安裝程式自己的檔案，不是樣本）。
pub const INSTALL_DIR: &str = r"C:\ProgramData\Microsoft OneDrive\setup";
/// 排程工作名稱，中間是兩個空格。資料夾會變（實驗室 `\Microsoft\Windows\DeviceDirectoryClient\`，
/// 實際感染電腦 `\Microsoft\Windows\USB\`），所以檢查時不限定資料夾，只比對工作名稱。
pub const TASK_NAME: &str = "Google  Chrome App Help Viewer";
pub const TASK_REGEX: &str = r"(?i)Google\s+Chrome\s+App\s+Help\s+Viewer";
/// 已知 C2 網域：實驗室樣本連 laoshu168.shop；2026-12-30 同一批木馬（「稅務審查通告」誘餌、
/// 同樣的安裝資料夾與排程工作名稱）的公開警示寫的是 pakihjaknmcbag.cn。埠號都是 8443。
pub const C2_DOMAINS: [&str; 2] = ["laoshu168.shop", "pakihjaknmcbag.cn"];
pub const C2_PORT: u16 = 8443;

/// 網域名稱是否為已知 C2 網域（本身或子網域，不分大小寫，忽略結尾的點），回傳對到的 C2 網域。
pub fn c2_match(name: &str) -> Option<&'static str> {
    let n = name.trim().trim_end_matches('.').to_ascii_lowercase();
    C2_DOMAINS.iter().copied().find(|d| n == *d || n.ends_with(&format!(".{d}")))
}

/// 畫面與說明用：「laoshu168.shop、pakihjaknmcbag.cn」
pub fn c2_list() -> String {
    C2_DOMAINS.join("、")
}

pub struct KnownFile {
    pub sha: &'static str,
    pub size: u64,
    pub role: &'static str,
}

pub const KNOWN_FILES: [KnownFile; 5] = [
    KnownFile { sha: "157A07EC8B155CC9DAE988481FE2F3238CE28FD1D3F4963726DD0A0CF22345C1", size: 797929, role: "原始 ZIP 附件" },
    KnownFile { sha: "D1DEE895423384424033D1A5F7055747CC6C57C26D675ACD7D4D3D22CA422AAB", size: 3276800, role: "ZIP 內的 IMG 光碟映像" },
    KnownFile { sha: "2F05F62E970CC03A5EFB97BAA7FE235724C741A1A2B692F5E0A3C09E206A82AD", size: 476464, role: "被利用的 Rainmeter SkinInstaller（改成誘餌檔名，例如 PRJ01S002006proc.exe、P1MUS013027raw.exe）" },
    KnownFile { sha: "F2CEB31CD555BF87B4CF6548AB9891FDC1561D3C18A5F3EC52E519CEA83C727C", size: 1067008, role: "惡意 Rainmeter.dll（側載）" },
    KnownFile { sha: "2627639E2B3DF1FEFB034F52038C9FCDCB200A1F3C1E8231027254C39020F8A1", size: 561866, role: "加密的木馬本體 Rainmeter.bin" },
];

/// 釣魚附件檔名的關鍵字（任一個出現就算）。已知三批：「2026年第四期違規違紀人員稽查名單公示，請在電腦端查閱」、
/// 「2026年第二期違規違紀人員…」（實際感染電腦的使用者描述，完整檔名不明）與「稅務審查通告」（公開警示）。
/// 符合的檔案會列入清除（隔離），所以關鍵字要夠特定：用「稅務審查通告」而不是「稅務審查」，免得隔離正常的稅務資料。
pub const LURE_KEYWORDS: [&str; 4] = ["稽查名單", "違規違紀", "請在電腦端查閱", "稅務審查通告"];
pub const LURE_EXTS: [&str; 5] = [".zip", ".img", ".iso", ".rar", ".7z"];

/// 檔名是否像這隻木馬的釣魚附件（ext 為小寫、含點）。
pub fn is_lure_name(name: &str, ext: &str) -> bool {
    LURE_EXTS.contains(&ext) && LURE_KEYWORDS.iter().any(|k| name.contains(k))
}

pub fn known_by_sha(sha: &str) -> Option<&'static KnownFile> {
    KNOWN_FILES.iter().find(|k| k.sha.eq_ignore_ascii_case(sha))
}

pub fn is_known_size(size: u64) -> bool {
    KNOWN_FILES.iter().any(|k| k.size == size)
}

/// 檢查步驟（視窗左欄的名稱）。
pub const STEPS: [&str; 8] = [
    "樣本安裝資料夾",
    "檔案掃描",
    "排程工作",
    "執行中的程序",
    "Defender 設定",
    "事件記錄",
    "DNS 與網路連線",
    "其他（Telegram）",
];

/// 純文字模式的段落標題（與 triage.ps1 相同）。
pub const SECTION_TITLES: [&str; 8] = [
    "檢查樣本安裝資料夾",
    r"掃描檔案（C:\ProgramData、C:\Users、C:\Windows\Temp、光碟與卸除式磁碟）",
    "檢查排程工作",
    "檢查執行中的程序",
    "檢查 Microsoft Defender 設定",
    "檢查事件記錄",
    "檢查 DNS 快取與網路連線",
    "檢查其他（Telegram Desktop）",
];

pub const STEP_FILES: usize = 1;
