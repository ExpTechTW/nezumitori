//! 報告：report-<phase>.txt、findings-<phase>.json／.csv（UTF-8 含 BOM，格式與 triage.ps1 相同）與建議。

use crate::engine::Ctx;
use crate::ioc::TOOL_VERSION;
use crate::model::*;
use crate::sys;
use crate::util::*;
use std::path::{Path, PathBuf};

pub fn phase_name(phase: &str) -> &str {
    match phase {
        "before" => "檢查",
        "after" => "清除後複查",
        p => p,
    }
}

fn tf(b: bool) -> &'static str {
    if b { "True" } else { "False" }
}

/// 建議事項（未編號）。verdict 0 時回傳單一說明句。
pub fn advice(v: &Verdict, phase: &str, res: &DetectResult) -> Vec<String> {
    let mut adv = Vec::new();
    let tg = "這台電腦有 Telegram Desktop：用手機的 Telegram「設定 → 裝置」結束所有其他工作階段。";
    match v.code {
        2 => {
            adv.push("立刻拔網路線或關閉 Wi-Fi，避免木馬繼續和 C2 通訊。".to_string());
            adv.push("木馬有鍵盤側錄與遠端控制，請用「另一台乾淨的裝置」更改這台電腦上用過的所有密碼（網銀、Email、公司帳號、社群），並開啟兩步驟驗證。".to_string());
            if res.has_telegram {
                adv.push(tg.to_string());
            }
            if v.mem_only {
                adv.push("立刻重新開機，重新開機前不要再輸入任何密碼（木馬仍在記錄鍵盤）。木馬檔案與排程工作已不在，重新開機就會清掉記憶體中的木馬；開機後再執行一次本工具（只檢查）確認。".to_string());
            } else if phase == "before" {
                adv.push("用本工具的「清除木馬」按鈕（或命令列加 --remediate）清除已知痕跡，重新開機後再執行一次確認。".to_string());
            } else {
                adv.push("清除後仍有痕跡：重新開機後再執行一次本工具並清除；仍清不掉請交給資安人員處理。".to_string());
            }
            adv.push("木馬取得過 SYSTEM 權限，C2 可能下發過其他模組。清除後仍建議備份資料、重灌系統；公司電腦請通報資安單位。".to_string());
        }
        1 => {
            if res.findings.iter().any(|f| f.severity == Severity::High) {
                adv.push("事件記錄顯示這台電腦曾經執行過木馬。即使目前看不到痕跡，仍請用另一台乾淨的裝置更改密碼並開啟兩步驟驗證，公司電腦請通報資安單位。".to_string());
                if res.has_telegram {
                    adv.push(tg.to_string());
                }
            }
            if res.findings.iter().any(|f| f.id == "B1" && f.severity == Severity::Medium) {
                adv.push("電腦裡還有這個釣魚附件（ZIP／IMG，或已掛載的光碟）。不要點開，退出光碟後刪除檔案，並清空資源回收筒。".to_string());
            }
            if res.findings.iter().any(|f| f.severity == Severity::Medium && f.id != "B1") {
                adv.push("「中」等級的項目不一定是這個木馬，請把報告交給資訊人員確認。".to_string());
            }
        }
        _ => adv.push("沒有找到這個木馬的已知痕跡。這只代表沒有找到「這一隻」木馬，不代表電腦沒有其他問題。".to_string()),
    }
    adv
}

pub fn header_line(ctx: &Ctx) -> String {
    format!(
        "工具版本 {TOOL_VERSION}；電腦 {}；使用者 {}；系統管理員 {}；時間 {}",
        ctx.computer,
        ctx.user,
        tf(ctx.is_admin),
        now_str()
    )
}

pub fn report_lines(ctx: &Ctx, phase: &str, res: &DetectResult, os: Option<&(String, String, String)>) -> (Verdict, Vec<String>) {
    let v = verdict(&res.findings);
    let mut lines = vec![format!("nezumitori {}報告（server_rs 遠控木馬）", phase_name(phase)), header_line(ctx)];
    if let Some((cap, ver, boot)) = os {
        lines.push(format!("系統 {cap} {ver}，上次開機 {boot}"));
    }
    lines.push(String::new());
    lines.push(format!("判定：{}", v.text));
    lines.push(String::new());
    let mut sorted = res.findings.clone();
    sort_findings(&mut sorted);
    if sorted.is_empty() {
        lines.push("沒有任何發現。".into());
    }
    for f in &sorted {
        lines.push(format!("[{}][{}] {} {}", f.severity.zh(), f.scope.zh(), f.id, f.title));
        lines.push(format!("    {}", f.detail));
    }
    lines.push(String::new());
    lines.push("檢查備註：".into());
    for n in &res.notes {
        lines.push(format!("  - {n}"));
    }
    lines.push(String::new());
    lines.push("建議：".into());
    let adv = advice(&v, phase, res);
    if v.code == 0 {
        lines.push(format!("  {}", adv[0]));
    } else {
        for (i, a) in adv.iter().enumerate() {
            lines.push(format!("  {}. {a}", i + 1));
        }
    }
    (v, lines)
}

fn csv_field(s: &str) -> String {
    format!("\"{}\"", s.replace('"', "\"\""))
}

/// 寫出三個報告檔，回傳 (判定, report-<phase>.txt 路徑)。
pub fn write(ctx: &Ctx, out_dir: &Path, phase: &str, res: &DetectResult) -> std::io::Result<(Verdict, PathBuf)> {
    std::fs::create_dir_all(out_dir)?;
    let os = sys::os_info();
    let (v, lines) = report_lines(ctx, phase, res, os.as_ref());
    let txt = out_dir.join(format!("report-{phase}.txt"));
    write_lines_bom(&txt, &lines)?;
    let json = serde_json::to_string_pretty(&res.findings).unwrap_or_else(|_| "[]".into());
    write_text_bom(&out_dir.join(format!("findings-{phase}.json")), &json)?;
    let mut csv = vec![r#""Id","Severity","Scope","Title","Detail""#.to_string()];
    for f in &res.findings {
        csv.push(
            [f.id.as_str(), f.severity.as_str(), f.scope.as_str(), f.title.as_str(), f.detail.as_str()]
                .iter()
                .map(|s| csv_field(s))
                .collect::<Vec<_>>()
                .join(","),
        );
    }
    write_lines_bom(&out_dir.join(format!("findings-{phase}.csv")), &csv)?;
    Ok((v, txt))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(id: &str, s: Severity, sc: Scope) -> Finding {
        Finding { id: id.into(), severity: s, scope: sc, title: "t".into(), detail: "d".into() }
    }

    #[test]
    fn verdicts() {
        assert_eq!(verdict(&[]).code, 0);
        assert_eq!(verdict(&[f("C3", Severity::Medium, Scope::Current)]).code, 1);
        assert_eq!(verdict(&[f("F1", Severity::High, Scope::History)]).code, 1);
        let v = verdict(&[f("D3", Severity::High, Scope::Current), f("F1", Severity::High, Scope::History)]);
        assert!(v.code == 2 && v.mem_only);
        let v = verdict(&[f("D3", Severity::High, Scope::Current), f("A1", Severity::High, Scope::Current)]);
        assert!(v.code == 2 && !v.mem_only);
    }

    #[test]
    fn advice_numbering() {
        let ctx = Ctx::fixed_for_test();
        let res = DetectResult {
            findings: vec![f("A1", Severity::High, Scope::Current)],
            has_telegram: true,
            ..Default::default()
        };
        let (_, lines) = report_lines(&ctx, "before", &res, None);
        let n: Vec<&String> = lines.iter().filter(|l| l.starts_with("  ") && l.chars().nth(2).is_some_and(|c| c.is_ascii_digit())).collect();
        assert_eq!(n.len(), 5);
        assert!(n[4].starts_with("  5. "));
    }

    #[test]
    fn csv_escape() {
        assert_eq!(csv_field(r#"a"b"#), r#""a""b""#);
    }
}
