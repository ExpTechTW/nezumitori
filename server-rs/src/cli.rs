//! 純文字模式（--plain，或帶 --remediate 等批次參數、輸出被導向時）：輸出與 triage.ps1 相同的段落。
//! 執行檔是視窗程式，main 會先接上呼叫端的主控台（沒有就另開一個，own_console = true）。

use crate::engine::{self, Ctx, JobSpec};
use crate::ioc::{SECTION_TITLES, TOOL_VERSION};
use crate::model::*;
use crate::sys;
use crossterm::queue;
use crossterm::style::{Color, Print, ResetColor, SetForegroundColor};
use std::io::{BufRead, IsTerminal, Write};
use std::sync::Arc;
use std::time::Instant;

#[derive(Clone, Debug, Default)]
pub struct Options {
    pub remediate: bool,
    pub yes: bool,
    pub reboot: bool,
    pub no_pause: bool,
    pub no_file_scan: bool,
    pub out: Option<std::path::PathBuf>,
    /// 只監看（不檢查）：持續檢查有沒有連到 C2，按 Ctrl+C 或到 minutes 分鐘結束
    pub monitor: bool,
    pub minutes: Option<u64>,
    /// 主控台是本程式另開的（結束前要等按鍵，否則視窗會直接關掉）
    pub own_console: bool,
}

fn color_enabled() -> bool {
    std::io::stdout().is_terminal()
}

pub fn say(color: Option<Color>, text: &str) {
    let mut out = std::io::stdout().lock();
    match color {
        Some(c) if color_enabled() => {
            let _ = queue!(out, SetForegroundColor(c), Print(text), ResetColor, Print("\n"));
        }
        _ => {
            let _ = writeln!(out, "{text}");
        }
    }
    let _ = out.flush();
}

fn prompt(text: &str) -> String {
    say(Some(Color::White), text);
    let mut s = String::new();
    let _ = std::io::stdin().lock().read_line(&mut s);
    s.trim().to_string()
}

fn printing_sink() -> Sink {
    Arc::new(|m: Msg| match m {
        Msg::Step(i) => {
            say(None, "");
            say(Some(Color::Cyan), &format!("== {}", SECTION_TITLES[i]));
        }
        Msg::Note(n) => say(Some(Color::DarkGrey), &format!("  - {n}")),
        Msg::Remed(t) => say(None, &format!("  {t}")),
        Msg::Info(t) => say(None, &t),
        _ => {}
    })
}

fn summary(o: &Outcome) {
    say(None, "");
    say(None, &"=".repeat(70));
    let c = match o.verdict.code {
        0 => Color::Green,
        1 => Color::Yellow,
        _ => Color::Red,
    };
    say(Some(c), &format!("判定：{}", o.verdict.text));
    let mut sorted = o.result.findings.clone();
    sort_findings(&mut sorted);
    for f in &sorted {
        let fc = match f.severity {
            Severity::High => Color::Red,
            Severity::Medium => Color::Yellow,
            Severity::Info => Color::Grey,
        };
        say(Some(fc), &format!("[{}][{}] {} {}", f.severity.zh(), f.scope.zh(), f.id, f.title));
        say(None, &format!("    {}", f.detail));
    }
    if let Some(p) = &o.report {
        say(None, &format!("報告：{}", p.display()));
    }
    if let Some(e) = &o.error {
        say(Some(Color::Red), e);
    }
}

/// --monitor：只監看。發現木馬活動時結束代碼 2，否則 0。
fn run_monitor(opts: &Options, ctx: Ctx, out_dir: std::path::PathBuf) -> i32 {
    use crate::engine::monitor::Monitor;
    use std::sync::atomic::{AtomicUsize, Ordering};
    let log = out_dir.join(format!("monitor-{}.log", crate::util::stamp()));
    let alarms = Arc::new(AtomicUsize::new(0));
    let a2 = alarms.clone();
    let sink: Sink = Arc::new(move |m| {
        if let Msg::Mon(level, text) = m {
            let c = match level {
                MonLevel::Alarm => {
                    a2.fetch_add(1, Ordering::SeqCst);
                    Some(Color::Red)
                }
                MonLevel::Warn => Some(Color::Yellow),
                MonLevel::Ok => Some(Color::Green),
                MonLevel::Info => None,
            };
            say(c, &format!("{} [{}] {text}", crate::util::hms(), level.zh()));
        }
    });
    let mut mon = Monitor::start(ctx, log, sink);
    match opts.minutes {
        Some(n) => {
            say(None, &format!("監看 {n} 分鐘（按 Ctrl+C 提早結束）"));
            std::thread::sleep(std::time::Duration::from_secs(n * 60));
            mon.stop_and_wait(std::time::Duration::from_secs(10));
        }
        None => {
            say(None, "監看中，按 Ctrl+C 結束（紀錄檔每筆都會立即寫入）");
            loop {
                std::thread::sleep(std::time::Duration::from_secs(3600));
            }
        }
    }
    let n = alarms.load(Ordering::SeqCst);
    if n > 0 {
        say(Some(Color::Red), &format!("監看發現 {n} 筆木馬活動：請立即拔網路線，不要再輸入任何密碼，並把紀錄檔交給資安人員。"));
    }
    if !opts.no_pause && opts.own_console {
        pause();
    }
    if n > 0 { 2 } else { 0 }
}

pub fn run(opts: Options, demo: Option<Vec<Finding>>) -> i32 {
    let started = Instant::now();
    let ctx = Ctx::load();
    let out_dir = opts.out.clone().unwrap_or_else(|| ctx.default_out_dir());
    let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    let mut remediate = opts.remediate;
    say(Some(Color::White), &format!("nezumitori-server-rs {TOOL_VERSION}"));
    say(
        None,
        &format!(
            "電腦 {}，使用者 {}，系統管理員：{}，報告：{}",
            ctx.computer,
            ctx.user,
            if ctx.is_admin { "True" } else { "False" },
            out_dir.display()
        ),
    );
    if opts.monitor {
        return run_monitor(&opts, ctx, out_dir);
    }
    if !ctx.is_admin && demo.is_none() {
        say(Some(Color::Yellow), "未以系統管理員身分執行：Defender 設定、Security 記錄、其他使用者的資料夾與部分程序無法檢查，結果會不完整。");
        if remediate {
            say(Some(Color::Yellow), "清除需要系統管理員權限，--remediate 已忽略。");
            remediate = false;
        }
    }
    let spec = JobSpec { ctx: ctx.clone(), out_dir: out_dir.clone(), no_file_scan: opts.no_file_scan, demo };
    let sink = printing_sink();
    let first = engine::run_check(&spec, &sink);
    summary(&first);
    let mut exit = if first.error.is_some() { 3 } else { first.verdict.code };
    let mut do_reboot = false;
    if remediate {
        if first.result.targets.actionable() == 0 {
            say(None, "");
            say(Some(Color::Green), "沒有可以自動清除的項目。");
        } else {
            say(None, "");
            say(Some(Color::Cyan), "== 清除");
            let yes = opts.yes;
            let mut confirm = |what: &str| -> bool {
                if yes {
                    return true;
                }
                let a = prompt(&format!("{what}？輸入 Y 執行，其他鍵略過"));
                a.eq_ignore_ascii_case("y")
            };
            let second = engine::run_clean(&spec, &first.result.targets, &sink, &mut confirm);
            summary(&second);
            exit = if second.error.is_some() { 3 } else { second.verdict.code };
            say(None, "");
            let injected = !first.result.targets.hosts.is_empty() || second.verdict.mem_only;
            if injected {
                say(
                    Some(Color::Yellow),
                    "木馬曾注入 Windows 的排程服務，記憶體裡的殘留只有重新開機才會清掉。請立即重新開機（重新開機前不要再輸入任何密碼），開機後再執行一次本工具（只檢查）確認。",
                );
            } else {
                say(None, "這次沒有偵測到被注入的系統服務，記憶體裡沒有木馬，不必急著重新開機。之後重新開機時，開機後再執行一次本工具（只檢查）確認。");
            }
            if opts.reboot {
                do_reboot = true;
            } else if injected && !opts.yes && !opts.no_pause && interactive {
                let a = prompt("要現在重新開機嗎？請先儲存其他程式的工作；重新開機前不要再輸入任何密碼。輸入 Y 立刻重新開機，其他鍵略過");
                do_reboot = a.eq_ignore_ascii_case("y");
            }
        }
    }
    say(None, &format!("共花費 {} 秒", started.elapsed().as_secs()));
    if do_reboot {
        say(Some(Color::Yellow), "10 秒後重新開機…");
        if let Err(e) = sys::reboot("nezumitori：清除完成，重新開機以清掉記憶體中的木馬", 10) {
            say(Some(Color::Red), &format!("無法重新開機：{e}"));
        }
        return exit;
    }
    if !opts.no_pause && (interactive || opts.own_console) {
        pause();
    }
    exit
}

pub fn pause() {
    let _ = prompt("按 Enter 結束");
}

/// 給 --help 用。
pub fn usage() -> String {
    format!(
        "nezumitori-server-rs {TOOL_VERSION}（server_rs 遠控木馬檢查與清除工具）\n\
         \n\
         用法：nezumitori-server-rs.exe [選項]\n\
         \n\
         不加選項：開啟視窗，按「開始檢查」，有發現再按「清除木馬」，清除後按「重新開機」；\n\
         「監看」分頁可以掛著持續檢查有沒有連到 C2。\n\
         \n\
         選項：\n\
         \x20 --plain          純文字輸出（不開視窗），只檢查\n\
         \x20 --remediate      檢查後清除（純文字模式，逐項詢問）\n\
         \x20 --yes            搭配 --remediate，不逐項詢問\n\
         \x20 --reboot         搭配 --remediate，清除後自動重新開機\n\
         \x20 --monitor        只監看（不檢查）：每 5 秒看有沒有查詢或連到 C2，按 Ctrl+C 結束\n\
         \x20 --minutes <分鐘>  搭配 --monitor，監看幾分鐘後自動結束\n\
         \x20 --no-pause       結束時不等待按鍵（批次或遠端執行）\n\
         \x20 --no-file-scan   不掃描 C:\\Users、C:\\ProgramData 等資料夾（較快，可能漏掉別處的樣本）\n\
         \x20 --out <資料夾>    報告輸出資料夾（預設 C:\\server_rs-triage\\<電腦>-<時間>）\n\
         \x20 --light、--dark  視窗固定用淺色或深色（預設跟隨 Windows 設定）\n\
         \x20 --help           顯示說明\n\
         \x20 --version        顯示版本\n\
         \n\
         結束代碼：0 未發現、1 只有可疑或歷史紀錄、2 確認感染（現況；監看發現木馬活動也是 2）、3 執行錯誤。\n\
         需要系統管理員權限（程式會要求提升權限）。報告為 UTF-8（含 BOM）。\n\
         \n\
         這是視窗程式：在 cmd 視窗裡直接輸入時 cmd 不會等它結束。要等結束並取得結束代碼，請用\n\
         \x20 cmd：        start \"\" /wait nezumitori-server-rs.exe --plain（批次檔裡會自動等待）\n\
         \x20 PowerShell： Start-Process nezumitori-server-rs.exe '--plain' -Wait -NoNewWindow -PassThru\n",
    )
}
