//! server_rs 遠控木馬檢查與清除工具（Rust 原生版，單一執行檔）。
//! 規格與 PowerShell 版 triage.ps1 1.1 相同；預設開啟視窗（Slint），也可用純文字／批次模式。
//!
//! 執行檔是 Windows 視窗程式（雙擊不會先跳出主控台）。帶命令列參數或輸出被導向時改用純文字模式，
//! 並接上呼叫端的主控台（cmd、PowerShell），沒有主控台時另開一個。

#![cfg_attr(windows, windows_subsystem = "windows")]

mod cli;
mod engine;
mod gui;
mod ioc;
mod model;
mod report;
mod sys;
mod util;

use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut opts = cli::Options::default();
    let mut plain = false;
    let mut theme = 0;
    let mut demo_path: Option<PathBuf> = None;
    let mut snapshot: Option<PathBuf> = None;
    let mut scale = 1.0f32;
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let a = a.as_str();
        let key = a.trim_start_matches('-').trim_start_matches('/').to_ascii_lowercase();
        match key.as_str() {
            "plain" => plain = true,
            "remediate" => opts.remediate = true,
            "yes" | "y" | "force" => opts.yes = true,
            "reboot" => opts.reboot = true,
            "no-pause" | "nopause" => opts.no_pause = true,
            "no-file-scan" | "nofilescan" => opts.no_file_scan = true,
            "monitor" => opts.monitor = true,
            "minutes" => match it.next().and_then(|v| v.parse().ok()) {
                Some(n) => opts.minutes = Some(n),
                None => fail("--minutes 後面要接分鐘數"),
            },
            "out" | "outdir" => match it.next() {
                Some(v) => opts.out = Some(PathBuf::from(v)),
                None => fail("--out 後面要接資料夾路徑"),
            },
            "light" => theme = 1,
            "dark" => theme = 2,
            "demo" => match it.next() {
                Some(v) => demo_path = Some(PathBuf::from(v)),
                None => fail("--demo 後面要接 findings JSON"),
            },
            "snapshot" => match it.next() {
                Some(v) => snapshot = Some(PathBuf::from(v)),
                None => fail("--snapshot 後面要接輸出資料夾"),
            },
            "scale" => scale = it.next().and_then(|v| v.parse().ok()).unwrap_or(1.0),
            "help" | "h" | "?" => {
                sys::attach_console();
                print!("{}", cli::usage());
                std::process::exit(0);
            }
            "version" | "v" => {
                sys::attach_console();
                println!("nezumitori-server-rs {}", ioc::TOOL_VERSION);
                std::process::exit(0);
            }
            _ => fail(&format!("不認得的參數 {a}（--help 看說明）")),
        }
    }
    let demo = demo_path.map(|p| engine::demo::load(&p).unwrap_or_else(|e| fail(&e)));
    if let Some(dir) = snapshot {
        sys::attach_console();
        let Some(d) = demo else { fail("--snapshot 需要 --demo") };
        if let Err(e) = gui::snapshot::run(engine::Ctx::load(), d, &dir, theme, scale) {
            fail(&e);
        }
        return;
    }
    let batch = opts.remediate || opts.reboot || opts.yes || opts.no_pause || opts.monitor;
    let code = if plain || batch || sys::stdout_redirected() {
        opts.own_console = sys::attach_console();
        cli::run(opts, demo)
    } else {
        gui::run(engine::Ctx::load(), opts.out.clone(), opts.no_file_scan, demo, theme)
    };
    std::process::exit(code);
}

fn fail(msg: &str) -> ! {
    let own = sys::attach_console();
    eprintln!("{msg}");
    if own {
        cli::pause();
    }
    std::process::exit(3);
}
