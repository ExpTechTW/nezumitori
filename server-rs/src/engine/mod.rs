//! 引擎：環境資訊、檢查與清除兩種工作（視窗版在背景執行緒跑，純文字模式直接在主執行緒跑）。

pub mod demo;
pub mod detect;
pub mod monitor;
pub mod remediate;

use crate::model::*;
use crate::report;
use crate::sys;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Ctx {
    pub computer: String,
    pub user: String,
    pub is_admin: bool,
    pub program_data: String,
    pub system_drive: String,
    pub system_root: String,
    pub program_files: String,
    pub program_files_x86: String,
    pub temp: String,
}

impl Ctx {
    pub fn load() -> Self {
        let e = sys::env;
        let mut system_drive = e("SystemDrive");
        if system_drive.is_empty() {
            system_drive = "C:".into();
        }
        let mut system_root = e("SystemRoot");
        if system_root.is_empty() {
            system_root = format!(r"{system_drive}\Windows");
        }
        Ctx {
            computer: e("COMPUTERNAME"),
            user: e("USERNAME"),
            is_admin: sys::is_admin(),
            program_data: e("ProgramData"),
            system_drive,
            system_root,
            program_files: e("ProgramFiles"),
            program_files_x86: e("ProgramFiles(x86)"),
            temp: e("TEMP"),
        }
    }

    #[cfg(test)]
    pub fn fixed_for_test() -> Self {
        Ctx {
            computer: "PC".into(),
            user: "user".into(),
            is_admin: true,
            program_data: r"C:\ProgramData".into(),
            system_drive: "C:".into(),
            system_root: r"C:\Windows".into(),
            program_files: r"C:\Program Files".into(),
            program_files_x86: r"C:\Program Files (x86)".into(),
            temp: r"C:\Temp".into(),
        }
    }

    /// 預設報告資料夾：C:\nezumitori\<電腦>-<時間>（沒有系統管理員權限時放 %TEMP%）。2.1.2 以前是 C:\server_rs-triage\。
    pub fn default_out_dir(&self) -> PathBuf {
        let stamp = crate::util::stamp();
        if self.is_admin {
            PathBuf::from(format!(r"{}\nezumitori", self.system_drive)).join(format!("{}-{stamp}", self.computer))
        } else {
            PathBuf::from(&self.temp).join(format!("nezumitori-{}-{stamp}", self.computer))
        }
    }
}

#[derive(Clone)]
pub struct JobSpec {
    pub ctx: Ctx,
    pub out_dir: PathBuf,
    pub no_file_scan: bool,
    /// 示範模式：用固定資料模擬（開發機檢查畫面用）
    pub demo: Option<Vec<Finding>>,
}

fn detect(spec: &JobSpec, sink: &Sink) -> DetectResult {
    sink(Msg::DetectStart);
    match &spec.demo {
        Some(fixture) => demo::detect(fixture, sink, spec.no_file_scan),
        None => detect::Detector::new(&spec.ctx, sink, &spec.out_dir, spec.no_file_scan).run(),
    }
}

fn finish(spec: &JobSpec, kind: JobKind, phase: &'static str, result: DetectResult, sink: &Sink) -> Outcome {
    let (verdict, report, error) = match report::write(&spec.ctx, &spec.out_dir, phase, &result) {
        Ok((v, p)) => (v, Some(p), None),
        Err(e) => (verdict(&result.findings), None, Some(format!("寫入報告失敗（{}）：{e}", spec.out_dir.display()))),
    };
    if let Some(p) = &report {
        sink(Msg::Info(format!("報告：{}", p.display())));
    }
    Outcome {
        kind,
        result,
        verdict,
        out_dir: spec.out_dir.clone(),
        report,
        phase,
        need_reboot: false,
        remed_log: Vec::new(),
        error,
    }
}

/// 檢查：偵測並寫出 report-before。
pub fn run_check(spec: &JobSpec, sink: &Sink) -> Outcome {
    sys::com_init();
    let result = detect(spec, sink);
    finish(spec, JobKind::Check, "before", result, sink)
}

/// 清除：依上次檢查的對象清除，等待 10 秒後重新偵測並寫出 report-after。
pub fn run_clean(spec: &JobSpec, targets: &Targets, sink: &Sink, confirm: &mut dyn FnMut(&str) -> bool) -> Outcome {
    sys::com_init();
    let _ = std::fs::create_dir_all(&spec.out_dir);
    let remed = match &spec.demo {
        Some(_) => demo::remediate(targets, &spec.out_dir, sink),
        None => remediate::remediate(targets, &spec.out_dir, sink, confirm),
    };
    let wait = if spec.demo.is_some() { 2 } else { 10 };
    for i in (1..=wait).rev() {
        sink(Msg::Info(format!("等待 {i} 秒，確認木馬沒有重新出現…")));
        sleep(Duration::from_secs(1));
    }
    let mut spec2 = spec.clone();
    if let Some(fixture) = &spec.demo {
        // 示範：清除後只剩歷史紀錄與注入的外殼
        spec2.demo = Some(
            fixture.iter().filter(|f| f.scope == Scope::History || f.id == "D3").cloned().collect(),
        );
    }
    let result = detect(&spec2, sink);
    let mut out = finish(&spec2, JobKind::Clean, "after", result, sink);
    out.need_reboot = remed.need_reboot;
    out.remed_log = remed.log;
    out
}

/// 在背景執行緒跑工作，panic 也會回報成錯誤。
pub fn spawn<F>(sink: Sink, kind: JobKind, out_dir: &Path, f: F)
where
    F: FnOnce(&Sink) -> Outcome + Send + 'static,
{
    let out_dir = out_dir.to_path_buf();
    std::thread::spawn(move || {
        let s2 = sink.clone();
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| f(&s2)));
        let outcome = match r {
            Ok(o) => o,
            Err(p) => {
                let msg = p
                    .downcast_ref::<String>()
                    .cloned()
                    .or_else(|| p.downcast_ref::<&str>().map(|s| s.to_string()))
                    .unwrap_or_else(|| "未知錯誤".into());
                Outcome {
                    kind,
                    result: DetectResult::default(),
                    verdict: Verdict { code: 3, mem_only: false, text: "執行錯誤" },
                    out_dir: out_dir.clone(),
                    report: None,
                    phase: "error",
                    need_reboot: false,
                    remed_log: Vec::new(),
                    error: Some(format!("程式錯誤：{msg}")),
                }
            }
        };
        sink(Msg::Done(Box::new(outcome)));
    });
}
