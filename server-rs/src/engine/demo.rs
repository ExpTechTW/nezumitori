//! 示範模式（--demo <findings.json>）：用實驗室的報告資料模擬檢查與清除流程，
//! 只用來在開發機上檢查畫面，不讀取也不修改系統。

use super::remediate::RemedOutcome;
use crate::ioc::STEPS;
use crate::model::*;
use crate::util::hms;
use std::path::Path;
use std::thread::sleep;
use std::time::Duration;

pub fn load(path: &Path) -> Result<Vec<Finding>, String> {
    let bytes = std::fs::read(path).map_err(|e| format!("{}：{e}", path.display()))?;
    let text = String::from_utf8_lossy(&bytes);
    let text = text.trim_start_matches('\u{feff}');
    serde_json::from_str(text).map_err(|e| format!("{}：{e}", path.display()))
}

pub fn detect(fixture: &[Finding], sink: &Sink, no_file_scan: bool) -> DetectResult {
    let fast = std::env::var_os("NEZUMITORI_DEMO_FAST").is_some();
    let pause = |ms: u64| {
        if !fast {
            sleep(Duration::from_millis(ms))
        }
    };
    let mut res = DetectResult::default();
    for step in 0..STEPS.len() {
        sink(Msg::Step(step));
        if step == 1 && !no_file_scan {
            for i in 1..=8u64 {
                sink(Msg::Progress(1, format!("已掃描 {} 個檔案：C:\\Users\\demo\\AppData\\Local", i * 6150)));
                pause(120);
            }
            res.scanned_files = 49_200;
            res.notes.push("掃描了 49200 個檔案".into());
            sink(Msg::Note("掃描了 49200 個檔案".into()));
        } else {
            pause(220);
        }
        let mut n = 0;
        for f in fixture.iter().filter(|f| f.step() == step) {
            sink(Msg::Finding(f.clone()));
            res.findings.push(f.clone());
            n += 1;
            pause(40);
        }
        let s = if step == 1 && no_file_scan {
            "略過".into()
        } else if n == 0 {
            "無異常".into()
        } else {
            format!("{n} 項")
        };
        sink(Msg::StepDone(step, s));
    }
    // 依發現項目推出清除對象（示範用）
    let t = &mut res.targets;
    let mut pid = 4100;
    for f in res.findings.iter().filter(|f| f.severity == Severity::High && f.scope == Scope::Current) {
        match f.id.as_str() {
            "A1" | "B1" | "B2" | "B3" | "B4" => {
                let p = f.detail.split('（').next().unwrap_or("").to_string();
                t.add_file(&p);
            }
            "C1" | "C2" => {
                t.tasks.insert(
                    r"\Microsoft\Windows\DeviceDirectoryClient\Google  Chrome App Help Viewer".into(),
                    TaskTarget { folder: r"\Microsoft\Windows\DeviceDirectoryClient\".into(), name: "Google  Chrome App Help Viewer".into() },
                );
            }
            "D1" | "D3" | "D5" => {
                pid += 4;
                t.pids.insert(pid, ProcTarget { name: "svchost.exe".into(), desc: "svchost svchost.exe -k netsvcs".into() });
                t.hosts.insert(1204, "PID 1204 svchost.exe svchost.exe -k netsvcs -p -s Schedule".into());
            }
            "E1" => t.defender.exclusions.push(r"C:\ProgramData".into()),
            "E3" => t.defender.actions = ["Low", "Moderate", "High", "Severe", "Unknown"].iter().map(|s| s.to_string()).collect(),
            _ => {}
        }
    }
    if res.findings.iter().any(|f| f.id == "E4") {
        res.targets.defender.ui_lockdown = true;
    }
    res
}

pub fn remediate(targets: &Targets, out_dir: &Path, sink: &Sink) -> RemedOutcome {
    let mut lines = Vec::new();
    let mut l = |t: String| {
        lines.push(format!("{} {t}", hms()));
        sink(Msg::Remed(t));
        sleep(Duration::from_millis(150));
    };
    for (pid, t) in &targets.pids {
        l(format!("已結束 PID {pid} {}", t.desc));
    }
    for (h, d) in &targets.hosts {
        l(format!("木馬程式碼注入在 PID {h}（{d}）。這是 Windows 系統服務，工具不會結束它，需重新開機清除"));
    }
    if !targets.hosts.is_empty() {
        l("被注入的服務已重新開出木馬外殼 PID 7312（svchost.exe -k netsvcs）：繼續清除檔案與設定，完成後必須重新開機".into());
    }
    for full in targets.tasks.keys() {
        l(format!("已刪除排程工作 {full}"));
    }
    for f in &targets.files {
        l(format!("已移到隔離區：{f}"));
    }
    if !targets.files.is_empty() {
        l(format!("隔離檔案已壓縮為 {}（內含木馬與鍵盤側錄內容，只交給資安人員，不要開啟）", out_dir.join("quarantine.zip").display()));
    }
    for ex in &targets.defender.exclusions {
        l(format!("已移除 Defender 排除 {ex}"));
    }
    if !targets.defender.actions.is_empty() {
        l(format!("已把威脅預設動作恢復為預設（WMI：{}）", targets.defender.actions.join("、")));
    }
    if targets.defender.ui_lockdown {
        l("已解除 Defender 介面鎖定".into());
    }
    RemedOutcome { log: lines, need_reboot: !targets.hosts.is_empty() }
}
