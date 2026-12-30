//! 清除：結束木馬程序、刪除排程工作、隔離檔案、還原 Defender 設定（順序與 triage.ps1 相同）。

use crate::ioc::INSTALL_DIR;
use crate::model::*;
use crate::sys;
use crate::util::*;
use std::collections::HashMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::thread::sleep;
use std::time::Duration;

pub struct RemedOutcome {
    pub log: Vec<String>,
    pub need_reboot: bool,
}

struct Log<'a> {
    sink: &'a Sink,
    lines: Vec<String>,
}

impl Log<'_> {
    fn l(&mut self, t: impl Into<String>) {
        let t = t.into();
        self.lines.push(format!("{} {t}", hms()));
        (self.sink)(Msg::Remed(t));
    }
}

/// 清掉唯讀屬性。木馬從光碟（ISO）複製出來的檔案會帶著唯讀屬性，不清掉就刪不掉（實驗室實測）。
fn clear_readonly(path: &Path) {
    if let Ok(meta) = std::fs::metadata(path) {
        let mut p = meta.permissions();
        if p.readonly() {
            #[allow(clippy::permissions_set_readonly_false)]
            p.set_readonly(false);
            let _ = std::fs::set_permissions(path, p);
        }
    }
}

fn move_file(src: &str, dst: &Path) -> std::io::Result<()> {
    match std::fs::rename(src, dst) {
        Ok(()) => Ok(()),
        Err(_) => {
            // 不同磁碟時改用複製再刪除
            std::fs::copy(src, dst)?;
            clear_readonly(Path::new(src));
            std::fs::remove_file(src)
        }
    }
}

/// 刪除隔離暫存資料夾（裡面的檔案可能是唯讀）。
fn remove_quarantine_dir(dir: &Path) -> std::io::Result<()> {
    if let Ok(rd) = std::fs::read_dir(dir) {
        for e in rd.flatten() {
            clear_readonly(&e.path());
        }
    }
    std::fs::remove_dir_all(dir)
}

fn zip_dir(dir: &Path, zip_path: &Path) -> Result<(), String> {
    let f = std::fs::File::create(zip_path).map_err(|e| e.to_string())?;
    let mut z = zip::ZipWriter::new(f);
    let opts = zip::write::SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated);
    let mut entries: Vec<PathBuf> = std::fs::read_dir(dir)
        .map_err(|e| e.to_string())?
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file())
        .collect();
    entries.sort();
    for p in entries {
        let name = p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default();
        let data = std::fs::read(&p).map_err(|e| format!("{name}：{e}"))?;
        z.start_file(name.as_str(), opts).map_err(|e| e.to_string())?;
        z.write_all(&data).map_err(|e| e.to_string())?;
    }
    z.finish().map_err(|e| e.to_string())?;
    Ok(())
}

fn actions_now(acts: &[String]) -> String {
    match sys::mp_preference() {
        Ok(p) => acts
            .iter()
            .map(|a| {
                let v = p.actions.iter().find(|(n, _)| n == a).map(|(_, v)| *v).unwrap_or(-1);
                format!("{a}={v}")
            })
            .collect::<Vec<_>>()
            .join(" "),
        Err(e) => format!("無法讀取：{e}"),
    }
}

fn actions_are(acts: &[String], want: i64) -> bool {
    match sys::mp_preference() {
        Ok(p) => acts.iter().all(|a| p.actions.iter().any(|(n, v)| n == a && *v == want)),
        Err(_) => false,
    }
}

pub fn remediate(targets: &Targets, out_dir: &Path, sink: &Sink, confirm: &mut dyn FnMut(&str) -> bool) -> RemedOutcome {
    let mut log = Log { sink, lines: Vec::new() };
    let mut need_reboot = false;
    sys::enable_privilege("SeDebugPrivilege");

    // 1. 程序（先結束，避免檔案被鎖住或木馬重建工作）。結束前重新確認 PID 還是同一個程式，避免誤殺。
    let fresh: Option<HashMap<u32, String>> =
        sys::processes().ok().map(|v| v.into_iter().map(|p| (p.pid, p.name)).collect());
    for (pid, t) in &targets.pids {
        if !confirm(&format!("結束程序 PID {pid}（{}）", t.desc)) {
            continue;
        }
        if let Some(map) = &fresh {
            match map.get(pid) {
                None => {
                    log.l(format!("PID {pid} 已經結束（{}）", t.desc));
                    continue;
                }
                Some(name) if !eq_ci(name, &t.name) => {
                    log.l(format!("PID {pid} 已換成其他程式（{name}），略過"));
                    continue;
                }
                _ => {}
            }
        }
        match sys::terminate(*pid) {
            Ok(()) => log.l(format!("已結束 PID {pid} {}", t.desc)),
            Err(e) => log.l(format!("結束 PID {pid} 失敗：{e}")),
        }
    }
    if !targets.hosts.is_empty() {
        for (h, desc) in &targets.hosts {
            log.l(format!("木馬程式碼注入在 PID {h}（{desc}）。這是 Windows 系統服務，工具不會結束它，需重新開機清除"));
        }
        (sink)(Msg::Info("等待 5 秒，確認被注入的服務是否重新開出木馬外殼…".into()));
        sleep(Duration::from_secs(5));
        if let Ok(list) = sys::processes() {
            for c in list.iter().filter(|p| eq_ci(&p.name, "svchost.exe")) {
                if targets.hosts.contains_key(&c.ppid) && !targets.pids.contains_key(&c.pid) {
                    log.l(format!(
                        "被注入的服務已重新開出木馬外殼 PID {}（{}）：繼續清除檔案與設定，完成後必須重新開機",
                        c.pid, c.cmd
                    ));
                    need_reboot = true;
                }
            }
        }
    }

    // 2. 排程工作
    for (full, t) in &targets.tasks {
        if confirm(&format!("刪除排程工作 {full}")) {
            match sys::delete_task(&t.folder, &t.name) {
                Ok(()) => log.l(format!("已刪除排程工作 {full}")),
                Err(e) => log.l(format!("刪除排程工作 {full} 失敗：{e}")),
            }
        }
    }

    // 3. 檔案：移到隔離區、壓縮後刪除
    let files: Vec<&String> = targets.files.iter().filter(|f| Path::new(f.as_str()).exists()).collect();
    let files_ok = !files.is_empty() && confirm(&format!("隔離並刪除 {} 個檔案", files.len()));
    if files_ok {
        let qdir = out_dir.join("quarantine");
        let _ = std::fs::create_dir_all(&qdir);
        let mut manifest = Vec::new();
        for (i, f) in files.iter().enumerate() {
            let dst = qdir.join(format!("{:03}_{}.quarantined", i + 1, leaf(f)));
            let sha = sha256_file(f).unwrap_or_default();
            match move_file(f, &dst) {
                Ok(()) => {
                    manifest.push(format!("{sha}  {f}"));
                    log.l(format!("已移到隔離區：{f}"));
                }
                Err(e) => log.l(format!("移動 {f} 失敗（可能仍被使用中，重新開機後再執行一次）：{e}")),
            }
        }
        let _ = write_lines_bom(&qdir.join("manifest.txt"), &manifest);
        let zip = out_dir.join("quarantine.zip");
        let _ = std::fs::remove_file(&zip);
        match zip_dir(&qdir, &zip) {
            Ok(()) => {
                log.l(format!(
                    "隔離檔案已壓縮為 {}（內含木馬與鍵盤側錄內容，只交給資安人員，不要開啟）",
                    zip.display()
                ));
                if let Err(e) = remove_quarantine_dir(&qdir) {
                    log.l(format!("刪除隔離暫存資料夾 {} 失敗：{e}（裡面是木馬檔案，請手動刪除）", qdir.display()));
                }
            }
            Err(e) => log.l(format!("壓縮隔離區失敗，檔案留在 {}：{e}", qdir.display())),
        }
    }

    // 3b. 被注入的服務在重新開機前仍會記錄鍵盤，會再寫出側錄檔
    //     （實驗室實測：清除後到重新開機前按的鍵被寫回 .hlp，開機後仍判定為現況）。
    //     登記「重新開機時刪除」，開機時在服務啟動前就刪掉。
    if files_ok && !targets.hosts.is_empty() {
        let mut pending: Vec<String> = Vec::new();
        for f in &targets.files {
            if !eq_ci(parent_dir(f), INSTALL_DIR) {
                continue;
            }
            let p = match ext_lower(f).as_str() {
                ".hlp" => f.clone(),
                ".exe" => format!("{}.hlp", &f[..f.len() - 4]),
                _ => continue,
            };
            if !pending.iter().any(|x| eq_ci(x, &p)) {
                pending.push(p);
            }
        }
        for p in pending {
            match sys::delete_on_reboot(&p) {
                Ok(()) => log.l(format!("已設定重新開機時刪除 {p}（重新開機前木馬仍會記錄鍵盤，可能再寫出這個檔案）")),
                Err(e) => log.l(format!("設定重新開機時刪除 {p} 失敗：{e}；重新開機後請再執行一次清除")),
            }
        }
    }

    // 4. Defender 設定
    let d = &targets.defender;
    if d.count() > 0 && confirm("還原被改的 Defender 設定") {
        for ex in &d.exclusions {
            match sys::mp_remove_exclusion(ex) {
                Ok(()) => {
                    let still = sys::mp_preference().map(|p| p.exclusions.iter().any(|e| eq_ci(e, ex))).unwrap_or(false);
                    if still {
                        log.l(format!("移除 Defender 排除 {ex} 後讀回仍在清單中，請手動檢查 Defender 設定"));
                    } else {
                        log.l(format!("已移除 Defender 排除 {ex}"));
                    }
                }
                Err(e) => log.l(format!("移除 Defender 排除失敗：{e}")),
            }
        }
        if !d.actions.is_empty() {
            // 目標：恢復成 0（未設定，交給 Defender 依威脅決定；乾淨的 Windows 就是 0）。
            // Set-MpPreference 不接受 0，所以直接呼叫 WMI；失敗才改設「隔離」(2)。
            let acts = &d.actions;
            let mut done = false;
            match sys::mp_set_actions(acts, 0) {
                Ok(()) => {
                    if actions_are(acts, 0) {
                        log.l(format!("已把威脅預設動作恢復為預設（WMI：{}）", acts.join("、")));
                        done = true;
                    } else {
                        log.l(format!(
                            "WMI 恢復預設失敗，改設為「隔離」：WMI 執行完但數值沒有變回 0（現在 {}）",
                            actions_now(acts)
                        ));
                    }
                }
                Err(e) => log.l(format!("WMI 恢復預設失敗，改設為「隔離」：{e}")),
            }
            if !done {
                match sys::mp_set_actions(acts, 2) {
                    Ok(()) if actions_are(acts, 2) => log.l(format!(
                        "已把威脅預設動作改為「隔離」（{}；無法恢復成未設定，但不再是「允許」）",
                        acts.join("、")
                    )),
                    Ok(()) => log.l(format!("設為「隔離」後數值仍不對（現在 {}），請手動檢查 Defender 設定", actions_now(acts))),
                    Err(e) => log.l(format!("還原威脅預設動作失敗：{e}")),
                }
            }
        }
        if d.ui_lockdown {
            match sys::mp_set_ui_lockdown(false) {
                Ok(()) => log.l("已解除 Defender 介面鎖定"),
                Err(e) => log.l(format!("解除 UILockdown 失敗：{e}")),
            }
        }
    }
    let _ = write_lines_bom(&out_dir.join("remediation-log.txt"), &log.lines);
    RemedOutcome { log: log.lines, need_reboot }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 從光碟複製出來的木馬檔是唯讀：隔離資料夾要能整個刪掉。
    #[test]
    fn removes_readonly_quarantine() {
        let dir = std::env::temp_dir().join(format!("nezumitori-q-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("001_a.exe.quarantined");
        std::fs::write(&f, b"x").unwrap();
        let mut p = std::fs::metadata(&f).unwrap().permissions();
        p.set_readonly(true);
        std::fs::set_permissions(&f, p).unwrap();
        remove_quarantine_dir(&dir).unwrap();
        assert!(!dir.exists());
    }
}
