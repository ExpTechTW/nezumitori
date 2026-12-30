//! 偵測：逐段對應 triage.ps1 1.1 的 A–H。只讀取，不修改任何東西。

use crate::ioc::*;
use crate::model::*;
use crate::sys::{self, Event, EvtError, ProcInfo};
use crate::util::*;
use regex::Regex;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;
use std::sync::LazyLock;
use std::time::Instant;

use super::Ctx;

pub struct Detector<'a> {
    ctx: &'a Ctx,
    sink: &'a Sink,
    out_dir: String,
    no_file_scan: bool,
    res: DetectResult,
    procs: Vec<ProcInfo>,
    re_task: Regex,
}

impl<'a> Detector<'a> {
    pub fn new(ctx: &'a Ctx, sink: &'a Sink, out_dir: &Path, no_file_scan: bool) -> Self {
        Detector {
            ctx,
            sink,
            out_dir: out_dir.to_string_lossy().into_owned(),
            no_file_scan,
            res: DetectResult::default(),
            procs: Vec::new(),
            re_task: Regex::new(TASK_REGEX).unwrap(),
        }
    }

    fn add(&mut self, id: &str, severity: Severity, scope: Scope, title: impl Into<String>, detail: impl Into<String>) {
        let f = Finding { id: id.into(), severity, scope, title: title.into(), detail: detail.into() };
        (self.sink)(Msg::Finding(f.clone()));
        self.res.findings.push(f);
    }

    fn note(&mut self, text: impl Into<String>) {
        let t = text.into();
        (self.sink)(Msg::Note(t.clone()));
        self.res.notes.push(t);
    }

    fn begin(&self, step: usize) {
        (self.sink)(Msg::Step(step));
    }

    fn end(&self, step: usize, skipped: bool) {
        let n = self.res.findings.iter().filter(|f| f.step() == step).count();
        let s = if skipped {
            "略過".to_string()
        } else if n == 0 {
            "無異常".to_string()
        } else {
            format!("{n} 項")
        };
        (self.sink)(Msg::StepDone(step, s));
    }

    fn under_rainmeter(&self, path: &str) -> bool {
        [&self.ctx.program_files, &self.ctx.program_files_x86]
            .iter()
            .filter(|p| !p.is_empty())
            .any(|p| starts_ci(path, &format!("{p}\\Rainmeter\\")))
    }

    fn sys32(&self, exe: &str) -> String {
        format!(r"{}\System32\{exe}", self.ctx.system_root)
    }

    fn under_sysroot(&self, path: &str) -> bool {
        starts_ci(path, &format!("{}\\", self.ctx.system_root))
    }

    fn under_install(path: &str) -> bool {
        starts_ci(path, &format!("{INSTALL_DIR}\\"))
    }

    pub fn run(mut self) -> DetectResult {
        sys::enable_privilege("SeDebugPrivilege");
        self.step_a();
        self.step_b();
        self.step_c();
        self.step_d();
        self.step_e();
        self.step_f();
        self.step_g();
        self.step_h();
        self.res
    }

    // ------------------------------------------------ A. 木馬資料夾
    fn step_a(&mut self) {
        self.begin(0);
        if Path::new(INSTALL_DIR).exists() {
            let mut count = 0usize;
            if let Ok(rd) = std::fs::read_dir(INSTALL_DIR) {
                for e in rd.flatten() {
                    let Ok(meta) = e.metadata() else { continue };
                    if !meta.is_file() {
                        continue;
                    }
                    count += 1;
                    let name = e.file_name().to_string_lossy().into_owned();
                    if eq_ci(&name, "refcount.ini") {
                        continue; // OneDrive 安裝程式自己的檔案
                    }
                    let ext = ext_lower(&name);
                    if [".exe", ".dll", ".bin", ".hlp"].contains(&ext.as_str()) {
                        let full = join(INSTALL_DIR, &name);
                        let sha = sha256_file(&full).unwrap_or_default();
                        let mut role = String::new();
                        if let Some(k) = known_by_sha(&sha) {
                            role = format!("，雜湊符合已知的木馬相關檔案：{}", k.role);
                        }
                        if ext == ".hlp" && is_keylog_file(&full) {
                            role = "，格式符合鍵盤側錄檔（UTF-16LE XOR 0x62）".into();
                        }
                        self.add(
                            "A1",
                            Severity::High,
                            Scope::Current,
                            "木馬資料夾內有可執行檔或木馬資料",
                            format!("{full}（{} bytes，SHA-256 {sha}{role}）", meta.len()),
                        );
                        self.res.targets.add_file(&full);
                    }
                }
            }
            if count == 0 {
                self.note(format!("{INSTALL_DIR} 存在但沒有檔案"));
            }
        } else {
            self.note(format!("{INSTALL_DIR} 不存在"));
        }
        self.end(0, false);
    }

    // ------------------------------------------------ B. 全面掃描已知雜湊、Rainmeter.dll／.bin、側錄檔
    fn step_b(&mut self) {
        self.begin(STEP_FILES);
        if self.no_file_scan {
            self.note("已略過檔案掃描（--no-file-scan）");
            self.end(STEP_FILES, true);
            return;
        }
        let mut roots: Vec<String> = Vec::new();
        for r in [
            self.ctx.program_data.clone(),
            format!(r"{}\Users", self.ctx.system_drive),
            format!(r"{}\Temp", self.ctx.system_root),
        ] {
            if !r.is_empty() && Path::new(&r).exists() {
                roots.push(r);
            }
        }
        roots.extend(sys::removable_roots());
        let install_prefix = format!("{INSTALL_DIR}\\");
        let out_dir = self.out_dir.clone();
        let mut scanned: u64 = 0;
        let mut stack: Vec<String> = roots.clone();
        stack.reverse();
        let mut last = Instant::now();
        while let Some(dir) = stack.pop() {
            let Ok(rd) = std::fs::read_dir(&dir) else { continue };
            let mut files: Vec<(String, String, u64)> = Vec::new();
            for e in rd.flatten() {
                let Ok(meta) = e.metadata() else { continue };
                let name = e.file_name().to_string_lossy().into_owned();
                let path = join(&dir, &name);
                if meta.is_dir() {
                    if !sys::is_reparse(&meta) {
                        stack.push(path);
                    }
                } else if meta.is_file() {
                    files.push((name, path, meta.len()));
                }
            }
            for (name, path, len) in files {
                scanned += 1;
                if last.elapsed().as_millis() >= 250 {
                    last = Instant::now();
                    (self.sink)(Msg::Progress(STEP_FILES, format!("已掃描 {} 個檔案：{dir}", thousands(scanned))));
                }
                if starts_ci(&path, &install_prefix) || (!out_dir.is_empty() && starts_ci(&path, &out_dir)) {
                    continue;
                }
                self.check_file(&name, &path, len);
            }
        }
        self.res.scanned_files = scanned;
        (self.sink)(Msg::Progress(STEP_FILES, format!("已掃描 {} 個檔案", thousands(scanned))));
        self.note(format!("掃描了 {scanned} 個檔案"));
        self.end(STEP_FILES, false);
    }

    fn check_file(&mut self, name: &str, path: &str, len: u64) {
        if is_known_size(len) {
            if let Some(sha) = sha256_file(path) {
                if let Some(k) = known_by_sha(&sha) {
                    if k.size == 476464 && eq_ci(name, "SkinInstaller.exe") && self.under_rainmeter(path) {
                        self.note(format!("{path} 是正常安裝的 Rainmeter 元件（雜湊與被利用的程式相同，但位置正常）"));
                    } else {
                        // 只是收到附件（ZIP／IMG），不代表已執行
                        let sev = if k.size == 797929 || k.size == 3276800 { Severity::Medium } else { Severity::High };
                        if sys::is_fixed_drive(path) {
                            self.add("B1", sev, Scope::Current, format!("找到已知的木馬相關檔案：{}", k.role), format!("{path}（SHA-256 {sha}）"));
                            self.res.targets.add_file(path);
                        } else {
                            // 光碟／隨身碟上的木馬檔案代表「收到過、可能再被點開」，不代表電腦已被安裝木馬
                            self.add(
                                "B1",
                                Severity::Medium,
                                Scope::Current,
                                format!("光碟或隨身碟上有已知的木馬相關檔案：{}", k.role),
                                format!("{path}（SHA-256 {sha}）。不要再點開；請退出這片光碟（或卸載 IMG），再刪除原始的 ZIP／IMG"),
                            );
                        }
                    }
                    return;
                }
            }
        }
        let ext = ext_lower(name);
        if eq_ci(name, "Rainmeter.bin") {
            let fixed = sys::is_fixed_drive(path);
            let sev = if fixed { Severity::High } else { Severity::Medium };
            if fixed {
                self.res.targets.add_file(path);
            }
            let sha = sha256_file(path).unwrap_or_default();
            self.add("B2", sev, Scope::Current, "找到 Rainmeter.bin（正常的 Rainmeter 沒有這個檔案）", format!("{path}（{len} bytes，SHA-256 {sha}）"));
        } else if eq_ci(name, "Rainmeter.dll") && !self.under_rainmeter(path) {
            let fixed = sys::is_fixed_drive(path);
            let bin_beside = Path::new(&join(parent_dir(path), "Rainmeter.bin")).exists();
            let sev = if bin_beside && fixed { Severity::High } else { Severity::Medium };
            let sha = sha256_file(path).unwrap_or_default();
            self.add("B3", sev, Scope::Current, "Rainmeter.dll 出現在 Rainmeter 安裝目錄以外", format!("{path}（SHA-256 {sha}）"));
            if sev == Severity::High && fixed {
                self.res.targets.add_file(path);
            }
        } else if ext == ".hlp" && len < 50 * 1024 * 1024 && is_keylog_file(path) {
            self.add(
                "B4",
                Severity::High,
                Scope::Current,
                "找到鍵盤側錄檔（UTF-16LE XOR 0x62）",
                format!("{path}（{len} bytes，內容可能含密碼，報告不顯示內容）"),
            );
            if sys::is_fixed_drive(path) {
                self.res.targets.add_file(path);
            }
        } else if is_lure_name(name, &ext) {
            let sha = sha256_file(path).unwrap_or_default();
            self.add("B5", Severity::Medium, Scope::Current, "找到檔名像釣魚附件的壓縮檔或光碟映像", format!("{path}（{len} bytes，SHA-256 {sha}）"));
            if sys::is_fixed_drive(path) {
                self.res.targets.add_file(path);
            }
        }
    }

    fn has_task_target(&self, full: &str) -> bool {
        self.res.targets.tasks.keys().any(|k| eq_ci(k, full))
    }

    // ------------------------------------------------ C. 排程工作
    fn step_c(&mut self) {
        self.begin(2);
        let re_user = Regex::new(r"(?i)\\(ProgramData|Users|Temp)\\").unwrap();
        let re_def = Regex::new(r"(?i)\\ProgramData\\Microsoft\\Windows Defender\\").unwrap();
        match sys::list_tasks() {
            Ok((tasks, denied)) => {
                (self.sink)(Msg::Progress(2, format!("共 {} 個排程工作", tasks.len())));
                for t in &tasks {
                    let full = format!("{}{}", t.folder, t.name);
                    if self.re_task.is_match(&t.name) {
                        self.add("C1", Severity::High, Scope::Current, "找到木馬的排程工作（名稱相符）", format!("{full} → {}（狀態 {}）", t.exec, t.state));
                        self.res.targets.tasks.insert(full, TaskTarget { folder: t.folder.clone(), name: t.name.clone() });
                    } else if contains_ci(&t.exec, INSTALL_DIR) {
                        self.add("C2", Severity::High, Scope::Current, "排程工作指向木馬資料夾", format!("{full} → {}", t.exec));
                        self.res.targets.tasks.insert(full, TaskTarget { folder: t.folder.clone(), name: t.name.clone() });
                    } else if starts_ci(&t.folder, r"\Microsoft\Windows\") && re_user.is_match(&t.exec) && !re_def.is_match(&t.exec) {
                        self.add(
                            "C3",
                            Severity::Medium,
                            Scope::Current,
                            "Windows 內建工作資料夾裡有指向使用者可寫入位置的工作",
                            format!("{full} → {}（帳號 {}）", t.exec, t.user),
                        );
                    }
                }
                if denied > 0 {
                    self.note(format!("有 {denied} 個排程工作資料夾無法讀取"));
                }
            }
            Err(e) => self.note(format!("無法列出排程工作：{e}")),
        }
        // 工作被藏起來（刪掉安全描述元）時列舉不到，直接看登錄與工作檔。
        // 資料夾會變（實驗室 DeviceDirectoryClient，實際電腦 USB），所以看 \Microsoft\Windows\ 本身與底下每個資料夾。
        let tree_root = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache\Tree\Microsoft\Windows";
        let mut trees: Vec<(String, String)> = vec![(tree_root.to_string(), r"\Microsoft\Windows\".to_string())];
        for sub in sys::hklm_subkeys(tree_root).unwrap_or_default() {
            trees.push((format!(r"{tree_root}\{sub}"), format!(r"\Microsoft\Windows\{sub}\")));
        }
        for (tree, folder) in &trees {
            for k in sys::hklm_subkeys(tree).unwrap_or_default() {
                if self.re_task.is_match(&k) && !self.has_task_target(&format!("{folder}{k}")) {
                    self.add(
                        "C4",
                        Severity::High,
                        Scope::Current,
                        "登錄的 TaskCache 裡有木馬排程工作，但工作清單看不到（可能被隱藏）",
                        format!(r"HKLM:\{tree}\{k}"),
                    );
                }
            }
        }
        let task_root = format!(r"{}\System32\Tasks\Microsoft\Windows", self.ctx.system_root);
        let mut dirs: Vec<(String, String)> = vec![(task_root.clone(), r"\Microsoft\Windows\".to_string())];
        if let Ok(rd) = std::fs::read_dir(&task_root) {
            for e in rd.flatten() {
                if e.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    let sub = e.file_name().to_string_lossy().into_owned();
                    dirs.push((join(&task_root, &sub), format!(r"\Microsoft\Windows\{sub}\")));
                }
            }
        }
        for (dir, folder) in &dirs {
            let Ok(rd) = std::fs::read_dir(dir) else { continue };
            for e in rd.flatten() {
                if !e.metadata().map(|m| m.is_file()).unwrap_or(false) {
                    continue;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                if self.re_task.is_match(&name) && !self.has_task_target(&format!("{folder}{name}")) {
                    self.add("C5", Severity::High, Scope::Current, "工作檔還在，但工作清單看不到", join(dir, &name));
                }
            }
        }
        self.end(2, false);
    }

    // ------------------------------------------------ D. 程序
    fn step_d(&mut self) {
        self.begin(3);
        self.procs = match sys::processes() {
            Ok(p) => p,
            Err(e) => {
                self.note(format!("無法列出程序：{e}"));
                Vec::new()
            }
        };
        let procs = self.procs.clone();
        let by_pid: HashMap<u32, &ProcInfo> = procs.iter().map(|p| (p.pid, p)).collect();
        let services_exe = self.sys32("services.exe");
        let services_pid = procs
            .iter()
            .find(|p| eq_ci(&p.name, "services.exe") && p.session == 0 && (p.path.is_empty() || eq_ci(&p.path, &services_exe)))
            .map(|p| p.pid);
        let svc_hosts = sys::service_pids();
        let re_s = Regex::new(r"\s-s\s").unwrap();
        let svchost64 = self.sys32("svchost.exe");
        let svchost32 = format!(r"{}\SysWOW64\svchost.exe", self.ctx.system_root);
        for p in &procs {
            let parent = by_pid.get(&p.ppid);
            let parent_desc = match parent {
                Some(pp) => format!("PID {} {} {}", p.ppid, pp.name, pp.cmd),
                None => format!("PID {}（已結束）", p.ppid),
            };
            if !p.path.is_empty() && Self::under_install(&p.path) {
                self.add("D1", Severity::High, Scope::Current, "有程式從木馬資料夾執行", format!("PID {} {}，父程序 {parent_desc}", p.pid, p.path));
                self.res.targets.pids.insert(p.pid, ProcTarget { name: p.name.clone(), desc: format!("{} {}", p.name, p.path) });
            }
            if eq_ci(&p.name, "svchost.exe") {
                let ok_path = eq_ci(&p.path, &svchost64) || eq_ci(&p.path, &svchost32);
                if !p.path.is_empty() && !ok_path {
                    self.add("D2", Severity::High, Scope::Current, "svchost.exe 不在系統資料夾", format!("PID {} {} {}", p.pid, p.path, p.cmd));
                    self.res.targets.pids.insert(p.pid, ProcTarget { name: p.name.clone(), desc: format!("svchost {}", p.path) });
                } else if services_pid.is_some_and(|s| s != p.ppid) {
                    let hosting = svc_hosts.contains(&p.pid);
                    let mut host_note = "";
                    if parent.is_some() && svc_hosts.contains(&p.ppid) {
                        // 父程序是承載系統服務的 svchost：木馬程式碼注入在這裡，結束外殼後會再開一個
                        self.res.targets.hosts.insert(p.ppid, parent_desc.clone());
                        host_note = "。父程序是被注入的系統服務，結束這個外殼後會再開一個，必須重新開機才能清掉";
                    }
                    self.add(
                        "D3",
                        Severity::High,
                        Scope::Current,
                        "svchost.exe 的父程序不是 services.exe（木馬用排程服務開出的外殼）",
                        format!(
                            "PID {} session {}，命令列 {}，父程序 {parent_desc}，{}{host_note}",
                            p.pid,
                            p.session,
                            p.cmd,
                            if hosting { "有承載服務" } else { "沒有承載任何服務" }
                        ),
                    );
                    if !hosting {
                        self.res.targets.pids.insert(p.pid, ProcTarget { name: p.name.clone(), desc: format!("svchost {}", p.cmd) });
                    }
                } else if !svc_hosts.contains(&p.pid) && !re_s.is_match(&p.cmd) && p.session != 0 {
                    self.add(
                        "D4",
                        Severity::Medium,
                        Scope::Current,
                        "svchost.exe 在使用者 session 執行、沒有承載任何服務",
                        format!("PID {} session {} {}", p.pid, p.session, p.cmd),
                    );
                }
            }
        }
        if self.ctx.is_admin {
            let total = procs.len();
            for (i, p) in procs.iter().enumerate() {
                if i % 10 == 0 {
                    (self.sink)(Msg::Progress(3, format!("檢查載入的模組 {}/{total}", i + 1)));
                }
                if p.pid == 0 || p.pid == 4 {
                    continue;
                }
                for m in sys::modules(p.pid) {
                    if eq_ci(&m.name, "Rainmeter.dll") && !self.under_rainmeter(&m.path) {
                        self.add(
                            "D5",
                            Severity::High,
                            Scope::Current,
                            "程序載入了 Rainmeter 安裝目錄以外的 Rainmeter.dll",
                            format!("PID {} {} 載入 {}", p.pid, p.path, m.path),
                        );
                        let short = p.name.strip_suffix(".exe").unwrap_or(&p.name).to_string();
                        self.res.targets.pids.insert(p.pid, ProcTarget { name: p.name.clone(), desc: format!("{short} {}", p.path) });
                    }
                }
            }
        }
        (self.sink)(Msg::Progress(3, format!("共 {} 個程序", procs.len())));
        self.end(3, false);
    }

    // ------------------------------------------------ E. Defender 設定
    fn step_e(&mut self) {
        self.begin(4);
        match sys::mp_preference() {
            Ok(pref) => {
                let drive_root = Regex::new(r"^(?i)[A-Z]:$").unwrap();
                let c = self.ctx;
                for e in &pref.exclusions {
                    let norm = e.trim_end_matches('\\');
                    if eq_ci(norm, r"C:\ProgramData") || eq_ci(norm, &c.program_data) {
                        self.add("E1", Severity::High, Scope::Current, r"Defender 排除了整個 C:\ProgramData（木馬的做法）", format!("ExclusionPath = {e}"));
                        self.res.targets.defender.exclusions.push(e.clone());
                    } else if drive_root.is_match(norm)
                        || eq_ci(norm, &format!(r"{}\Users", c.system_drive))
                        || eq_ci(norm, &c.system_root)
                        || eq_ci(norm, &format!(r"{}\Temp", c.system_root))
                        || eq_ci(norm, &format!(r"{}\Users\Public", c.system_drive))
                        || contains_ci(norm, r"\AppData")
                    {
                        self.add("E2", Severity::Medium, Scope::Current, "Defender 排除了範圍很大的資料夾", format!("ExclusionPath = {e}"));
                    }
                }
                let allowed: Vec<(&str, i64)> = pref.actions.iter().filter(|(_, v)| *v == 6 || *v == 9).cloned().collect();
                if !allowed.is_empty() {
                    let sev = if allowed.len() >= 4 { Severity::High } else { Severity::Medium };
                    let detail = allowed.iter().map(|(n, v)| format!("{n}ThreatDefaultAction={v}")).collect::<Vec<_>>().join("，");
                    self.add("E3", sev, Scope::Current, "Defender 的威脅預設動作被改成「允許」或「不處理」", detail);
                    self.res.targets.defender.actions = allowed.iter().map(|(n, _)| n.to_string()).collect();
                }
                if pref.ui_lockdown {
                    self.add("E4", Severity::Medium, Scope::Current, "Defender 介面被鎖住（UILockdown）", "UILockdown = True");
                    self.res.targets.defender.ui_lockdown = true;
                }
                for (n, on) in &pref.disables {
                    if *on {
                        self.add("E5", Severity::Medium, Scope::Current, format!("Defender 的 {n} 已開啟（防護被關閉）"), format!("{n} = True"));
                    }
                }
            }
            Err(e) => self.note(format!("無法讀取 Defender 設定（未安裝、已被其他防毒取代或權限不足）：{e}")),
        }
        if let Ok(st) = sys::mp_status() {
            self.note(format!("Defender 即時防護 {}，病毒碼 {}（{}），竄改防護 {}", st.rtp, st.sig_version, st.sig_updated, st.tamper));
            let re = Regex::new(r"(?i)Microsoft OneDrive\\setup|Rainmeter|稽查名單|違規違紀|稅務審查通告").unwrap();
            for d in sys::mp_threats() {
                let res = d.resources.join(" ");
                if re.is_match(&res) {
                    self.add("E6", Severity::Info, Scope::History, "Defender 曾偵測到相關檔案", format!("{} ThreatID {}：{res}", d.time, d.threat_id));
                }
            }
        }
        self.end(4, false);
    }

    fn events(&mut self, channel: &str, ids: &[u32], max: usize) -> Vec<Event> {
        let cond = ids.iter().map(|i| format!("EventID={i}")).collect::<Vec<_>>().join(" or ");
        let xpath = format!("*[System[({cond})]]");
        (self.sink)(Msg::Progress(5, format!("讀取 {channel}")));
        match sys::query_events(channel, &xpath, max) {
            Ok(v) => v,
            Err(e) => {
                self.note(format!("讀取記錄 {channel} 失敗或不存在：{}", e.message()));
                Vec::new()
            }
        }
    }

    // ------------------------------------------------ F. 事件記錄（歷史）
    fn step_f(&mut self) {
        self.begin(5);
        let inst_prefix = format!("{INSTALL_DIR}\\");
        for e in self.events("Security", &[4698, 4699, 4702], 0) {
            let tn = e.get("TaskName").to_string();
            let content = format!("{}{}", e.get("TaskContent"), e.get("TaskContentNew"));
            if self.re_task.is_match(&tn) || contains_ci(&content, INSTALL_DIR) {
                let what = match e.id {
                    4698 => "建立",
                    4699 => "刪除",
                    _ => "修改",
                };
                self.add(
                    "F1",
                    Severity::High,
                    Scope::History,
                    format!("Security 記錄：木馬排程工作被{what}（事件 {}）", e.id),
                    format!("{} {tn}，帳號 {}\\{}", e.time, e.get("SubjectDomainName"), e.get("SubjectUserName")),
                );
            }
        }
        for e in self.events("Microsoft-Windows-TaskScheduler/Operational", &[106, 129, 141, 200], 0) {
            if self.re_task.is_match(e.get("TaskName")) {
                let what = match e.id {
                    106 => "註冊",
                    129 => "啟動程序",
                    141 => "刪除",
                    _ => "執行",
                };
                self.add(
                    "F2",
                    Severity::High,
                    Scope::History,
                    format!("TaskScheduler 記錄：木馬排程工作{what}（事件 {}）", e.id),
                    format!("{} {} {}{}", e.time, e.get("TaskName"), e.get("Path"), e.get("ActionName")),
                );
            }
        }
        let re_prefix = Regex::new(r"(?i)^HKLM\\SOFTWARE\\Microsoft\\Windows Defender\\").unwrap();
        let mut tamper: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for e in self.events("Microsoft-Windows-Windows Defender/Operational", &[5007], 0) {
            let nv = e.get("New Value");
            if is_tamper_value(nv) {
                tamper.entry(e.minute.clone()).or_default().push(re_prefix.replace(nv, "").into_owned());
            }
        }
        for (when, mut list) in tamper {
            list.sort();
            self.add(
                "F3",
                Severity::High,
                Scope::History,
                format!("Defender 記錄：設定曾被改成木馬的樣子（事件 5007，{} 筆）", list.len()),
                format!("{when} {}", list.join("；")),
            );
        }
        let sysmon = "Microsoft-Windows-Sysmon/Operational";
        let names = C2_DOMAINS.iter().map(|d| format!("Data[@Name='QueryName']='{d}'")).collect::<Vec<_>>().join(" or ");
        let q22 = format!("*[System[EventID=22] and EventData[{names}]]");
        (self.sink)(Msg::Progress(5, format!("讀取 {sysmon}")));
        match sys::query_events(sysmon, &q22, 0) {
            Err(EvtError::NotFound(_)) => self.note("沒有安裝 Sysmon，略過 Sysmon 記錄"),
            r => {
                for e in r.unwrap_or_default() {
                    self.add(
                        "F4",
                        Severity::High,
                        Scope::History,
                        format!("Sysmon：查詢過 C2 網域 {}", e.get("QueryName")),
                        format!("{} {}（PID {}）", e.time, e.get("Image"), e.get("ProcessId")),
                    );
                }
                let taskmgr = self.sys32("Taskmgr.exe");
                let svchost = self.sys32("svchost.exe");
                for e in self.events(sysmon, &[1, 8, 11], 100_000) {
                    let img = e.get("Image");
                    let src = e.get("SourceImage");
                    let tf = e.get("TargetFilename");
                    let pimg = e.get("ParentImage");
                    if e.id == 1 && (starts_ci(img, &inst_prefix) || (eq_ci(pimg, &taskmgr) && !self.under_sysroot(img))) {
                        self.add(
                            "F5",
                            Severity::High,
                            Scope::History,
                            "Sysmon：可疑程序啟動（從木馬資料夾，或由 taskmgr 開出的非系統程式）",
                            format!("{} {img} ← {pimg}", e.time),
                        );
                    } else if e.id == 8
                        && (starts_ci(src, &inst_prefix) || (!self.under_sysroot(src) && eq_ci(e.get("TargetImage"), &svchost)))
                    {
                        self.add(
                            "F6",
                            Severity::High,
                            Scope::History,
                            "Sysmon：遠端執行緒注入 svchost（CreateRemoteThread）",
                            format!("{} {src} → {}（PID {}）", e.time, e.get("TargetImage"), e.get("TargetProcessId")),
                        );
                    } else if e.id == 11 && starts_ci(tf, &inst_prefix) && !ends_ci(tf, r"\refcount.ini") {
                        self.add("F7", Severity::High, Scope::History, "Sysmon：木馬資料夾內曾建立檔案", format!("{} {tf} ← {img}", e.time));
                    }
                }
            }
        }
        let taskmgr = self.sys32("Taskmgr.exe");
        for e in self.events("Security", &[4688], 50_000) {
            let np = e.get("NewProcessName");
            let pp = e.get("ParentProcessName");
            if starts_ci(np, &inst_prefix) || (eq_ci(pp, &taskmgr) && !self.under_sysroot(np)) {
                self.add("F8", Severity::High, Scope::History, "Security 記錄：可疑程序啟動（事件 4688）", format!("{} {np} ← {pp}", e.time));
            }
        }
        self.end(5, false);
    }

    // ------------------------------------------------ G. 網路
    fn step_g(&mut self) {
        self.begin(6);
        match sys::dns_cache() {
            Ok(list) => {
                for (c, d) in list.iter().filter_map(|c| c2_match(&c.entry).map(|d| (c, d))) {
                    self.add(
                        "G1",
                        Severity::High,
                        Scope::Current,
                        format!("DNS 快取裡有 C2 網域 {d}（最近查詢過）"),
                        format!("{} → {}（狀態 {}）", c.entry, c.data, c.status),
                    );
                }
            }
            Err(e) => self.note(format!("無法讀取 DNS 快取：{e}")),
        }
        for e in self.events("Microsoft-Windows-DNS-Client/Operational", &[3006, 3008, 3020], 100_000) {
            if let Some(d) = c2_match(e.get("QueryName")) {
                if !self.res.findings.iter().any(|f| f.id == "G2" && f.title.ends_with(d)) {
                    self.add("G2", Severity::High, Scope::History, format!("DNS Client 記錄：查詢過 {d}"), format!("{} 事件 {}（{}）", e.time, e.id, e.get("QueryName")));
                }
            }
        }
        if let Ok(conns) = sys::tcp_by_remote_port(C2_PORT) {
            for c in conns {
                let owner = self.procs.iter().find(|p| p.pid == c.pid).map(|p| p.name.clone()).unwrap_or_default();
                let sev = if eq_ci(&owner, "svchost.exe") || self.res.targets.pids.contains_key(&c.pid) {
                    Severity::High
                } else {
                    Severity::Info
                };
                self.add(
                    "G3",
                    sev,
                    Scope::Current,
                    "TCP 8443 連線（木馬的 C2 埠）",
                    format!("{}:{} → {}:{} {}，PID {} {owner}", c.local, c.lport, c.remote, c.rport, c.state, c.pid),
                );
            }
        }
        let hosts = format!(r"{}\System32\drivers\etc\hosts", self.ctx.system_root);
        if let Ok(bytes) = std::fs::read(&hosts) {
            let text = String::from_utf8_lossy(&bytes).into_owned();
            for line in text.lines() {
                if let Some(d) = C2_DOMAINS.iter().find(|d| contains_ci(line, d)) {
                    self.add("G4", Severity::Info, Scope::Current, format!("hosts 檔案裡有 {d}"), line.to_string());
                }
            }
        }
        self.end(6, false);
    }

    // ------------------------------------------------ H. Telegram（木馬會偷工作階段）
    fn step_h(&mut self) {
        self.begin(7);
        let users = format!(r"{}\Users", self.ctx.system_drive);
        if let Ok(rd) = std::fs::read_dir(&users) {
            let mut found = Vec::new();
            for e in rd.flatten() {
                if !e.metadata().map(|m| m.is_dir()).unwrap_or(false) {
                    continue;
                }
                let name = e.file_name().to_string_lossy().into_owned();
                let td = join(&join(&users, &name), r"AppData\Roaming\Telegram Desktop\tdata");
                if Path::new(&td).exists() {
                    found.push((name, td));
                }
            }
            for (name, td) in found {
                self.note(format!("使用者 {name} 裝有 Telegram Desktop（{td}）。若確認感染，工作階段可能已被竊取"));
                self.res.has_telegram = true;
            }
        }
        let s = if self.res.has_telegram { "有 Telegram" } else { "無" };
        (self.sink)(Msg::StepDone(7, s.to_string()));
    }
}

/// Defender 事件 5007 的新值是否是木馬做的設定變更（F3）：
/// - 排除整個 C:\ProgramData（子資料夾不算，例如 ERP 軟體加的 C:\ProgramData\ErpVendor\ 是正常的）；
/// - 威脅預設動作改成 6（允許）或 9（不處理）；
/// - 鎖住 Defender 介面。
pub(crate) fn is_tamper_value(nv: &str) -> bool {
    static RE: LazyLock<[Regex; 3]> = LazyLock::new(|| {
        [
            Regex::new(r"(?i)Exclusions\\Paths\\C:\\ProgramData\\?\s*=").unwrap(),
            Regex::new(r"(?i)ThreatSeverityDefaultAction\\\d+ = 0x(6|9)\b").unwrap(),
            Regex::new(r"(?i)UILockdown = 0x1\b").unwrap(),
        ]
    });
    RE.iter().any(|re| re.is_match(nv))
}

#[cfg(test)]
mod tests {
    use super::*;

    const P: &str = r"HKLM\SOFTWARE\Microsoft\Windows Defender\";

    #[test]
    fn tamper_values() {
        // 木馬的變更（實驗室 run1 的 5007 事件）
        assert!(is_tamper_value(&format!(r"{P}Exclusions\Paths\C:\ProgramData = 0x0")));
        assert!(is_tamper_value(&format!(r"{P}Exclusions\Paths\C:\ProgramData\ = 0x0")));
        assert!(is_tamper_value(&format!(r"{P}Threats\ThreatSeverityDefaultAction\5 = 0x6")));
        assert!(is_tamper_value(&format!(r"{P}Threats\ThreatSeverityDefaultAction\1 = 0x9")));
        assert!(is_tamper_value(&format!(r"{P}UX Configuration\UILockdown = 0x1")));
        // 實際電腦上的誤報：ERP 軟體加的子資料夾排除
        assert!(!is_tamper_value(&format!(r"{P}Exclusions\Paths\C:\ProgramData\ErpVendor\ = 0x0")));
        assert!(!is_tamper_value(&format!(r"{P}Exclusions\Paths\C:\ProgramDataBackup = 0x0")));
        assert!(!is_tamper_value(&format!(r"{P}Threats\ThreatSeverityDefaultAction\5 = 0x2")));
        assert!(!is_tamper_value(&format!(r"{P}UX Configuration\UILockdown = 0x0")));
    }

    #[test]
    fn lure_names() {
        assert!(is_lure_name("2026年第四期違規違紀人員稽查名單公示，請在電腦端查閱.zip", ".zip"));
        assert!(is_lure_name("2026年第二期違規違紀人員名單.rar", ".rar"));
        assert!(is_lure_name("稽查名單.img", ".img"));
        assert!(!is_lure_name("2026年第二期違規違紀人員名單.docx", ".docx"));
        assert!(!is_lure_name("會議紀錄.zip", ".zip"));
        assert!(is_lure_name("稅務審查通告.zip", ".zip"));
        assert!(!is_lure_name("2025稅務審查資料.zip", ".zip"));
    }

    #[test]
    fn c2_domains() {
        use crate::ioc::c2_match;
        assert_eq!(c2_match("laoshu168.shop"), Some("laoshu168.shop"));
        assert_eq!(c2_match("PakihjaknmcBAG.cn."), Some("pakihjaknmcbag.cn"));
        assert_eq!(c2_match("www.pakihjaknmcbag.cn"), Some("pakihjaknmcbag.cn"));
        assert_eq!(c2_match("xlaoshu168.shop"), None);
        assert_eq!(c2_match("laoshu168.shop.example.com"), None);
        assert_eq!(c2_match(""), None);
    }
}
