//! 視窗介面（Slint）：狀態、按鈕動作與背景工作訊息。版面在 ui/*.slint。
//! 檢查與清除在背景執行緒跑（engine::spawn），訊息經 channel 回到介面執行緒，每 100 ms 取一次。

pub mod snapshot;

use crate::engine::monitor::{Monitor, POLL_SECS};
use crate::engine::{self, Ctx, JobSpec};
use crate::ioc::{C2_PORT, INSTALL_DIR, STEPS, TASK_NAME, TOOL_VERSION, c2_list, known_by_sha};
use crate::model::*;
use crate::report;
use crate::sys;
use crate::util::{hms, thousands};
use slint::{ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::time::{Duration, Instant};

slint::include_modules!();

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StepState {
    Pending,
    Running,
    Done,
    Skipped,
}

#[derive(Clone, Debug)]
struct StepView {
    state: StepState,
    info: String,
    found: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Running {
    No,
    Check,
    Clean,
}

// 執行過程的種類（對應 app.slint 的 LogRow.kind）
const LOG_STEP: i32 = 0;
const LOG_NOTE: i32 = 1;
const LOG_INFO: i32 = 2;
const LOG_REMED: i32 = 3;
const LOG_ERROR: i32 = 4;

/// 介面的全部狀態。只在介面執行緒使用；模型（VecModel）直接接到視窗上，逐筆更新。
pub struct State {
    ctx: Ctx,
    base_out: Option<PathBuf>,
    no_file_scan: bool,
    demo: Option<Vec<Finding>>,
    steps: Vec<StepView>,
    progress: String,
    findings: Vec<Finding>,
    scanned: Option<u64>,
    /// 上次檢查的清除對象與報告資料夾（清除後清空，需重新檢查）
    checked: Option<(Targets, PathBuf)>,
    last: Option<Outcome>,
    session_dir: Option<PathBuf>,
    running: Running,
    started: Option<Instant>,
    elapsed: Option<Duration>,
    info_line: String,
    last_remed: String,
    /// 清除工作已進入複查（收到 DetectStart）
    rechecking: bool,
    /// 這次清除前有沒有偵測到被注入的系統服務（D3）：有才需要為了記憶體殘留而重新開機
    clean_injected: bool,
    tx: Sender<Msg>,
    rx: Receiver<Msg>,
    m_steps: Rc<VecModel<StepRow>>,
    m_findings: Rc<VecModel<FindingRow>>,
    m_remed: Rc<VecModel<LogRow>>,
    m_log: Rc<VecModel<LogRow>>,
    m_advice: Rc<VecModel<Block>>,
    /// 要跳出的訊息（標題、內文），sync 時交給視窗
    pending_message: Option<(String, String)>,
    // 監看模式
    monitor: Option<Monitor>,
    /// 監看中（快照模式沒有真的背景執行緒，也用這個旗標）
    mon_active: bool,
    mon_started: Option<Instant>,
    mon_stopped: Option<Duration>,
    mon_rounds: u64,
    mon_alarms: usize,
    mon_warns: usize,
    mon_log: Option<PathBuf>,
    /// 這次取訊息新收到的警報，sync 時跳出對話框、閃爍工作列、切到監看分頁
    mon_new_alarms: Vec<String>,
    /// 警報對話框目前列出的警報（對話框還開著時，新的警報接在後面，不蓋掉還沒看的）
    mon_popup: Vec<String>,
    m_mon: Rc<VecModel<LogRow>>,
}

fn ss(s: impl AsRef<str>) -> SharedString {
    SharedString::from(s.as_ref())
}

fn block(kind: i32, num: &str, text: impl AsRef<str>) -> Block {
    Block { kind, num: ss(num), text: ss(text) }
}

/// 詳細說明裡若有已知木馬相關檔案的 SHA-256，回傳它的角色。
fn known_role(detail: &str) -> &'static str {
    detail
        .split(|c: char| !c.is_ascii_hexdigit())
        .filter(|t| t.len() == 64)
        .find_map(known_by_sha)
        .map(|k| k.role)
        .unwrap_or("")
}

fn finding_row(f: &Finding) -> FindingRow {
    FindingRow {
        sev: match f.severity {
            Severity::High => 0,
            Severity::Medium => 1,
            Severity::Info => 2,
        },
        sev_text: ss(f.severity.zh()),
        current: f.scope == Scope::Current,
        scope_text: ss(f.scope.zh()),
        id: ss(&f.id),
        title: ss(&f.title),
        detail: ss(&f.detail),
        known: ss(known_role(&f.detail)),
    }
}

fn remed_kind(t: &str) -> i32 {
    if t.contains("失敗") || t.contains("仍不對") || t.contains("仍在") {
        2
    } else if t.contains("注入") || t.contains("重新開機") || t.contains("隔離檔案已壓縮") {
        1
    } else {
        0
    }
}

fn mmss(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}", s / 60, s % 60)
}

fn hhmmss(d: Duration) -> String {
    let s = d.as_secs();
    format!("{:02}:{:02}:{:02}", s / 3600, s / 60 % 60, s % 60)
}

impl State {
    pub fn new(ctx: Ctx, base_out: Option<PathBuf>, no_file_scan: bool, demo: Option<Vec<Finding>>) -> Self {
        let (tx, rx) = channel();
        let s = State {
            ctx,
            base_out,
            no_file_scan,
            demo,
            steps: Self::fresh_steps(),
            progress: String::new(),
            findings: Vec::new(),
            scanned: None,
            checked: None,
            last: None,
            session_dir: None,
            running: Running::No,
            started: None,
            elapsed: None,
            info_line: String::new(),
            last_remed: String::new(),
            rechecking: false,
            clean_injected: false,
            tx,
            rx,
            m_steps: Rc::new(VecModel::default()),
            m_findings: Rc::new(VecModel::default()),
            m_remed: Rc::new(VecModel::default()),
            m_log: Rc::new(VecModel::default()),
            m_advice: Rc::new(VecModel::default()),
            pending_message: None,
            monitor: None,
            mon_active: false,
            mon_started: None,
            mon_stopped: None,
            mon_rounds: 0,
            mon_alarms: 0,
            mon_warns: 0,
            mon_log: None,
            mon_new_alarms: Vec::new(),
            mon_popup: Vec::new(),
            m_mon: Rc::new(VecModel::default()),
        };
        s.m_steps.set_vec((0..STEPS.len()).map(|i| s.step_row(i)).collect::<Vec<_>>());
        s
    }

    fn fresh_steps() -> Vec<StepView> {
        STEPS.iter().map(|_| StepView { state: StepState::Pending, info: String::new(), found: 0 }).collect()
    }

    fn sink(&self) -> Sink {
        let tx = self.tx.clone();
        Arc::new(move |m| {
            let _ = tx.send(m);
        })
    }

    fn push_log(&self, kind: i32, text: impl Into<String>) {
        self.m_log.push(LogRow { kind, time: ss(hms()), text: ss(text.into()) });
    }

    // ------------------------------------------------ 可用的動作
    fn can_check(&self) -> bool {
        self.running == Running::No
    }
    fn can_clean(&self) -> bool {
        self.running == Running::No
            && (self.ctx.is_admin || self.demo.is_some())
            && self.checked.as_ref().is_some_and(|(t, _)| t.actionable() > 0)
    }
    fn can_reboot(&self) -> bool {
        self.running == Running::No && self.last.as_ref().is_some_and(|o| o.kind == JobKind::Clean || o.verdict.mem_only)
    }
    /// 記憶體裡還有（或清除前有）被注入的木馬，必須重新開機
    fn needs_reboot(&self) -> bool {
        self.running == Running::No
            && self.last.as_ref().is_some_and(|o| o.verdict.mem_only || (o.kind == JobKind::Clean && self.clean_injected))
    }
    fn can_open(&self) -> bool {
        self.session_dir.as_ref().is_some_and(|d| d.exists())
    }

    fn can_monitor(&self) -> bool {
        !self.mon_active
    }
    /// 橫幅上的「開始監看／停止監看」：監看中，或檢查完且沒有更優先的清除、重新開機時才顯示（其他時候在「監看」分頁）
    fn show_monitor_button(&self) -> bool {
        self.mon_active || (self.running == Running::No && self.last.is_some() && !self.can_clean() && !self.needs_reboot())
    }

    /// 結束代碼；監看發現木馬活動時至少是 2（確認感染）。
    pub fn exit_code(&self) -> i32 {
        let code = self.last.as_ref().map(|o| if o.error.is_some() { 3 } else { o.verdict.code }).unwrap_or(0);
        if self.mon_alarms > 0 && code < 2 { 2 } else { code }
    }

    pub fn cleaning(&self) -> bool {
        self.running == Running::Clean
    }

    // ------------------------------------------------ 工作
    fn reset_steps(&mut self) {
        self.steps = Self::fresh_steps();
        self.progress.clear();
        for i in 0..STEPS.len() {
            self.m_steps.set_row_data(i, self.step_row(i));
        }
    }

    pub fn start_check(&mut self) {
        if let Some(spec) = self.prepare_check() {
            let out = spec.out_dir.clone();
            engine::spawn(self.sink(), JobKind::Check, &out, move |s| engine::run_check(&spec, s));
        }
    }

    /// 重設畫面並回傳檢查工作（快照模式自己同步執行，不開背景執行緒）。
    fn prepare_check(&mut self) -> Option<JobSpec> {
        if !self.can_check() {
            return None;
        }
        let out = self.base_out.clone().unwrap_or_else(|| self.ctx.default_out_dir());
        self.session_dir = Some(out.clone());
        self.findings.clear();
        self.m_findings.set_vec(Vec::new());
        self.m_remed.set_vec(Vec::new());
        self.m_advice.set_vec(Vec::new());
        self.scanned = None;
        self.checked = None;
        self.last = None;
        self.running = Running::Check;
        self.started = Some(Instant::now());
        self.elapsed = None;
        self.info_line.clear();
        self.last_remed.clear();
        self.reset_steps();
        self.push_log(LOG_INFO, format!("開始檢查，報告資料夾 {}", out.display()));
        Some(JobSpec { ctx: self.ctx.clone(), out_dir: out, no_file_scan: self.no_file_scan, demo: self.demo.clone() })
    }

    /// 清除前的確認內容：(要做的動作, 注意事項, 報告資料夾說明)
    fn clean_plan(&self) -> (Vec<String>, String, String) {
        let Some((t, out)) = &self.checked else { return (Vec::new(), String::new(), String::new()) };
        let mut items = Vec::new();
        if !t.pids.is_empty() {
            items.push(format!("結束木馬程序 {} 個", t.pids.len()));
        }
        if !t.tasks.is_empty() {
            items.push(format!("刪除排程工作 {} 個", t.tasks.len()));
        }
        if !t.files.is_empty() {
            items.push(format!("隔離並刪除檔案 {} 個（壓縮成 quarantine.zip）", t.files.len()));
        }
        if t.defender.count() > 0 {
            items.push(format!("還原 Defender 設定 {} 項", t.defender.count()));
        }
        let warn = if t.hosts.is_empty() {
            "這次沒有偵測到被注入的系統服務，清除後不必急著重新開機；之後重新開機時，開機後再檢查一次。".to_string()
        } else {
            let hosts = t.hosts.keys().map(|p| p.to_string()).collect::<Vec<_>>().join("、");
            format!("被注入的系統服務（PID {hosts}）不能直接結束，清除後必須重新開機。")
        };
        (items, warn, format!("清除紀錄與隔離檔會存到 {}", out.display()))
    }

    pub fn start_clean(&mut self) {
        if let Some((spec, targets)) = self.prepare_clean() {
            let out = spec.out_dir.clone();
            engine::spawn(self.sink(), JobKind::Clean, &out, move |s| engine::run_clean(&spec, &targets, s, &mut |_| true));
        }
    }

    fn prepare_clean(&mut self) -> Option<(JobSpec, Targets)> {
        if !self.can_clean() {
            return None;
        }
        let (targets, out) = self.checked.clone()?;
        self.clean_injected = !targets.hosts.is_empty();
        self.running = Running::Clean;
        self.started = Some(Instant::now());
        self.elapsed = None;
        self.m_remed.set_vec(Vec::new());
        self.last_remed.clear();
        self.info_line.clear();
        self.rechecking = false;
        self.push_log(LOG_INFO, "開始清除");
        Some((JobSpec { ctx: self.ctx.clone(), out_dir: out, no_file_scan: self.no_file_scan, demo: self.demo.clone() }, targets))
    }

    // ------------------------------------------------ 監看
    /// 監看紀錄檔：放在這次的報告資料夾（還沒檢查過就開一個新的）。
    fn monitor_log_path(&mut self) -> PathBuf {
        let dir = match &self.session_dir {
            Some(d) => d.clone(),
            None => {
                let d = self.base_out.clone().unwrap_or_else(|| self.ctx.default_out_dir());
                self.session_dir = Some(d.clone());
                d
            }
        };
        dir.join(format!("monitor-{}.log", crate::util::stamp()))
    }

    /// 開始監看前重設畫面狀態，回傳紀錄檔路徑。
    fn prepare_monitor(&mut self) -> Option<PathBuf> {
        if !self.can_monitor() {
            return None;
        }
        let log = self.monitor_log_path();
        self.mon_active = true;
        self.mon_started = Some(Instant::now());
        self.mon_stopped = None;
        self.mon_rounds = 0;
        self.mon_alarms = 0;
        self.mon_warns = 0;
        self.mon_new_alarms.clear();
        self.mon_log = Some(log.clone());
        self.m_mon.set_vec(Vec::new());
        Some(log)
    }

    pub fn toggle_monitor(&mut self) {
        if self.mon_active {
            if let Some(m) = &self.monitor {
                m.stop();
                self.push_log(LOG_INFO, "停止監看中…");
            } else {
                self.on_msg(Msg::MonStopped);
            }
        } else if let Some(log) = self.prepare_monitor() {
            self.push_log(LOG_INFO, format!("開始監看，紀錄檔 {}", log.display()));
            self.monitor = Some(Monitor::start(self.ctx.clone(), log, self.sink()));
        }
    }

    /// 關閉視窗時：停止監看並等紀錄檔寫完。
    pub fn shutdown(&mut self) {
        if let Some(mut m) = self.monitor.take() {
            m.stop_and_wait(Duration::from_secs(3));
        }
    }

    /// 回傳 true = 已要求重新開機
    pub fn reboot(&mut self) -> bool {
        if self.demo.is_some() {
            self.pending_message = Some(("示範模式".into(), "示範模式不會重新開機。".into()));
            return false;
        }
        match sys::reboot("nezumitori：清除完成，重新開機以清掉記憶體中的木馬", 10) {
            Ok(()) => {
                self.push_log(LOG_INFO, "已要求 10 秒後重新開機");
                true
            }
            Err(e) => {
                self.pending_message = Some(("無法重新開機".into(), format!("{e}\n請手動重新開機。")));
                false
            }
        }
    }

    // ------------------------------------------------ 背景訊息
    pub fn drain(&mut self) -> bool {
        let mut any = false;
        while let Ok(m) = self.rx.try_recv() {
            self.on_msg(m);
            any = true;
        }
        any
    }

    fn on_msg(&mut self, m: Msg) {
        match m {
            Msg::DetectStart => {
                self.rechecking = self.running == Running::Clean;
                self.reset_steps();
                self.findings.clear();
                self.m_findings.set_vec(Vec::new());
            }
            Msg::Step(i) => {
                self.steps[i].state = StepState::Running;
                self.progress.clear();
                self.m_steps.set_row_data(i, self.step_row(i));
                self.push_log(LOG_STEP, format!("檢查：{}", STEPS[i]));
            }
            Msg::StepDone(i, s) => {
                self.steps[i].state = if s == "略過" { StepState::Skipped } else { StepState::Done };
                self.steps[i].info = s;
                self.m_steps.set_row_data(i, self.step_row(i));
            }
            Msg::Progress(i, s) => {
                if i == crate::ioc::STEP_FILES {
                    // 「已掃描 12,300 個檔案：…」
                    if let Some(n) = s.strip_prefix("已掃描 ").and_then(|r| r.split(' ').next()) {
                        if let Ok(v) = n.replace(',', "").parse() {
                            self.scanned = Some(v);
                        }
                    }
                }
                self.progress = s;
            }
            Msg::Finding(f) => {
                let i = f.step();
                self.steps[i].found += 1;
                self.m_steps.set_row_data(i, self.step_row(i));
                self.m_findings.push(finding_row(&f));
                self.findings.push(f);
            }
            Msg::Note(n) => self.push_log(LOG_NOTE, n),
            Msg::Remed(t) => {
                self.m_remed.push(LogRow { kind: remed_kind(&t), time: ss(hms()), text: ss(&t) });
                self.push_log(LOG_REMED, t.clone());
                self.last_remed = t;
            }
            Msg::Info(t) => {
                self.push_log(LOG_INFO, t.clone());
                self.info_line = t;
            }
            Msg::Done(o) => self.on_done(*o),
            Msg::Mon(level, text) => {
                let kind = match level {
                    MonLevel::Ok => 0,
                    MonLevel::Warn => 1,
                    MonLevel::Alarm => 2,
                    MonLevel::Info => 3,
                };
                match level {
                    MonLevel::Alarm => {
                        self.mon_alarms += 1;
                        self.mon_new_alarms.push(text.clone());
                        self.push_log(LOG_ERROR, format!("監看警報：{text}"));
                    }
                    MonLevel::Warn => {
                        self.mon_warns += 1;
                        self.push_log(LOG_NOTE, format!("監看：{text}"));
                    }
                    _ => {}
                }
                self.m_mon.push(LogRow { kind, time: ss(hms()), text: ss(text) });
            }
            Msg::MonTick(n) => self.mon_rounds = n,
            Msg::MonStopped => {
                self.monitor = None;
                if self.mon_active {
                    self.mon_active = false;
                    self.mon_stopped = self.mon_started.map(|s| s.elapsed());
                    self.push_log(LOG_INFO, "已停止監看");
                }
            }
        }
    }

    fn on_done(&mut self, o: Outcome) {
        self.running = Running::No;
        self.elapsed = self.started.map(|s| s.elapsed());
        self.info_line.clear();
        self.progress.clear();
        let mut f = o.result.findings.clone();
        sort_findings(&mut f);
        self.m_findings.set_vec(f.iter().map(finding_row).collect::<Vec<_>>());
        self.findings = f;
        if o.result.scanned_files > 0 {
            self.scanned = Some(o.result.scanned_files);
        }
        for i in 0..STEPS.len() {
            self.m_steps.set_row_data(i, self.step_row(i));
        }
        if let Some(e) = &o.error {
            self.push_log(LOG_ERROR, e.clone());
            self.pending_message = Some(("發生錯誤".into(), e.clone()));
        }
        self.push_log(LOG_INFO, format!("判定：{}", o.verdict.text));
        match o.kind {
            JobKind::Check => self.checked = Some((o.result.targets.clone(), o.out_dir.clone())),
            JobKind::Clean => {
                self.checked = None;
                if self.clean_injected || o.verdict.mem_only {
                    self.m_remed.push(LogRow {
                        kind: 4,
                        time: ss(""),
                        text: ss("木馬曾注入 Windows 的排程服務，記憶體裡的殘留只有重新開機才會清掉。請按「重新開機」（重新開機前不要再輸入任何密碼），開機後再執行一次本工具檢查。"),
                    });
                } else {
                    self.m_remed.push(LogRow {
                        kind: 3,
                        time: ss(""),
                        text: ss("這次沒有偵測到被注入的系統服務，記憶體裡沒有木馬，不必急著重新開機。之後重新開機時，開機後再執行一次本工具檢查確認。"),
                    });
                }
                if let Some(p) = &o.report {
                    self.m_remed.push(LogRow { kind: 3, time: ss(hms()), text: ss(format!("清除後複查報告：{}", p.display())) });
                }
            }
        }
        self.m_advice.set_vec(self.advice_blocks(&o));
        self.last = Some(o);
    }

    fn advice_blocks(&self, o: &Outcome) -> Vec<Block> {
        let mut v = vec![block(3, "", format!("判定：{}", o.verdict.text)), block(0, "", "建議")];
        let adv = report::advice(&o.verdict, o.phase, &o.result);
        if o.verdict.code == 0 {
            v.push(block(6, "", &adv[0]));
        } else {
            for (i, a) in adv.iter().enumerate() {
                v.push(block(1, &format!("{}.", i + 1), a));
            }
        }
        if o.error.is_none() {
            v.push(block(0, "", "監看"));
            v.push(block(
                6,
                "",
                format!("按「開始監看」（或「監看」分頁）可以掛著，每 {POLL_SECS} 秒檢查有沒有查詢或連到木馬的 C2（{}），並開啟 Windows 的 DNS 查詢記錄。", c2_list()),
            ));
        }
        if !o.result.notes.is_empty() {
            v.push(block(0, "", "檢查備註"));
            for n in &o.result.notes {
                v.push(block(2, "", n));
            }
        }
        v.push(block(0, "", "報告檔案"));
        v.push(block(5, "", o.out_dir.display().to_string()));
        let ph = o.phase;
        v.push(block(6, "", format!("report-{ph}.txt（給人看）、findings-{ph}.csv／.json（給資訊人員彙整）")));
        if o.out_dir.join("quarantine.zip").exists() || o.kind == JobKind::Clean {
            v.push(block(4, "", "quarantine.zip 內含木馬與鍵盤側錄內容：只交給資安人員，不要開啟。"));
        }
        v
    }

    // ------------------------------------------------ 畫面內容
    fn step_row(&self, i: usize) -> StepRow {
        let st = &self.steps[i];
        let mut tone = Tone::Neutral;
        for f in self.findings.iter().filter(|f| f.step() == i) {
            match f.severity {
                Severity::High => {
                    tone = Tone::Danger;
                    break;
                }
                Severity::Medium => tone = Tone::Warn,
                Severity::Info => {}
            }
        }
        let (state, info) = match st.state {
            StepState::Pending => (0, String::new()),
            StepState::Running => (1, String::new()),
            StepState::Done if st.found > 0 => (3, format!("{} 項", st.found)),
            // 第 8 步（Telegram）的摘要是「無」／「有 Telegram」，畫面上改成比較清楚的說法
            StepState::Done if i == 7 => (2, if st.info.starts_with('有') { "已安裝".into() } else { "未安裝".into() }),
            StepState::Done => (2, st.info.clone()),
            StepState::Skipped => (4, "略過".to_string()),
        };
        StepRow { name: ss(STEPS[i]), state, info: ss(info), tone }
    }

    fn welcome() -> Vec<SharedString> {
        [
            format!("木馬資料夾 {INSTALL_DIR}\\ 與已知的木馬檔案雜湊、鍵盤側錄檔"),
            r"C:\Users、C:\ProgramData、光碟與隨身碟上的木馬檔案與釣魚附件".to_string(),
            format!("排程工作「{TASK_NAME}」（任何 \\Microsoft\\Windows\\ 子資料夾）"),
            "被注入的 svchost、載入 Rainmeter.dll 的程序".to_string(),
            r"Defender 排除 C:\ProgramData、威脅動作被改成「允許」、介面鎖定".to_string(),
            format!("事件記錄、DNS 快取、C2 連線（{}，埠 {C2_PORT}）", c2_list()),
        ]
        .iter()
        .map(ss)
        .collect()
    }

    fn about(&self) -> Vec<Block> {
        vec![
            block(3, "", format!("nezumitori {TOOL_VERSION}")),
            block(6, "", "檢查並清除「違規違紀人員稽查名單公示」「稅務審查通告」等釣魚附件植入的 server_rs 遠控木馬。檢查只會讀取資料；清除前會先列出要做的動作，經你確認才執行；監看會持續檢查電腦有沒有連到 C2。"),
            block(6, "", "nezumitori 取自日文的「鼠捕り」（捕鼠器）。遠控木馬的英文縮寫 RAT 剛好是老鼠，這個工具專門把它抓出來。"),
            block(6, "", "作者 whes1015。原始碼以 AGPL-3.0 公開，使用教學與研究報告在網站上："),
            block(5, "", "https://exptechtw.github.io/nezumitori/"),
            block(0, "", "報告"),
            block(5, "", format!(r"{}\nezumitori\<電腦>-<時間>\", self.ctx.system_drive)),
            block(6, "", "report-*.txt 給人看；findings-*.csv／.json 給資訊人員彙整。"),
            block(4, "", "quarantine.zip 內含木馬與鍵盤側錄內容，只交給資安人員，不要開啟。"),
            block(0, "", "鍵盤"),
            block(6, "", "C 檢查、R 清除、B 重新開機、M 開始／停止監看、O 開啟報告資料夾、1–5 切換分頁、↑↓ 選擇項目；對話框裡 Y 確認、N 或 Esc 取消。"),
            block(0, "", "命令列"),
            block(6, "", "--plain 純文字輸出、--remediate --yes 批次清除、--monitor 純文字監看、--help 列出全部選項。"),
        ]
    }

    fn hero(&self) -> (Tone, String, String) {
        if self.mon_alarms > 0 && self.running == Running::No {
            return (
                Tone::Danger,
                "監看發現木馬活動".into(),
                format!(
                    "監看到 {} 筆木馬活動（查詢或連到 C2、木馬檔案重新出現）。請立即拔網路線或關閉 Wi-Fi，不要再輸入任何密碼，按「重新檢查」並把報告交給資安人員。",
                    self.mon_alarms
                ),
            );
        }
        match self.running {
            Running::Check => {
                let step = self.steps.iter().position(|s| s.state == StepState::Running).map(|i| STEPS[i]).unwrap_or("準備中");
                (Tone::Busy, "檢查中".into(), format!("正在檢查：{step}。檢查只會讀取，不會修改任何東西。"))
            }
            Running::Clean => {
                let now = if !self.info_line.is_empty() { &self.info_line } else { &self.last_remed };
                let now = if now.is_empty() { "準備中" } else { now.as_str() };
                (Tone::Busy, "清除中".into(), format!("清除完成前請不要關閉視窗。目前：{now}"))
            }
            Running::No => match &self.last {
                None => (Tone::Neutral, "尚未檢查".into(), "按「開始檢查」，大約 1 到 3 分鐘。檢查只會讀取，不會修改任何東西。".into()),
                Some(o) => self.verdict_hero(o),
            },
        }
    }

    fn verdict_hero(&self, o: &Outcome) -> (Tone, String, String) {
        if let (Some(e), 3) = (&o.error, o.verdict.code) {
            return (Tone::Danger, "執行錯誤".into(), e.clone());
        }
        let any_high = o.result.findings.iter().any(|f| f.severity == Severity::High);
        let (t, title, sub): (Tone, &str, &str) = match (o.kind, o.verdict.code) {
            (_, 0) => (Tone::Ok, "未發現這個木馬", "沒有找到這個木馬的已知痕跡。這只代表沒有找到「這一隻」木馬，不代表電腦沒有其他問題。"),
            (_, 1) if any_high => (
                Tone::Warn,
                "曾經感染",
                "事件記錄有木馬活動，但目前沒有找到木馬檔案、排程工作或程序。請看「建議」分頁，並用另一台乾淨的裝置更改密碼。",
            ),
            (_, 1) => (Tone::Warn, "有可疑項目", "有需要人工確認的項目。請看「建議」分頁，並把報告交給資訊人員。"),
            (JobKind::Clean, _) if o.verdict.mem_only => (
                Tone::Danger,
                "記憶體中仍有木馬",
                "木馬檔案、排程工作與 Defender 設定已清除，但被注入的系統服務仍在執行。請按「重新開機」（重新開機前不要再輸入任何密碼），開機後再檢查一次。",
            ),
            (_, _) if o.verdict.mem_only => (
                Tone::Danger,
                "記憶體中仍有木馬",
                "沒有找到木馬檔案或排程工作，但被注入的系統服務仍在執行。請按「重新開機」（重新開機前不要再輸入任何密碼），開機後再檢查一次。",
            ),
            (JobKind::Clean, _) => (Tone::Danger, "清除後仍有木馬痕跡", "請重新開機後再檢查並清除一次；仍清不掉請交給資安人員處理。"),
            (JobKind::Check, _) if self.can_clean() => {
                (Tone::Danger, "確認感染", "這台電腦現在仍有木馬痕跡。請先拔網路線或關閉 Wi-Fi，再按「清除木馬」。")
            }
            (JobKind::Check, _) if !self.ctx.is_admin => (
                Tone::Danger,
                "確認感染",
                "這台電腦現在仍有木馬痕跡。清除需要系統管理員權限：請用「以系統管理員身分執行」重新開啟本工具。",
            ),
            (JobKind::Check, _) => (Tone::Danger, "確認感染", "這台電腦現在仍有木馬痕跡，但沒有可以自動清除的項目。請看「建議」分頁，把報告交給資安人員。"),
        };
        (t, title.into(), sub.into())
    }

    fn meta(&self) -> String {
        let who = format!(
            "{} · {}（{}）",
            self.ctx.computer,
            self.ctx.user,
            if self.ctx.is_admin { "系統管理員" } else { "非系統管理員：結果可能不完整" }
        );
        let status = match (self.running, &self.last) {
            (Running::No, None) => format!(r"報告會存到 {}\nezumitori\", self.ctx.system_drive),
            (Running::No, Some(o)) => {
                let secs = self.elapsed.map(|d| d.as_secs()).unwrap_or(0);
                match o.kind {
                    JobKind::Check => format!("檢查完成，用時 {secs} 秒"),
                    JobKind::Clean => format!("清除與複查完成，用時 {secs} 秒"),
                }
            }
            _ => format!("已用時 {}", mmss(self.started.map(|s| s.elapsed()).unwrap_or_default())),
        };
        match (self.mon_active, self.mon_started) {
            (true, Some(t)) => format!("{who} · {status} · 監看中 {}", hhmmss(t.elapsed())),
            _ => format!("{who} · {status}"),
        }
    }

    /// 監看分頁的標題與說明。
    fn monitor_view(&self) -> (String, String) {
        let log = self.mon_log.as_ref().map(|p| format!(" · 紀錄檔 {}", p.display())).unwrap_or_default();
        let found = match (self.mon_alarms, self.mon_warns) {
            (0, 0) => "沒有發現木馬活動".to_string(),
            (0, w) => format!("沒有警報，{w} 筆需要確認"),
            (a, 0) => format!("發現木馬活動（{a} 筆警報）"),
            (a, w) => format!("發現木馬活動（{a} 筆警報、{w} 筆需要確認）"),
        };
        match (self.mon_active, self.mon_started) {
            (true, Some(t)) => (
                format!("監看中 · {found}"),
                format!("已監看 {} · 第 {} 輪 · 每 {POLL_SECS} 秒檢查一次{log}", hhmmss(t.elapsed()), self.mon_rounds),
            ),
            (false, Some(_)) => (
                format!("已停止監看 · {found}"),
                format!("共監看 {} · {} 輪{log}", hhmmss(self.mon_stopped.unwrap_or_default()), self.mon_rounds),
            ),
            _ => ("尚未監看".into(), "按「開始監看」後，本工具會持續檢查這台電腦有沒有連到木馬的 C2；視窗開著才會監看。".into()),
        }
    }

    fn monitor_help() -> Vec<SharedString> {
        [
            format!("每 {POLL_SECS} 秒檢查 DNS 快取、DNS 查詢記錄與網路連線，看有沒有連到已知的 C2 網域（{}）或 {C2_PORT} 埠。", c2_list()),
            "每 30 秒檢查木馬資料夾與排程工作有沒有重新出現（例如又打開了釣魚附件）。".to_string(),
            "開始時會開啟 Windows 的 DNS 查詢記錄（預設是關閉的），關掉本工具後仍會繼續記錄；之後再按「開始檢查」，就看得到這段期間有沒有查詢 C2 網域。".to_string(),
            "發現時會跳出警告、工作列按鈕閃爍，並寫入報告資料夾的 monitor-*.log。".to_string(),
            "限制：只看得到開始監看之後的活動，也只認得已知的網域；新變種換了網域就認不出來。請同時請資訊人員在防火牆或 DNS 封鎖這些網域並設定告警。".to_string(),
        ]
        .iter()
        .map(ss)
        .collect()
    }

    fn progress_view(&self) -> (f32, String) {
        let done = self.steps.iter().filter(|s| matches!(s.state, StepState::Done | StepState::Skipped)).count();
        let running = self.steps.iter().any(|s| s.state == StepState::Running);
        match self.running {
            Running::No if self.last.is_some() => {
                (1.0, format!("全部完成 · 用時 {} 秒", self.elapsed.map(|d| d.as_secs()).unwrap_or(0)))
            }
            Running::No => (0.0, "尚未開始".into()),
            Running::Clean if !self.rechecking => {
                // 清除中、還沒開始複查：左欄保留上次檢查的結果
                let el = mmss(self.started.map(|s| s.elapsed()).unwrap_or_default());
                let now = if self.info_line.is_empty() { "清除中…" } else { self.info_line.as_str() };
                (1.0, format!("清除中 · {el}\n{now}"))
            }
            _ => {
                let r = (done as f32 + if running { 0.5 } else { 0.0 }) / STEPS.len() as f32;
                let el = mmss(self.started.map(|s| s.elapsed()).unwrap_or_default());
                let head = if self.running == Running::Clean { "清除後複查" } else { "已完成" };
                let mut t = format!("{head} {:.0}% · {el}", r * 100.0);
                if !self.progress.is_empty() {
                    t.push('\n');
                    t.push_str(&self.progress);
                }
                (r, t)
            }
        }
    }

    /// 把狀態寫到視窗屬性（模型已逐筆更新，這裡只寫純量）。
    pub fn sync(&mut self, ui: &MainWindow) {
        let (tone, title, sub) = self.hero();
        ui.set_tone(tone);
        ui.set_busy(self.running != Running::No);
        ui.set_cleaning(self.running == Running::Clean);
        ui.set_hero_title(ss(title));
        ui.set_hero_sub(ss(sub));
        ui.set_hero_meta(ss(self.meta()));
        ui.set_check_text(ss(match (self.running, &self.last) {
            (Running::Check, _) => "檢查中…",
            (_, None) => "開始檢查",
            _ => "重新檢查",
        }));
        ui.set_can_check(self.can_check());
        ui.set_can_clean(self.can_clean());
        ui.set_can_reboot(self.can_reboot());
        ui.set_can_open(self.can_open());
        ui.set_monitoring(self.mon_active);
        ui.set_can_monitor(self.can_monitor());
        ui.set_show_monitor_button(self.show_monitor_button());
        ui.set_mon_alarm(self.mon_alarms > 0);
        let (mt, ms) = self.monitor_view();
        ui.set_mon_title(ss(mt));
        ui.set_mon_sub(ss(ms));
        ui.set_mon_count(ss(if self.mon_alarms > 0 { self.mon_alarms.to_string() } else { String::new() }));
        ui.set_primary(if self.can_clean() {
            1
        } else if self.needs_reboot() {
            2
        } else if self.last.is_none() {
            0
        } else {
            -1
        });
        let started = self.running != Running::No || self.last.is_some();
        let count = |p: &dyn Fn(&Finding) -> bool| self.findings.iter().filter(|f| p(f)).count().to_string();
        if started {
            ui.set_stat_high(ss(count(&|f| f.severity == Severity::High)));
            ui.set_stat_medium(ss(count(&|f| f.severity == Severity::Medium)));
            ui.set_stat_current(ss(count(&|f| f.scope == Scope::Current)));
            ui.set_stat_history(ss(format!("／ {}", count(&|f| f.scope == Scope::History))));
        } else {
            for set in [MainWindow::set_stat_high, MainWindow::set_stat_medium, MainWindow::set_stat_current] {
                set(ui, ss("–"));
            }
            ui.set_stat_history(ss(""));
        }
        ui.set_stat_files(ss(match self.scanned {
            Some(n) => thousands(n),
            None if self.no_file_scan && started => "略過".into(),
            None => "–".into(),
        }));
        let (ratio, ptext) = self.progress_view();
        ui.set_progress(ratio);
        ui.set_progress_text(ss(ptext));
        ui.set_out_dir(ss(match &self.session_dir {
            Some(d) => d.display().to_string(),
            None => format!(r"{}\nezumitori\", self.ctx.system_drive),
        }));
        ui.set_empty_kind(match (self.running, &self.last) {
            (Running::No, None) => 0,
            (Running::No, Some(_)) => 2,
            _ => 1,
        });
        let n = self.m_findings.row_count() as i32;
        if ui.get_selected() >= n {
            ui.set_selected((n - 1).max(0));
        }
        if !self.mon_popup.is_empty() && ui.get_modal() != ModalKind::Message {
            self.mon_popup.clear(); // 使用者已關掉警報對話框
        }
        if !self.mon_new_alarms.is_empty() {
            self.mon_popup.append(&mut self.mon_new_alarms);
            let log = self.mon_log.as_ref().map(|p| p.display().to_string()).unwrap_or_default();
            // 最多列 6 筆，免得對話框超出視窗；全部都在「監看」分頁與紀錄檔
            const SHOW: usize = 6;
            let mut lines: Vec<String> = self.mon_popup.iter().take(SHOW).map(|t| format!("• {t}")).collect();
            if self.mon_popup.len() > SHOW {
                lines.push(format!("…另外 {} 筆，見「監看」分頁", self.mon_popup.len() - SHOW));
            }
            self.pending_message = Some((
                "監看發現木馬活動".into(),
                format!(
                    "{}\n\n請立即拔網路線或關閉 Wi-Fi，不要再輸入任何密碼，然後按「重新檢查」，並把報告資料夾交給資安人員。\n紀錄檔：{log}",
                    lines.join("\n")
                ),
            ));
            ui.set_tab(4);
            flash(ui);
        }
        if let Some((t, b)) = self.pending_message.take() {
            ui.set_modal_title(ss(t));
            ui.set_modal_body(ss(b));
            ui.set_modal(ModalKind::Message);
        }
    }

    /// 第一次接上視窗：模型與固定內容。
    pub fn attach(&self, ui: &MainWindow) {
        ui.set_steps(ModelRc::from(self.m_steps.clone()));
        ui.set_findings(ModelRc::from(self.m_findings.clone()));
        ui.set_remed(ModelRc::from(self.m_remed.clone()));
        ui.set_log(ModelRc::from(self.m_log.clone()));
        ui.set_advice(ModelRc::from(self.m_advice.clone()));
        ui.set_mon(ModelRc::from(self.m_mon.clone()));
        ui.set_mon_help(ModelRc::new(VecModel::from(Self::monitor_help())));
        ui.set_welcome(ModelRc::new(VecModel::from(Self::welcome())));
        ui.set_about(ModelRc::new(VecModel::from(self.about())));
        ui.set_demo(self.demo.is_some());
    }

    /// 按下「清除木馬」：填入確認內容並開啟對話框。
    pub fn ask_clean(&self, ui: &MainWindow) {
        if !self.can_clean() {
            return;
        }
        let (items, warn, out) = self.clean_plan();
        ui.set_clean_items(ModelRc::new(VecModel::from(items.iter().map(ss).collect::<Vec<_>>())));
        ui.set_clean_warn(ss(warn));
        ui.set_clean_out(ss(out));
        ui.set_modal(ModalKind::ConfirmClean);
    }
}

/// 介面字型：Windows 用微軟正黑體 UI；開發機（macOS）用蘋方。
pub fn apply_fonts(ui: &MainWindow) {
    let t = ui.global::<Theme>();
    if cfg!(windows) {
        t.set_ui_font(ss("Microsoft JhengHei UI"));
        t.set_mono_font(ss("Consolas"));
    } else {
        t.set_ui_font(ss("PingFang TC"));
        t.set_mono_font(ss("Menlo"));
    }
}

/// 開啟視窗，結束時回傳結束代碼（與純文字模式相同：0／1／2／3）。
pub fn run(ctx: Ctx, base_out: Option<PathBuf>, no_file_scan: bool, demo: Option<Vec<Finding>>, theme: i32) -> i32 {
    let ui = match MainWindow::new() {
        Ok(u) => u,
        Err(e) => {
            sys::message_box("nezumitori", &format!("無法開啟視窗：{e}\n\n請改用命令列：nezumitori-server-rs.exe --plain"));
            return 3;
        }
    };
    apply_fonts(&ui);
    ui.global::<Theme>().set_force(theme);
    let state = Rc::new(RefCell::new(State::new(ctx, base_out, no_file_scan, demo)));
    state.borrow().attach(&ui);
    state.borrow_mut().sync(&ui);

    let w = ui.as_weak();
    let st = state.clone();
    ui.on_check(move || {
        let Some(ui) = w.upgrade() else { return };
        let mut s = st.borrow_mut();
        s.start_check();
        ui.set_tab(0);
        ui.set_selected(0);
        s.sync(&ui);
    });
    let w = ui.as_weak();
    let st = state.clone();
    ui.on_clean(move || {
        if let Some(ui) = w.upgrade() {
            st.borrow().ask_clean(&ui);
        }
    });
    let w = ui.as_weak();
    let st = state.clone();
    ui.on_clean_confirmed(move || {
        let Some(ui) = w.upgrade() else { return };
        let mut s = st.borrow_mut();
        s.start_clean();
        ui.set_tab(2);
        s.sync(&ui);
    });
    let w = ui.as_weak();
    ui.on_reboot(move || {
        if let Some(ui) = w.upgrade() {
            ui.set_modal(ModalKind::ConfirmReboot);
        }
    });
    let w = ui.as_weak();
    let st = state.clone();
    ui.on_reboot_confirmed(move || {
        let Some(ui) = w.upgrade() else { return };
        let mut s = st.borrow_mut();
        if s.reboot() {
            ui.set_modal(ModalKind::Rebooting);
        }
        s.sync(&ui);
    });
    let w = ui.as_weak();
    let st = state.clone();
    ui.on_toggle_monitor(move || {
        let Some(ui) = w.upgrade() else { return };
        let mut s = st.borrow_mut();
        s.toggle_monitor();
        if s.mon_active {
            ui.set_tab(4);
        }
        s.sync(&ui);
    });
    let st = state.clone();
    ui.on_open_folder(move || {
        if let Some(d) = &st.borrow().session_dir {
            sys::open_folder(&d.to_string_lossy());
        }
    });
    let w = ui.as_weak();
    let st = state.clone();
    ui.window().on_close_requested(move || {
        let s = st.borrow();
        if s.cleaning() {
            if let Some(ui) = w.upgrade() {
                ui.set_modal_title(ss("清除進行中"));
                ui.set_modal_body(ss("清除進行中，請等待完成後再關閉視窗。"));
                ui.set_modal(ModalKind::Message);
            }
            return slint::CloseRequestResponse::KeepWindowShown;
        }
        slint::CloseRequestResponse::HideWindow
    });

    // 背景訊息與計時：每 100 ms 取一次
    let timer = slint::Timer::default();
    let w = ui.as_weak();
    let st = state.clone();
    timer.start(slint::TimerMode::Repeated, Duration::from_millis(100), move || {
        let Some(ui) = w.upgrade() else { return };
        let mut s = st.borrow_mut();
        let changed = s.drain();
        if changed || s.running != Running::No || s.mon_active {
            s.sync(&ui);
        }
    });
    // 視窗建立後：換上 exe 內的圖示（標題列與工作列）；工作區放不下預設的 1200x720（加上邊框約 1216x760，
    // 例如 1366x768、1280x800 的螢幕）就最大化。要在視窗出現後才最大化：建立前設定的話，Windows 會標成最大化，
    // 但視窗仍是原本的大小（2026-12-30 實驗室 1280x800 的 VM 上看到）。
    let w = ui.as_weak();
    slint::Timer::single_shot(Duration::from_millis(30), move || {
        if let Some(ui) = w.upgrade() {
            set_icon(&ui);
            if sys::work_area().is_some_and(|(w, h)| w < 1230.0 || h < 770.0) {
                ui.window().set_maximized(true);
            }
        }
    });

    if let Err(e) = ui.run() {
        sys::message_box("nezumitori", &format!("視窗執行錯誤：{e}"));
    }
    drop(timer);
    state.borrow_mut().shutdown();
    let code = state.borrow().exit_code();
    code
}

/// 監看發現木馬活動：工作列按鈕閃爍（快照模式沒有 Win32 視窗，略過）。
fn flash(ui: &MainWindow) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let handle = ui.window().window_handle();
    if let Ok(h) = handle.window_handle() {
        if let RawWindowHandle::Win32(w) = h.as_raw() {
            sys::flash_window(w.hwnd.get());
        }
    }
}

fn set_icon(ui: &MainWindow) {
    use raw_window_handle::{HasWindowHandle, RawWindowHandle};
    let handle = ui.window().window_handle();
    if let Ok(h) = handle.window_handle() {
        if let RawWindowHandle::Win32(w) = h.as_raw() {
            sys::set_window_icon(w.hwnd.get());
        }
    }
}
