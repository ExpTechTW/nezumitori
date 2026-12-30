//! 資料模型：發現項目、判定、清除對象、引擎訊息。

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Severity {
    High,
    Medium,
    Info,
}

impl Severity {
    pub fn zh(self) -> &'static str {
        match self {
            Severity::High => "高",
            Severity::Medium => "中",
            Severity::Info => "資訊",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::High => "High",
            Severity::Medium => "Medium",
            Severity::Info => "Info",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, PartialOrd, Ord)]
pub enum Scope {
    Current,
    History,
}

impl Scope {
    pub fn zh(self) -> &'static str {
        match self {
            Scope::Current => "現況",
            Scope::History => "歷史",
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Scope::Current => "Current",
            Scope::History => "History",
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(rename_all = "PascalCase")]
pub struct Finding {
    pub id: String,
    pub severity: Severity,
    pub scope: Scope,
    pub title: String,
    pub detail: String,
}

impl Finding {
    /// 這個發現屬於哪個檢查步驟（依 ID 第一個字母）。
    pub fn step(&self) -> usize {
        match self.id.as_bytes().first() {
            Some(b'A') => 0,
            Some(b'B') => 1,
            Some(b'C') => 2,
            Some(b'D') => 3,
            Some(b'E') => 4,
            Some(b'F') => 5,
            Some(b'G') => 6,
            _ => 7,
        }
    }
}

/// 依「嚴重度 → 範圍 → ID」排序（穩定排序，同 ID 保留發現順序），與 triage.ps1 的報告順序相同。
pub fn sort_findings(f: &mut [Finding]) {
    f.sort_by(|a, b| {
        (a.severity, a.scope.as_str(), a.id.as_str()).cmp(&(b.severity, b.scope.as_str(), b.id.as_str()))
    });
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    /// 0 未發現、1 只有可疑或歷史紀錄、2 確認感染（現況）、3 執行錯誤
    pub code: i32,
    /// 只剩 D3（被注入的系統服務重開的外殼）：需要重新開機
    pub mem_only: bool,
    pub text: &'static str,
}

pub fn verdict(findings: &[Finding]) -> Verdict {
    let high_cur = findings.iter().filter(|f| f.severity == Severity::High && f.scope == Scope::Current).count();
    let high_hist = findings.iter().filter(|f| f.severity == Severity::High && f.scope == Scope::History).count();
    let medium = findings.iter().filter(|f| f.severity == Severity::Medium).count();
    let non_d3 = findings
        .iter()
        .filter(|f| f.severity == Severity::High && f.scope == Scope::Current && f.id != "D3")
        .count();
    if high_cur > 0 && non_d3 == 0 {
        return Verdict {
            code: 2,
            mem_only: true,
            text: "記憶體中仍有木馬：被注入的系統服務會重新開出木馬外殼。沒有找到木馬檔案或排程工作，請立刻重新開機，開機後再檢查一次",
        };
    }
    if high_cur > 0 {
        return Verdict { code: 2, mem_only: false, text: "確認感染（現在仍有木馬痕跡）" };
    }
    if high_hist > 0 {
        return Verdict {
            code: 1,
            mem_only: false,
            text: "曾經感染：事件記錄有木馬活動，但目前沒有找到木馬檔案、工作或程序",
        };
    }
    if medium > 0 {
        return Verdict { code: 1, mem_only: false, text: "有可疑項目，需要人工確認" };
    }
    Verdict { code: 0, mem_only: false, text: "未發現這個木馬的痕跡" }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProcTarget {
    pub name: String,
    pub desc: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TaskTarget {
    /// 例如 \Microsoft\Windows\DeviceDirectoryClient\
    pub folder: String,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct DefenderTargets {
    /// 被木馬加入的排除路徑（C:\ProgramData）
    pub exclusions: Vec<String>,
    /// Low、Moderate、High、Severe、Unknown 中被改成 6／9 的
    pub actions: Vec<String>,
    pub ui_lockdown: bool,
}

impl DefenderTargets {
    pub fn count(&self) -> usize {
        (!self.exclusions.is_empty()) as usize + (!self.actions.is_empty()) as usize + self.ui_lockdown as usize
    }
}

/// 清除對象。Hosts = 被注入、會重開外殼的系統服務（不結束，只記錄）。
#[derive(Clone, Debug, Default)]
pub struct Targets {
    pub pids: BTreeMap<u32, ProcTarget>,
    pub tasks: BTreeMap<String, TaskTarget>,
    pub files: Vec<String>,
    pub defender: DefenderTargets,
    pub hosts: BTreeMap<u32, String>,
}

impl Targets {
    pub fn add_file(&mut self, path: &str) {
        if !self.files.iter().any(|f| f.eq_ignore_ascii_case(path)) {
            self.files.push(path.to_string());
        }
    }
    pub fn actionable(&self) -> usize {
        self.pids.len() + self.tasks.len() + self.files.len() + self.defender.count()
    }
}

#[derive(Clone, Debug, Default)]
pub struct DetectResult {
    pub findings: Vec<Finding>,
    pub notes: Vec<String>,
    pub targets: Targets,
    pub has_telegram: bool,
    pub scanned_files: u64,
}

/// 背景工作送給畫面的訊息。
#[derive(Debug)]
pub enum Msg {
    /// 開始某個檢查步驟
    Step(usize),
    /// 步驟完成，附上摘要
    StepDone(usize, String),
    /// 步驟進度（例如掃描檔案數）
    Progress(#[allow(dead_code)] usize, String),
    Finding(Finding),
    Note(String),
    /// 清除紀錄
    Remed(String),
    /// 一般訊息（等待、寫入報告等）
    Info(String),
    /// 開始新一輪偵測（清除後複查），畫面要重設步驟
    DetectStart,
    Done(Box<Outcome>),
    /// 監看模式的一筆紀錄
    Mon(MonLevel, String),
    /// 監看模式完成一輪檢查（累計輪數）
    MonTick(u64),
    /// 監看模式已停止
    MonStopped,
}

/// 監看紀錄的等級。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MonLevel {
    Info,
    Ok,
    /// 可疑但也可能是正常程式（例如其他程式連 8443 埠）
    Warn,
    /// 確定是木馬活動（查詢 C2 網域、連到 C2、木馬檔案或排程工作重新出現）
    Alarm,
}

impl MonLevel {
    pub fn zh(self) -> &'static str {
        match self {
            MonLevel::Info => "資訊",
            MonLevel::Ok => "正常",
            MonLevel::Warn => "注意",
            MonLevel::Alarm => "警報",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobKind {
    Check,
    Clean,
}

#[derive(Debug)]
pub struct Outcome {
    pub kind: JobKind,
    pub result: DetectResult,
    pub verdict: Verdict,
    pub out_dir: PathBuf,
    pub report: Option<PathBuf>,
    pub phase: &'static str,
    pub need_reboot: bool,
    pub remed_log: Vec<String>,
    pub error: Option<String>,
}

pub type Sink = Arc<dyn Fn(Msg) + Send + Sync>;
