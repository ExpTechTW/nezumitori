//! 平台層：收集原始資料（排程工作、程序、Defender、事件記錄、網路、磁碟）。
//! Windows 走 Win32／COM／WMI；其他平台只提供替身，讓畫面與判斷邏輯能在開發機上測試。
#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::HashMap;

#[cfg(windows)]
mod win;
#[cfg(windows)]
pub use win::*;

#[cfg(not(windows))]
mod stub;
#[cfg(not(windows))]
pub use stub::*;

#[derive(Clone, Debug, Default)]
pub struct TaskInfo {
    /// 例如 \Microsoft\Windows\DeviceDirectoryClient\（根目錄為 \）
    pub folder: String,
    pub name: String,
    /// 執行動作 "程式 參數"，多個以 " | " 分隔
    pub exec: String,
    pub state: String,
    pub user: String,
}

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: u32,
    pub name: String,
    pub path: String,
    pub cmd: String,
    pub session: u32,
}

#[derive(Clone, Debug, Default)]
pub struct Module {
    pub name: String,
    pub path: String,
}

#[derive(Clone, Debug, Default)]
pub struct MpPref {
    pub exclusions: Vec<String>,
    /// (Low|Moderate|High|Severe|Unknown, 數值)
    pub actions: Vec<(&'static str, i64)>,
    pub ui_lockdown: bool,
    /// (DisableRealtimeMonitoring 等, 是否開啟)
    pub disables: Vec<(&'static str, bool)>,
}

#[derive(Clone, Debug, Default)]
pub struct MpStatus {
    pub rtp: String,
    pub sig_version: String,
    pub sig_updated: String,
    pub tamper: String,
}

#[derive(Clone, Debug, Default)]
pub struct MpThreat {
    pub time: String,
    pub threat_id: String,
    pub resources: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct Event {
    pub id: u32,
    /// 本地時間 yyyy-MM-dd HH:mm:ss
    pub time: String,
    /// 本地時間 yyyy-MM-dd HH:mm
    pub minute: String,
    pub data: HashMap<String, String>,
}

impl Event {
    pub fn get(&self, k: &str) -> &str {
        self.data.get(k).map(|s| s.as_str()).unwrap_or("")
    }
}

#[derive(Debug)]
pub enum EvtError {
    /// 記錄不存在（例如沒有安裝 Sysmon）
    NotFound(String),
    Other(String),
}

impl EvtError {
    pub fn message(&self) -> &str {
        match self {
            EvtError::NotFound(m) | EvtError::Other(m) => m,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct DnsEntry {
    pub entry: String,
    pub data: String,
    pub status: String,
}

#[derive(Clone, Debug, Default)]
pub struct TcpConn {
    pub local: String,
    pub lport: i64,
    pub remote: String,
    pub rport: i64,
    pub state: String,
    pub pid: u32,
}

/// 事件記錄通道的設定（監看模式開啟 DNS Client 記錄用）。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ChannelState {
    pub enabled: bool,
    pub max_size: u64,
}

/// 解析 `wevtutil gl <記錄>` 的輸出（欄位名稱不隨語系翻譯）。
pub fn parse_wevtutil_gl(text: &str) -> Option<ChannelState> {
    let mut enabled = None;
    let mut max_size = 0;
    for l in text.lines().map(str::trim) {
        if let Some(v) = l.strip_prefix("enabled:") {
            enabled = Some(v.trim().eq_ignore_ascii_case("true"));
        } else if let Some(v) = l.strip_prefix("maxSize:") {
            max_size = v.trim().parse().unwrap_or(0);
        }
    }
    Some(ChannelState { enabled: enabled?, max_size })
}

/// 解析 EvtRender 輸出的事件 XML。
pub fn parse_event_xml(xml: &str) -> Option<Event> {
    let doc = roxmltree::Document::parse(xml).ok()?;
    let mut ev = Event::default();
    let mut sys_time = String::new();
    for n in doc.descendants().filter(|n| n.is_element()) {
        match n.tag_name().name() {
            "EventID" => ev.id = n.text().unwrap_or("0").trim().parse().unwrap_or(0),
            "TimeCreated" => sys_time = n.attribute("SystemTime").unwrap_or("").to_string(),
            "Data" => {
                if let Some(name) = n.attribute("Name") {
                    let text: String = n.descendants().filter(|d| d.is_text()).filter_map(|d| d.text()).collect();
                    ev.data.insert(name.to_string(), text);
                }
            }
            _ => {}
        }
    }
    let (full, minute) = crate::util::evt_time(&sys_time);
    ev.time = full;
    ev.minute = minute;
    Some(ev)
}

pub fn tcp_state_name(n: i64) -> String {
    match n {
        1 => "Closed",
        2 => "Listen",
        3 => "SynSent",
        4 => "SynReceived",
        5 => "Established",
        6 => "FinWait1",
        7 => "FinWait2",
        8 => "CloseWait",
        9 => "Closing",
        10 => "LastAck",
        11 => "TimeWait",
        12 => "DeleteTCB",
        100 => "Bound",
        _ => return n.to_string(),
    }
    .to_string()
}

pub fn task_state_name(n: i32) -> &'static str {
    match n {
        1 => "Disabled",
        2 => "Queued",
        3 => "Ready",
        4 => "Running",
        _ => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wevtutil_gl() {
        let t = "name: Microsoft-Windows-DNS-Client/Operational\r\nenabled: false\r\ntype: Operational\r\nlogging:\r\n  logFileName: %SystemRoot%\\System32\\Winevt\\Logs\\x.evtx\r\n  retention: false\r\n  maxSize: 1052672\r\n";
        assert_eq!(super::parse_wevtutil_gl(t), Some(super::ChannelState { enabled: false, max_size: 1052672 }));
        assert_eq!(super::parse_wevtutil_gl("enabled: true"), Some(super::ChannelState { enabled: true, max_size: 0 }));
        assert_eq!(super::parse_wevtutil_gl("找不到"), None);
    }

    use super::*;

    #[test]
    fn parse_xml() {
        let xml = r#"<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><System><Provider Name="Microsoft-Windows-Security-Auditing"/><EventID>4698</EventID><TimeCreated SystemTime="2026-12-29T16:04:12.1234567Z"/></System><EventData><Data Name="TaskName">\Microsoft\Windows\DeviceDirectoryClient\Google  Chrome App Help Viewer</Data><Data Name="TaskContent">&lt;?xml version="1.0"?&gt;&lt;Exec&gt;C:\ProgramData\Microsoft OneDrive\setup\x.exe&lt;/Exec&gt;</Data><Data Name="SubjectUserName">SYSTEM</Data></EventData></Event>"#;
        let e = parse_event_xml(xml).unwrap();
        assert_eq!(e.id, 4698);
        assert!(e.get("TaskName").contains("Google  Chrome"));
        assert!(e.get("TaskContent").contains(r"Microsoft OneDrive\setup"));
        assert_eq!(e.time.len(), 19);
    }
}
