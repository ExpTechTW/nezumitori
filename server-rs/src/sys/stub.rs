//! 非 Windows 替身：只讓程式能在開發機上編譯、跑單元測試與畫面示範（--demo）。

use super::*;
use std::collections::HashSet;

const NA: &str = "只支援 Windows";

pub fn com_init() {}
pub fn is_admin() -> bool {
    false
}
pub fn enable_privilege(_name: &str) -> bool {
    false
}
pub fn env(name: &str) -> String {
    match name {
        "ProgramData" => r"C:\ProgramData".into(),
        "SystemDrive" => "C:".into(),
        "SystemRoot" => r"C:\Windows".into(),
        "ProgramFiles" => r"C:\Program Files".into(),
        "ProgramFiles(x86)" => r"C:\Program Files (x86)".into(),
        "COMPUTERNAME" => std::env::var("HOSTNAME").unwrap_or_else(|_| "DEVBOX".into()),
        "USERNAME" => std::env::var("USER").unwrap_or_default(),
        "TEMP" => std::env::temp_dir().to_string_lossy().into_owned(),
        _ => std::env::var(name).unwrap_or_default(),
    }
}
pub fn os_info() -> Option<(String, String, String)> {
    None
}
pub fn list_tasks() -> Result<(Vec<TaskInfo>, usize), String> {
    Err(NA.into())
}
pub fn delete_task(_folder: &str, _name: &str) -> Result<(), String> {
    Err(NA.into())
}
pub fn hklm_subkeys(_path: &str) -> Option<Vec<String>> {
    None
}
pub fn processes() -> Result<Vec<ProcInfo>, String> {
    Err(NA.into())
}
pub fn service_pids() -> HashSet<u32> {
    HashSet::new()
}
pub fn modules(_pid: u32) -> Vec<Module> {
    vec![]
}
pub fn terminate(_pid: u32) -> Result<(), String> {
    Err(NA.into())
}
pub fn mp_preference() -> Result<MpPref, String> {
    Err(NA.into())
}
pub fn mp_status() -> Result<MpStatus, String> {
    Err(NA.into())
}
pub fn mp_threats() -> Vec<MpThreat> {
    vec![]
}
pub fn mp_set_actions(_actions: &[String], _value: u8) -> Result<(), String> {
    Err(NA.into())
}
pub fn mp_remove_exclusion(_path: &str) -> Result<(), String> {
    Err(NA.into())
}
pub fn mp_set_ui_lockdown(_on: bool) -> Result<(), String> {
    Err(NA.into())
}
pub fn query_events(_channel: &str, _xpath: &str, _max: usize) -> Result<Vec<Event>, EvtError> {
    Err(EvtError::NotFound(NA.into()))
}
pub fn dns_cache() -> Result<Vec<DnsEntry>, String> {
    Err(NA.into())
}
pub fn tcp_by_remote_port(_port: u16) -> Result<Vec<TcpConn>, String> {
    Err(NA.into())
}
pub fn tcp_by_remote_addrs(_addrs: &[String]) -> Result<Vec<TcpConn>, String> {
    Ok(Vec::new())
}
pub fn channel_state(_channel: &str) -> Result<ChannelState, String> {
    Err("只支援 Windows".into())
}
pub fn channel_enable(_channel: &str, _max_size: Option<u64>) -> Result<(), String> {
    Err("只支援 Windows".into())
}
pub fn flash_window(_hwnd: isize) {}
pub fn removable_roots() -> Vec<String> {
    vec![]
}
pub fn is_fixed_drive(_path: &str) -> bool {
    true
}
pub fn is_reparse(meta: &std::fs::Metadata) -> bool {
    meta.file_type().is_symlink()
}
pub fn delete_on_reboot(_path: &str) -> Result<(), String> {
    Err(NA.into())
}
pub fn reboot(_message: &str, _seconds: u32) -> Result<(), String> {
    Err(NA.into())
}
pub fn attach_console() -> bool {
    false
}
pub fn stdout_redirected() -> bool {
    use std::io::IsTerminal;
    !std::io::stdout().is_terminal()
}
pub fn set_window_icon(_hwnd: isize) {}
pub fn work_area() -> Option<(f32, f32)> {
    None
}
pub fn message_box(title: &str, text: &str) {
    eprintln!("{title}：{text}");
}
pub fn open_folder(_path: &str) {}
