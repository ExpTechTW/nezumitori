//! Windows 實作：Task Scheduler COM、WMI、Windows Event Log API、ToolHelp、登錄、關機。

use super::*;
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::sync::Once;

use windows::Win32::Foundation::{
    CloseHandle, ERROR_EVT_CHANNEL_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_ITEMS, ERROR_SUCCESS, HANDLE,
    LUID,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, GetTokenInformation, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_ELEVATION, TOKEN_PRIVILEGES, TOKEN_QUERY, TokenElevation,
};
use windows::Win32::Storage::FileSystem::{GetDriveTypeW, GetLogicalDrives, MOVEFILE_DELAY_UNTIL_REBOOT, MoveFileExW};
use windows::Win32::System::Com::{
    CLSCTX_INPROC_SERVER, COINIT_MULTITHREADED, CoCreateInstance, CoInitializeEx, CoInitializeSecurity, EOAC_NONE,
    RPC_C_AUTHN_LEVEL_DEFAULT, RPC_C_IMP_LEVEL_IMPERSONATE,
};
use windows::Win32::System::Console::{ATTACH_PARENT_PROCESS, AllocConsole, AttachConsole, GetConsoleMode, CONSOLE_MODE, GetStdHandle, STD_OUTPUT_HANDLE};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, MODULEENTRY32W, Module32FirstW, Module32NextW, TH32CS_SNAPMODULE, TH32CS_SNAPMODULE32,
};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtClose, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows::Win32::System::Registry::{HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegCloseKey, RegEnumKeyExW, RegOpenKeyExW};
use windows::Win32::System::Shutdown::{
    InitiateSystemShutdownExW, SHTDN_REASON_FLAG_PLANNED, SHTDN_REASON_MAJOR_OTHER, SHTDN_REASON_MINOR_OTHER,
};
use windows::Win32::System::TaskScheduler::{
    IExecAction, ITaskFolder, ITaskService, TASK_ACTION_EXEC, TASK_ACTION_TYPE, TASK_ENUM_HIDDEN, TaskScheduler,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_TERMINATE, TerminateProcess};
use windows::Win32::System::Variant::VARIANT;
use windows::core::{BSTR, HRESULT, HSTRING, Interface, PCWSTR, PWSTR};
use wmi::{Variant, WMIConnection};

const NS_CIMV2: &str = r"ROOT\CIMV2";
const NS_DEFENDER: &str = r"ROOT\Microsoft\Windows\Defender";
const NS_STDCIMV2: &str = r"ROOT\StandardCimv2";

type Row = HashMap<String, Variant>;

fn wstr(buf: &[u16]) -> String {
    let n = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..n])
}

fn err_str(e: &windows::core::Error) -> String {
    let m = e.message();
    let m = m.trim();
    if m.is_empty() { format!("0x{:08X}", e.code().0 as u32) } else { format!("{m}（0x{:08X}）", e.code().0 as u32) }
}

/// 每個使用 COM／WMI 的執行緒開始時呼叫一次。
pub fn com_init() {
    static SEC: Once = Once::new();
    unsafe {
        let _ = CoInitializeEx(None, COINIT_MULTITHREADED);
    }
    SEC.call_once(|| unsafe {
        let _ = CoInitializeSecurity(
            None,
            -1,
            None,
            None,
            RPC_C_AUTHN_LEVEL_DEFAULT,
            RPC_C_IMP_LEVEL_IMPERSONATE,
            None,
            EOAC_NONE,
            None,
        );
    });
}

// ------------------------------------------------------------------ WMI 共用
fn wmi_query(ns: &str, q: &str) -> Result<Vec<Row>, String> {
    let con = WMIConnection::with_namespace_path(ns).map_err(|e| e.to_string())?;
    con.raw_query::<Row>(q).map_err(|e| e.to_string())
}

fn vnum(v: &Variant) -> Option<i64> {
    Some(match v {
        Variant::I1(x) => *x as i64,
        Variant::I2(x) => *x as i64,
        Variant::I4(x) => *x as i64,
        Variant::I8(x) => *x,
        Variant::UI1(x) => *x as i64,
        Variant::UI2(x) => *x as i64,
        Variant::UI4(x) => *x as i64,
        Variant::UI8(x) => *x as i64,
        Variant::Bool(b) => *b as i64,
        Variant::String(s) => return s.trim().parse().ok(),
        _ => return None,
    })
}

fn vs(r: &Row, k: &str) -> String {
    match r.get(k) {
        Some(Variant::String(s)) => s.clone(),
        Some(Variant::Bool(b)) => (if *b { "True" } else { "False" }).to_string(),
        Some(v) => vnum(v).map(|n| n.to_string()).unwrap_or_default(),
        None => String::new(),
    }
}

fn vi(r: &Row, k: &str) -> Option<i64> {
    r.get(k).and_then(vnum)
}

fn vb(r: &Row, k: &str) -> bool {
    match r.get(k) {
        Some(Variant::Bool(b)) => *b,
        Some(v) => vnum(v).map(|n| n != 0).unwrap_or(false),
        None => false,
    }
}

fn vstrs(r: &Row, k: &str) -> Vec<String> {
    match r.get(k) {
        Some(Variant::Array(a)) => a
            .iter()
            .filter_map(|x| if let Variant::String(s) = x { Some(s.clone()) } else { None })
            .filter(|s| !s.is_empty())
            .collect(),
        Some(Variant::String(s)) if !s.is_empty() => vec![s.clone()],
        _ => vec![],
    }
}

// ------------------------------------------------------------------ 權限
pub fn is_admin() -> bool {
    unsafe {
        let mut tok = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok).is_err() {
            return false;
        }
        let mut el = TOKEN_ELEVATION::default();
        let mut len = 0u32;
        let ok = GetTokenInformation(
            tok,
            TokenElevation,
            Some(&mut el as *mut _ as *mut c_void),
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        )
        .is_ok();
        let _ = CloseHandle(tok);
        ok && el.TokenIsElevated != 0
    }
}

pub fn enable_privilege(name: &str) -> bool {
    unsafe {
        let mut tok = HANDLE::default();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok).is_err() {
            return false;
        }
        let mut luid = LUID::default();
        let mut ok = LookupPrivilegeValueW(PCWSTR::null(), &HSTRING::from(name), &mut luid).is_ok();
        if ok {
            let tp = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
            };
            ok = AdjustTokenPrivileges(tok, false, Some(&tp), 0, None, None).is_ok();
        }
        let _ = CloseHandle(tok);
        ok
    }
}

// ------------------------------------------------------------------ 系統資訊
pub fn env(name: &str) -> String {
    std::env::var(name).unwrap_or_default()
}

pub fn os_info() -> Option<(String, String, String)> {
    let rows = wmi_query(NS_CIMV2, "SELECT Caption, Version, LastBootUpTime FROM Win32_OperatingSystem").ok()?;
    let r = rows.first()?;
    Some((vs(r, "Caption"), vs(r, "Version"), crate::util::cim_time(&vs(r, "LastBootUpTime"))))
}

// ------------------------------------------------------------------ 排程工作
fn task_service() -> Result<ITaskService, String> {
    unsafe {
        let svc: ITaskService =
            CoCreateInstance(&TaskScheduler, None, CLSCTX_INPROC_SERVER).map_err(|e| err_str(&e))?;
        let empty = VARIANT::default();
        svc.Connect(&empty, &empty, &empty, &empty).map_err(|e| err_str(&e))?;
        Ok(svc)
    }
}

unsafe fn task_exec(t: &windows::Win32::System::TaskScheduler::IRegisteredTask) -> (String, String) {
    let mut execs = Vec::new();
    let mut user = String::new();
    unsafe {
        if let Ok(def) = t.Definition() {
            if let Ok(actions) = def.Actions() {
                let mut n = 0i32;
                if actions.Count(&mut n).is_ok() {
                    for i in 1..=n {
                        let Ok(a) = actions.get_Item(i) else { continue };
                        let mut ty = TASK_ACTION_TYPE::default();
                        if a.Type(&mut ty).is_err() || ty != TASK_ACTION_EXEC {
                            continue;
                        }
                        let Ok(ea) = a.cast::<IExecAction>() else { continue };
                        let mut p = BSTR::new();
                        let mut args = BSTR::new();
                        let _ = ea.Path(&mut p);
                        let _ = ea.Arguments(&mut args);
                        execs.push(format!("{} {}", p, args).trim().to_string());
                    }
                }
            }
            if let Ok(pr) = def.Principal() {
                let mut u = BSTR::new();
                if pr.UserId(&mut u).is_ok() {
                    user = u.to_string();
                }
            }
        }
    }
    (execs.join(" | "), user)
}

/// 列出所有排程工作（含隱藏）。回傳 (工作, 無法開啟的資料夾數)。
pub fn list_tasks() -> Result<(Vec<TaskInfo>, usize), String> {
    let svc = task_service()?;
    let mut out = Vec::new();
    let mut denied = 0usize;
    unsafe {
        let root = svc.GetFolder(&BSTR::from("\\")).map_err(|e| err_str(&e))?;
        let mut stack: Vec<ITaskFolder> = vec![root];
        while let Some(folder) = stack.pop() {
            let fpath = folder.Path().map(|b| b.to_string()).unwrap_or_else(|_| "\\".into());
            let prefix = if fpath.ends_with('\\') { fpath.clone() } else { format!("{fpath}\\") };
            match folder.GetTasks(TASK_ENUM_HIDDEN.0) {
                Ok(coll) => {
                    let n = coll.Count().unwrap_or(0);
                    for i in 1..=n {
                        let Ok(t) = coll.get_Item(&VARIANT::from(i)) else { continue };
                        let name = t.Name().map(|b| b.to_string()).unwrap_or_default();
                        let state = t.State().map(|s| task_state_name(s.0)).unwrap_or("Unknown");
                        let (exec, user) = task_exec(&t);
                        out.push(TaskInfo { folder: prefix.clone(), name, exec, state: state.to_string(), user });
                    }
                }
                Err(_) => denied += 1,
            }
            if let Ok(subs) = folder.GetFolders(0) {
                let n = subs.Count().unwrap_or(0);
                for i in 1..=n {
                    if let Ok(f) = subs.get_Item(&VARIANT::from(i)) {
                        stack.push(f);
                    }
                }
            } else {
                denied += 1;
            }
        }
    }
    Ok((out, denied))
}

pub fn delete_task(folder: &str, name: &str) -> Result<(), String> {
    let svc = task_service()?;
    let fpath = if folder == "\\" { "\\".to_string() } else { folder.trim_end_matches('\\').to_string() };
    unsafe {
        let f = svc.GetFolder(&BSTR::from(fpath.as_str())).map_err(|e| err_str(&e))?;
        f.DeleteTask(&BSTR::from(name), 0).map_err(|e| err_str(&e))
    }
}

/// HKLM 下某個機碼的子機碼名稱；機碼不存在回傳 None。
pub fn hklm_subkeys(path: &str) -> Option<Vec<String>> {
    unsafe {
        let mut hk = HKEY::default();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, &HSTRING::from(path), Some(0), KEY_READ | KEY_WOW64_64KEY, &mut hk)
            != ERROR_SUCCESS
        {
            return None;
        }
        let mut out = Vec::new();
        let mut i = 0u32;
        loop {
            let mut buf = [0u16; 512];
            let mut len = buf.len() as u32;
            let r = RegEnumKeyExW(hk, i, Some(PWSTR(buf.as_mut_ptr())), &mut len, None, None, None, None);
            if r != ERROR_SUCCESS {
                break;
            }
            out.push(String::from_utf16_lossy(&buf[..len as usize]));
            i += 1;
        }
        let _ = RegCloseKey(hk);
        Some(out)
    }
}

// ------------------------------------------------------------------ 程序
pub fn processes() -> Result<Vec<ProcInfo>, String> {
    let rows = wmi_query(
        NS_CIMV2,
        "SELECT ProcessId, ParentProcessId, Name, ExecutablePath, CommandLine, SessionId FROM Win32_Process",
    )?;
    Ok(rows
        .iter()
        .map(|r| ProcInfo {
            pid: vi(r, "ProcessId").unwrap_or(0) as u32,
            ppid: vi(r, "ParentProcessId").unwrap_or(0) as u32,
            name: vs(r, "Name"),
            path: vs(r, "ExecutablePath"),
            cmd: vs(r, "CommandLine"),
            session: vi(r, "SessionId").unwrap_or(0) as u32,
        })
        .collect())
}

pub fn service_pids() -> HashSet<u32> {
    wmi_query(NS_CIMV2, "SELECT ProcessId FROM Win32_Service")
        .map(|rows| rows.iter().filter_map(|r| vi(r, "ProcessId")).filter(|&p| p > 0).map(|p| p as u32).collect())
        .unwrap_or_default()
}

pub fn modules(pid: u32) -> Vec<Module> {
    let mut out = Vec::new();
    unsafe {
        let mut snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        if snap.is_err() {
            // ERROR_BAD_LENGTH 時重試一次
            snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE | TH32CS_SNAPMODULE32, pid);
        }
        let Ok(snap) = snap else { return out };
        let mut me = MODULEENTRY32W { dwSize: std::mem::size_of::<MODULEENTRY32W>() as u32, ..Default::default() };
        if Module32FirstW(snap, &mut me).is_ok() {
            loop {
                out.push(Module { name: wstr(&me.szModule), path: wstr(&me.szExePath) });
                if Module32NextW(snap, &mut me).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snap);
    }
    out
}

pub fn terminate(pid: u32) -> Result<(), String> {
    unsafe {
        let h = OpenProcess(PROCESS_TERMINATE, false, pid).map_err(|e| err_str(&e))?;
        let r = TerminateProcess(h, 1).map_err(|e| err_str(&e));
        let _ = CloseHandle(h);
        r
    }
}

// ------------------------------------------------------------------ Defender
const ACTION_NAMES: [&str; 5] = ["Low", "Moderate", "High", "Severe", "Unknown"];
const DISABLE_NAMES: [&str; 4] =
    ["DisableRealtimeMonitoring", "DisableBehaviorMonitoring", "DisableIOAVProtection", "DisableScriptScanning"];

pub fn mp_preference() -> Result<MpPref, String> {
    let rows = wmi_query(NS_DEFENDER, "SELECT * FROM MSFT_MpPreference")?;
    let r = rows.first().ok_or_else(|| "沒有 MSFT_MpPreference 執行個體".to_string())?;
    Ok(MpPref {
        exclusions: vstrs(r, "ExclusionPath"),
        actions: ACTION_NAMES.iter().map(|a| (*a, vi(r, &format!("{a}ThreatDefaultAction")).unwrap_or(0))).collect(),
        ui_lockdown: vb(r, "UILockdown"),
        disables: DISABLE_NAMES.iter().map(|n| (*n, vb(r, n))).collect(),
    })
}

pub fn mp_status() -> Result<MpStatus, String> {
    let rows = wmi_query(
        NS_DEFENDER,
        "SELECT RealTimeProtectionEnabled, AntivirusSignatureVersion, AntivirusSignatureLastUpdated, IsTamperProtected FROM MSFT_MpComputerStatus",
    )?;
    let r = rows.first().ok_or_else(|| "沒有 MSFT_MpComputerStatus 執行個體".to_string())?;
    Ok(MpStatus {
        rtp: vs(r, "RealTimeProtectionEnabled"),
        sig_version: vs(r, "AntivirusSignatureVersion"),
        sig_updated: crate::util::cim_time(&vs(r, "AntivirusSignatureLastUpdated")),
        tamper: vs(r, "IsTamperProtected"),
    })
}

pub fn mp_threats() -> Vec<MpThreat> {
    wmi_query(NS_DEFENDER, "SELECT InitialDetectionTime, ThreatID, Resources FROM MSFT_MpThreatDetection")
        .map(|rows| {
            rows.iter()
                .map(|r| MpThreat {
                    time: crate::util::cim_time(&vs(r, "InitialDetectionTime")),
                    threat_id: vs(r, "ThreatID"),
                    resources: vstrs(r, "Resources"),
                })
                .collect()
        })
        .unwrap_or_default()
}

/// 呼叫 MSFT_MpPreference 的靜態方法（Set／Remove）。回傳值為 null 時視為成功（實驗室實測如此），以讀回驗證為準。
fn mp_method(method: &str, props: Vec<(String, Variant)>) -> Result<(), String> {
    let con = WMIConnection::with_namespace_path(NS_DEFENDER).map_err(|e| e.to_string())?;
    let cls = con.get_object("MSFT_MpPreference").map_err(|e| e.to_string())?;
    let inp = cls
        .get_method(method)
        .map_err(|e| e.to_string())?
        .ok_or_else(|| format!("MSFT_MpPreference.{method} 沒有參數定義"))?
        .spawn_instance()
        .map_err(|e| e.to_string())?;
    for (k, v) in props {
        inp.put_property(&k, v).map_err(|e| format!("設定參數 {k} 失敗：{e}"))?;
    }
    let out = con.exec_method("MSFT_MpPreference", method, Some(&inp)).map_err(|e| e.to_string())?;
    if let Some(o) = out {
        if let Ok(v) = o.get_property("ReturnValue") {
            if let Some(n) = vnum(&v) {
                if n != 0 {
                    return Err(format!("MSFT_MpPreference.{method} 回傳 {n}"));
                }
            }
        }
    }
    Ok(())
}

pub fn mp_set_actions(actions: &[String], value: u8) -> Result<(), String> {
    mp_method("Set", actions.iter().map(|a| (format!("{a}ThreatDefaultAction"), Variant::UI1(value))).collect())
}

pub fn mp_remove_exclusion(path: &str) -> Result<(), String> {
    mp_method("Remove", vec![("ExclusionPath".to_string(), Variant::Array(vec![Variant::String(path.to_string())]))])
}

pub fn mp_set_ui_lockdown(on: bool) -> Result<(), String> {
    mp_method("Set", vec![("UILockdown".to_string(), Variant::Bool(on))])
}

// ------------------------------------------------------------------ 事件記錄
unsafe fn render_xml(ev: EVT_HANDLE, buf: &mut Vec<u16>) -> Option<String> {
    let mut used = 0u32;
    let mut props = 0u32;
    unsafe {
        let r = EvtRender(
            None,
            ev,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut c_void),
            &mut used,
            &mut props,
        );
        if let Err(e) = r {
            if e.code() != HRESULT::from_win32(ERROR_INSUFFICIENT_BUFFER.0) {
                return None;
            }
            buf.resize(used as usize / 2 + 16, 0);
            EvtRender(
                None,
                ev,
                EvtRenderEventXml.0,
                (buf.len() * 2) as u32,
                Some(buf.as_mut_ptr() as *mut c_void),
                &mut used,
                &mut props,
            )
            .ok()?;
        }
    }
    let n = (used as usize / 2).min(buf.len());
    Some(wstr(&buf[..n]))
}

/// 以 XPath 查詢事件記錄（新到舊）。max = 0 表示不限。
pub fn query_events(channel: &str, xpath: &str, max: usize) -> Result<Vec<Event>, EvtError> {
    let mut out = Vec::new();
    unsafe {
        let h = match EvtQuery(
            None,
            &HSTRING::from(channel),
            &HSTRING::from(xpath),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        ) {
            Ok(h) => h,
            Err(e) => {
                let msg = err_str(&e);
                return Err(if e.code() == HRESULT::from_win32(ERROR_EVT_CHANNEL_NOT_FOUND.0) {
                    EvtError::NotFound(msg)
                } else {
                    EvtError::Other(msg)
                });
            }
        };
        let mut handles = [0isize; 128];
        let mut buf: Vec<u16> = vec![0; 16384];
        let mut failure = None;
        'outer: loop {
            let mut returned = 0u32;
            if let Err(e) = EvtNext(h, &mut handles, u32::MAX, 0, &mut returned) {
                if e.code() != HRESULT::from_win32(ERROR_NO_MORE_ITEMS.0) {
                    failure = Some(err_str(&e));
                }
                break;
            }
            for (i, raw) in handles.iter().take(returned as usize).enumerate() {
                let ev = EVT_HANDLE(*raw);
                if max == 0 || out.len() < max {
                    if let Some(xml) = render_xml(ev, &mut buf) {
                        if let Some(e) = parse_event_xml(&xml) {
                            out.push(e);
                        }
                    }
                }
                let _ = EvtClose(ev);
                if max > 0 && out.len() >= max {
                    for r in handles.iter().take(returned as usize).skip(i + 1) {
                        let _ = EvtClose(EVT_HANDLE(*r));
                    }
                    break 'outer;
                }
            }
        }
        let _ = EvtClose(h);
        if let Some(f) = failure {
            if out.is_empty() {
                return Err(EvtError::Other(f));
            }
        }
    }
    Ok(out)
}

// ------------------------------------------------------------------ 網路
pub fn dns_cache() -> Result<Vec<DnsEntry>, String> {
    let rows = wmi_query(NS_STDCIMV2, "SELECT Entry, Data, Status FROM MSFT_DNSClientCache")?;
    Ok(rows.iter().map(|r| DnsEntry { entry: vs(r, "Entry"), data: vs(r, "Data"), status: vs(r, "Status") }).collect())
}

pub fn tcp_by_remote_port(port: u16) -> Result<Vec<TcpConn>, String> {
    tcp_where(&format!("RemotePort = {port}"))
}

/// 連到指定 IP 的 TCP 連線（IP 由呼叫端用 IpAddr 解析過，不含引號）。
pub fn tcp_by_remote_addrs(addrs: &[String]) -> Result<Vec<TcpConn>, String> {
    if addrs.is_empty() {
        return Ok(Vec::new());
    }
    tcp_where(&addrs.iter().map(|a| format!("RemoteAddress = '{a}'")).collect::<Vec<_>>().join(" OR "))
}

fn tcp_where(cond: &str) -> Result<Vec<TcpConn>, String> {
    let rows = wmi_query(
        NS_STDCIMV2,
        &format!("SELECT LocalAddress, LocalPort, RemoteAddress, RemotePort, State, OwningProcess FROM MSFT_NetTCPConnection WHERE {cond}"),
    )?;
    Ok(rows
        .iter()
        .map(|r| TcpConn {
            local: vs(r, "LocalAddress"),
            lport: vi(r, "LocalPort").unwrap_or(0),
            remote: vs(r, "RemoteAddress"),
            rport: vi(r, "RemotePort").unwrap_or(0),
            state: tcp_state_name(vi(r, "State").unwrap_or(0)),
            pid: vi(r, "OwningProcess").unwrap_or(0) as u32,
        })
        .collect())
}

// ------------------------------------------------------------------ 事件記錄通道設定（wevtutil）
fn wevtutil(args: &[&str]) -> Result<String, String> {
    use std::os::windows::process::CommandExt;
    let sys = env("SystemRoot");
    let exe = if sys.is_empty() { "wevtutil.exe".to_string() } else { format!(r"{sys}\System32\wevtutil.exe") };
    let out = std::process::Command::new(exe)
        .args(args)
        // 視窗程式呼叫主控台程式：不要閃出黑色視窗（CREATE_NO_WINDOW）
        .creation_flags(0x0800_0000)
        .output()
        .map_err(|e| format!("wevtutil：{e}"))?;
    if out.status.success() {
        Ok(String::from_utf8_lossy(&out.stdout).into_owned())
    } else {
        // 錯誤訊息是系統語系的字碼頁，不轉換，只回報結束代碼
        Err(format!("wevtutil {} 結束代碼 {}", args.first().unwrap_or(&""), out.status.code().unwrap_or(-1)))
    }
}

pub fn channel_state(channel: &str) -> Result<ChannelState, String> {
    parse_wevtutil_gl(&wevtutil(&["gl", channel])?).ok_or_else(|| "看不懂 wevtutil gl 的輸出".to_string())
}

/// 開啟事件記錄通道；max_size 有值時一併把大小上限調成這個值（bytes）。需要系統管理員權限。
pub fn channel_enable(channel: &str, max_size: Option<u64>) -> Result<(), String> {
    let ms = max_size.map(|n| format!("/ms:{n}"));
    let mut args = vec!["sl", channel, "/e:true"];
    if let Some(m) = &ms {
        args.push(m);
    }
    wevtutil(&args).map(|_| ())
}

// ------------------------------------------------------------------ 磁碟與檔案
const DRIVE_REMOVABLE: u32 = 2;
const DRIVE_FIXED: u32 = 3;
const DRIVE_CDROM: u32 = 5;

fn drive_type(root: &str) -> u32 {
    unsafe { GetDriveTypeW(&HSTRING::from(root)) }
}

/// 已就緒的光碟與卸除式磁碟根目錄。
pub fn removable_roots() -> Vec<String> {
    let mut out = Vec::new();
    let mask = unsafe { GetLogicalDrives() };
    for i in 0..26u32 {
        if mask & (1 << i) == 0 {
            continue;
        }
        let root = format!("{}:\\", (b'A' + i as u8) as char);
        let t = drive_type(&root);
        if (t == DRIVE_CDROM || t == DRIVE_REMOVABLE) && std::fs::read_dir(&root).is_ok() {
            out.push(root);
        }
    }
    out
}

pub fn is_fixed_drive(path: &str) -> bool {
    let b = path.as_bytes();
    if b.len() >= 2 && b[1] == b':' {
        let root = format!("{}:\\", b[0] as char);
        return drive_type(&root) == DRIVE_FIXED;
    }
    false
}

pub fn is_reparse(meta: &std::fs::Metadata) -> bool {
    use std::os::windows::fs::MetadataExt;
    meta.file_attributes() & 0x400 != 0
}

/// 登記「下次開機時刪除」（寫入 PendingFileRenameOperations，開機時在服務啟動前執行）。
/// 檔案現在不存在也可以登記；開機時不存在就略過。
pub fn delete_on_reboot(path: &str) -> Result<(), String> {
    unsafe { MoveFileExW(&HSTRING::from(path), PCWSTR::null(), MOVEFILE_DELAY_UNTIL_REBOOT) }.map_err(|e| err_str(&e))
}

// ------------------------------------------------------------------ 重新開機、主控台、視窗
pub fn reboot(message: &str, seconds: u32) -> Result<(), String> {
    enable_privilege("SeShutdownPrivilege");
    let r = unsafe {
        InitiateSystemShutdownExW(
            PCWSTR::null(),
            &HSTRING::from(message),
            seconds,
            true,
            true,
            SHTDN_REASON_MAJOR_OTHER | SHTDN_REASON_MINOR_OTHER | SHTDN_REASON_FLAG_PLANNED,
        )
    };
    match r {
        Ok(()) => Ok(()),
        Err(e) => {
            let sys = env("SystemRoot");
            let exe = if sys.is_empty() { "shutdown.exe".to_string() } else { format!(r"{sys}\System32\shutdown.exe") };
            use std::os::windows::process::CommandExt;
            std::process::Command::new(exe)
                .args(["/r", "/t", &seconds.to_string()])
                // 視窗程式呼叫主控台程式：不要閃出黑色視窗（CREATE_NO_WINDOW）
                .creation_flags(0x0800_0000)
                .status()
                .map_err(|e2| format!("{}；shutdown.exe：{e2}", err_str(&e)))
                .and_then(|s| if s.success() { Ok(()) } else { Err(format!("shutdown.exe 結束代碼 {s}")) })
        }
    }
}

/// 純文字模式：接上呼叫端（cmd、PowerShell）的主控台；輸出已被導向時沿用導向的檔案；
/// 都沒有時另開一個主控台並回傳 true（結束前要等按鍵）。執行檔是視窗程式，預設沒有主控台。
pub fn attach_console() -> bool {
    // 已經接上主控台，或輸出已導向檔案／管線：維持原狀。
    // 不能先 AttachConsole：cmd 的 `> 檔案` 不是用 STARTF_USESTDHANDLES 傳的，接上主控台會把導向的檔案換掉
    // （2026-12-30 實驗室 r10：console.log 變成 0 bytes，文字印到了呼叫端視窗）。
    if stdout_valid() {
        return false;
    }
    unsafe {
        if AttachConsole(ATTACH_PARENT_PROCESS).is_ok() {
            return false;
        }
        AllocConsole().is_ok()
    }
}

fn stdout_is_console() -> bool {
    unsafe {
        let Ok(h) = GetStdHandle(STD_OUTPUT_HANDLE) else { return false };
        let mut mode = CONSOLE_MODE::default();
        !h.is_invalid() && !h.0.is_null() && GetConsoleMode(h, &mut mode).is_ok()
    }
}

fn stdout_valid() -> bool {
    unsafe { GetStdHandle(STD_OUTPUT_HANDLE).is_ok_and(|h| !h.is_invalid() && !h.0.is_null()) }
}

/// 標準輸出被導向到檔案或管線（例如 `nezumitori-server-rs.exe > out.txt`）：改用純文字模式。
pub fn stdout_redirected() -> bool {
    stdout_valid() && !stdout_is_console()
}

/// 主螢幕的工作區（扣掉工作列），以邏輯像素（96 DPI = 1）表示。
pub fn work_area() -> Option<(f32, f32)> {
    use windows::Win32::Foundation::RECT;
    use windows::Win32::UI::HiDpi::GetDpiForSystem;
    use windows::Win32::UI::WindowsAndMessaging::{SPI_GETWORKAREA, SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS, SystemParametersInfoW};
    unsafe {
        let mut r = RECT::default();
        SystemParametersInfoW(SPI_GETWORKAREA, 0, Some(&mut r as *mut RECT as *mut c_void), SYSTEM_PARAMETERS_INFO_UPDATE_FLAGS(0)).ok()?;
        let dpi = GetDpiForSystem();
        let s = if dpi == 0 { 1.0 } else { dpi as f32 / 96.0 };
        Some(((r.right - r.left) as f32 / s, (r.bottom - r.top) as f32 / s))
    }
}

/// 把 exe 資源裡的圖示（ID 1）設給視窗的標題列與工作列。
pub fn set_window_icon(hwnd: isize) {
    use windows::Win32::Foundation::{HINSTANCE, HWND, LPARAM, WPARAM};
    use windows::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows::Win32::UI::WindowsAndMessaging::{
        GetSystemMetrics, ICON_BIG, ICON_SMALL, IMAGE_ICON, LR_DEFAULTCOLOR, LoadImageW, SM_CXICON, SM_CXSMICON,
        SM_CYICON, SM_CYSMICON, SendMessageW, WM_SETICON,
    };
    unsafe {
        let Ok(module) = GetModuleHandleW(PCWSTR::null()) else { return };
        let inst = HINSTANCE(module.0);
        for (which, mx, my) in [(ICON_BIG, SM_CXICON, SM_CYICON), (ICON_SMALL, SM_CXSMICON, SM_CYSMICON)] {
            let (cx, cy) = (GetSystemMetrics(mx), GetSystemMetrics(my));
            if let Ok(h) = LoadImageW(Some(inst), PCWSTR(1 as *const u16), IMAGE_ICON, cx, cy, LR_DEFAULTCOLOR) {
                SendMessageW(HWND(hwnd as *mut c_void), WM_SETICON, Some(WPARAM(which as usize)), Some(LPARAM(h.0 as isize)));
            }
        }
    }
}

/// 讓工作列按鈕閃爍，直到使用者切換到這個視窗（監看發現 C2 連線時）。
pub fn flash_window(hwnd: isize) {
    use windows::Win32::Foundation::HWND;
    use windows::Win32::UI::WindowsAndMessaging::{FLASHW_ALL, FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx};
    let info = FLASHWINFO {
        cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
        hwnd: HWND(hwnd as *mut c_void),
        dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
        uCount: 0,
        dwTimeout: 0,
    };
    unsafe {
        let _ = FlashWindowEx(&info);
    }
}

/// 視窗開不起來時的錯誤訊息（不需要主控台）。
pub fn message_box(title: &str, text: &str) {
    use windows::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
    unsafe {
        MessageBoxW(None, &HSTRING::from(text), &HSTRING::from(title), MB_OK | MB_ICONERROR);
    }
}

pub fn open_folder(path: &str) {
    let _ = std::process::Command::new("explorer.exe").arg(path).spawn();
}
