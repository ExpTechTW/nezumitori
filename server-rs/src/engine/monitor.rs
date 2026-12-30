//! 監看模式：掛著持續檢查，看木馬有沒有連線或重新出現。只看得到開始監看之後的活動，也只認得已知的 C2 網域。
//!
//! - 每 5 秒：DNS 快取、DNS Client 記錄（查詢 C2 網域）、連到 8443 埠或 C2 IP 的 TCP 連線。
//! - 每 30 秒：木馬資料夾的 exe／dll／bin／hlp、名稱相符或指向木馬資料夾的排程工作。
//! - 開始時開啟 Windows 的 DNS Client 記錄（預設關閉）並把上限調到 20 MB：關閉本工具後仍會記錄，之後檢查（G2）看得到。
//!
//! 每筆紀錄同時寫進 monitor-<時間>.log（UTF-8 含 BOM、CRLF）並送給畫面。

use crate::ioc::*;
use crate::model::*;
use crate::sys::{self, TcpConn};
use crate::util::*;
use std::collections::{HashMap, HashSet};
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use super::Ctx;

pub const DNS_LOG: &str = "Microsoft-Windows-DNS-Client/Operational";
pub const POLL_SECS: u64 = 5;
/// 每幾輪做一次較慢的檢查（排程工作、木馬資料夾）：6 輪 = 30 秒
const SLOW_EVERY: u64 = 6;
const DNS_LOG_SIZE: u64 = 20 * 1024 * 1024;

/// 監看要回報的紀錄。每筆附一個去重用的 key：同一件事只回報一次。
struct Hit {
    key: String,
    level: MonLevel,
    text: String,
}

/// 一輪檢查的結果（純資料，方便測試）。
#[derive(Default)]
pub struct Sample {
    pub dns_cache: Vec<sys::DnsEntry>,
    /// (時間, 事件 ID, QueryName)
    pub dns_log: Vec<(String, u32, String)>,
    pub tcp_port: Vec<TcpConn>,
    pub tcp_c2: Vec<TcpConn>,
    /// pid → (名稱, 路徑)
    pub procs: HashMap<u32, (String, String)>,
    /// None = 這輪沒做慢速檢查
    pub files: Option<Vec<String>>,
    pub tasks: Option<Vec<(String, String)>>,
}

/// 把一輪檢查的結果轉成紀錄，並記下 C2 網域解析到的 IP（下一輪查 TCP 用）。
fn judge(s: &Sample, c2_ips: &mut HashSet<String>) -> Vec<Hit> {
    let mut v = Vec::new();
    // 同一個名稱有位址的紀錄時，略過沒有位址的那筆（例如查不到 AAAA 的紀錄），免得重複
    let with_data: HashSet<String> =
        s.dns_cache.iter().filter(|c| !c.data.trim().is_empty()).map(|c| lower(&c.entry)).collect();
    for c in &s.dns_cache {
        if let Some(d) = c2_match(&c.entry) {
            let data = c.data.trim();
            if data.is_empty() && with_data.contains(&lower(&c.entry)) {
                continue;
            }
            if let Ok(ip) = data.parse::<IpAddr>() {
                c2_ips.insert(ip.to_string());
            }
            let what = if data.is_empty() { format!("{}，沒有位址", c.entry) } else { format!("{} → {data}", c.entry) };
            v.push(Hit {
                key: format!("dns|{}|{data}", lower(&c.entry)),
                level: MonLevel::Alarm,
                text: format!("DNS 快取：這台電腦查詢了 C2 網域 {d}（{what}）"),
            });
        }
    }
    for (t, id, q) in &s.dns_log {
        if let Some(d) = c2_match(q) {
            v.push(Hit {
                key: format!("dnslog|{}", lower(q)),
                level: MonLevel::Alarm,
                text: format!("DNS 查詢記錄：{t} 查詢了 C2 網域 {d}（事件 {id}）"),
            });
        }
    }
    let owner = |pid: u32| s.procs.get(&pid).cloned().unwrap_or_default();
    let inst = format!(r"{INSTALL_DIR}\");
    for c in &s.tcp_c2 {
        let (name, _) = owner(c.pid);
        v.push(Hit {
            key: format!("tcpc2|{}|{}|{}", c.remote, c.rport, c.pid),
            level: MonLevel::Alarm,
            text: format!("連線到 C2 的 IP：{}:{} → {}:{} {}，PID {} {name}", c.local, c.lport, c.remote, c.rport, c.state, c.pid),
        });
    }
    for c in &s.tcp_port {
        if c2_ips.contains(&c.remote) {
            continue; // 上面已經回報
        }
        let (name, path) = owner(c.pid);
        let bad = eq_ci(&name, "svchost.exe") || starts_ci(&path, &inst);
        v.push(Hit {
            key: format!("tcp|{}|{}|{}", c.remote, c.rport, c.pid),
            level: if bad { MonLevel::Alarm } else { MonLevel::Warn },
            text: if bad {
                format!("{name}（PID {}）連到 {}:{}：木馬注入 svchost 後就是這樣連 C2", c.pid, c.remote, c.rport)
            } else {
                format!(
                    "{}（PID {}）連到 {}:{}（{}）。8443 是木馬的 C2 埠，但正常程式也可能使用：請確認這個程式",
                    if name.is_empty() { "未知程式" } else { &name },
                    c.pid,
                    c.remote,
                    c.rport,
                    c.state
                )
            },
        });
    }
    if let Some(files) = &s.files {
        for f in files {
            v.push(Hit { key: format!("file|{}", lower(f)), level: MonLevel::Alarm, text: format!("木馬資料夾又出現檔案：{f}") });
        }
    }
    if let Some(tasks) = &s.tasks {
        for (full, exec) in tasks {
            v.push(Hit { key: format!("task|{}", lower(full)), level: MonLevel::Alarm, text: format!("木馬的排程工作又出現：{full} → {exec}") });
        }
    }
    v
}

/// 木馬資料夾裡的 exe／dll／bin／hlp（與檢查的 A1 相同）。
fn install_files() -> Vec<String> {
    let mut out = Vec::new();
    if let Ok(rd) = std::fs::read_dir(INSTALL_DIR) {
        for e in rd.flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if e.metadata().map(|m| m.is_file()).unwrap_or(false) && [".exe", ".dll", ".bin", ".hlp"].contains(&ext_lower(&name).as_str()) {
                out.push(join(INSTALL_DIR, &name));
            }
        }
    }
    out.sort();
    out
}

/// 名稱相符或指向木馬資料夾的排程工作（與檢查的 C1／C2 相同）。
fn bad_tasks(re: &regex::Regex) -> Result<Vec<(String, String)>, String> {
    let (tasks, _) = sys::list_tasks()?;
    Ok(tasks
        .into_iter()
        .filter(|t| re.is_match(&t.name) || contains_ci(&t.exec, INSTALL_DIR))
        .map(|t| (format!("{}{}", t.folder, t.name), t.exec))
        .collect())
}

/// 寫監看紀錄檔，同時送給畫面。
struct Recorder {
    file: Option<File>,
    sink: Sink,
}

impl Recorder {
    fn open(path: &Path, sink: Sink) -> Self {
        let file = path.parent().map(std::fs::create_dir_all);
        let new = !path.exists();
        let mut file = file.and_then(|_| OpenOptions::new().create(true).append(true).open(path).ok());
        if new {
            if let Some(f) = file.as_mut() {
                let _ = f.write_all(b"\xEF\xBB\xBF");
            }
        }
        if file.is_none() {
            sink(Msg::Mon(MonLevel::Warn, format!("無法寫入監看紀錄 {}，只顯示在畫面上", path.display())));
        }
        Recorder { file, sink }
    }

    fn put(&mut self, level: MonLevel, text: impl Into<String>) {
        let text = text.into();
        if let Some(f) = self.file.as_mut() {
            let _ = write!(f, "{} [{}] {text}\r\n", now_str(), level.zh());
            let _ = f.flush();
        }
        (self.sink)(Msg::Mon(level, text));
    }
}

/// 開啟 DNS Client 記錄（之後的 DNS 查詢會留在事件記錄裡，關閉本工具後也一樣）。
fn enable_dns_log(ctx: &Ctx, rec: &mut Recorder) {
    if !ctx.is_admin {
        rec.put(MonLevel::Warn, "沒有系統管理員權限：無法開啟 Windows 的 DNS 查詢記錄，只看 DNS 快取與連線。");
        return;
    }
    let st = match sys::channel_state(DNS_LOG) {
        Ok(s) => s,
        Err(e) => {
            rec.put(MonLevel::Warn, format!("無法讀取 DNS 查詢記錄的設定：{e}"));
            return;
        }
    };
    if st.enabled && st.max_size >= DNS_LOG_SIZE {
        rec.put(MonLevel::Info, format!("Windows 的 DNS 查詢記錄（{DNS_LOG}）本來就是開啟的。"));
        return;
    }
    let grow = (st.max_size < DNS_LOG_SIZE).then_some(DNS_LOG_SIZE);
    match sys::channel_enable(DNS_LOG, grow) {
        Ok(()) => {
            let mut what = Vec::new();
            if !st.enabled {
                what.push("開啟".to_string());
            }
            if grow.is_some() {
                what.push(format!("大小上限 {} KB → 20 MB", st.max_size / 1024));
            }
            rec.put(
                MonLevel::Info,
                format!(
                    "已調整 Windows 的 DNS 查詢記錄（{DNS_LOG}）：{}。關閉本工具後仍會繼續記錄，之後再檢查就看得到這段期間有沒有查詢 C2 網域。要恢復預設：wevtutil sl {DNS_LOG} /e:false /ms:1052672",
                    what.join("、")
                ),
            );
        }
        Err(e) => rec.put(MonLevel::Warn, format!("無法開啟 DNS 查詢記錄：{e}")),
    }
}

/// 背景監看。drop 或 stop() 後在一輪檢查內停止。
pub struct Monitor {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Monitor {
    pub fn start(ctx: Ctx, log: PathBuf, sink: Sink) -> Monitor {
        let stop = Arc::new(AtomicBool::new(false));
        let st = stop.clone();
        let path = log;
        let thread = std::thread::spawn(move || {
            let s2 = sink.clone();
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(&ctx, &path, s2, &st)));
            if r.is_err() {
                sink(Msg::Mon(MonLevel::Warn, "監看發生程式錯誤，已停止".into()));
            }
            sink(Msg::MonStopped);
        });
        Monitor { stop, thread: Some(thread) }
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::SeqCst);
    }

    /// 停止並等待（最多 wait），讓紀錄檔寫完最後一行。
    pub fn stop_and_wait(&mut self, wait: Duration) {
        self.stop();
        let t0 = Instant::now();
        while self.thread.as_ref().is_some_and(|t| !t.is_finished()) && t0.elapsed() < wait {
            std::thread::sleep(Duration::from_millis(50));
        }
        if self.thread.as_ref().is_some_and(|t| t.is_finished()) {
            if let Some(t) = self.thread.take() {
                let _ = t.join();
            }
        }
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        self.stop();
    }
}

fn run(ctx: &Ctx, log: &Path, sink: Sink, stop: &AtomicBool) {
    sys::com_init();
    let mut rec = Recorder::open(log, sink.clone());
    rec.put(
        MonLevel::Info,
        format!(
            "開始監看（{}，{}）：每 {POLL_SECS} 秒檢查 DNS 快取、DNS 查詢記錄與連線（C2 網域 {}、埠 {C2_PORT}），每 30 秒檢查木馬資料夾與排程工作。",
            ctx.computer,
            TOOL_VERSION,
            c2_list()
        ),
    );
    rec.put(MonLevel::Info, format!("監看紀錄檔：{}", log.display()));
    enable_dns_log(ctx, &mut rec);

    let re_task = regex::Regex::new(TASK_REGEX).unwrap();
    // DNS 查詢記錄：只看開始監看之後的事件（UTC）
    let since = chrono::Utc::now().format("%Y-%m-%dT%H:%M:%S%.3fZ").to_string();
    let names = C2_DOMAINS.iter().map(|d| format!("Data[@Name='QueryName']='{d}'")).collect::<Vec<_>>().join(" or ");
    let q_dns = format!("*[System[(EventID=3006 or EventID=3008 or EventID=3020) and TimeCreated[@SystemTime>='{since}']] and EventData[{names}]]");

    let mut seen: HashSet<String> = HashSet::new();
    let mut errors: HashSet<&'static str> = HashSet::new();
    let mut c2_ips: HashSet<String> = HashSet::new();
    let mut alarms = 0usize;
    let mut round = 0u64;
    let started = Instant::now();
    while !stop.load(Ordering::SeqCst) {
        round += 1;
        let mut s = Sample::default();
        let mut fail = |what: &'static str, e: String, rec: &mut Recorder| {
            if errors.insert(what) {
                rec.put(MonLevel::Warn, format!("無法{what}：{e}（之後同樣的錯誤不再顯示）"));
            }
        };
        match sys::dns_cache() {
            Ok(v) => s.dns_cache = v,
            Err(e) => fail("讀取 DNS 快取", e, &mut rec),
        }
        match sys::query_events(DNS_LOG, &q_dns, 200) {
            Ok(v) => s.dns_log = v.into_iter().map(|e| (e.time.clone(), e.id, e.get("QueryName").to_string())).collect(),
            Err(sys::EvtError::NotFound(_)) => {}
            Err(e) => fail("讀取 DNS 查詢記錄", e.message().to_string(), &mut rec),
        }
        match sys::tcp_by_remote_port(C2_PORT) {
            Ok(v) => s.tcp_port = v,
            Err(e) => fail("讀取 TCP 連線", e, &mut rec),
        }
        // 先用這輪的 DNS 快取補上 C2 IP，再查連到這些 IP 的連線
        for c in s.dns_cache.iter().filter(|c| c2_match(&c.entry).is_some()) {
            if let Ok(ip) = c.data.trim().parse::<IpAddr>() {
                c2_ips.insert(ip.to_string());
            }
        }
        if !c2_ips.is_empty() {
            let ips: Vec<String> = c2_ips.iter().cloned().collect();
            if let Ok(v) = sys::tcp_by_remote_addrs(&ips) {
                s.tcp_c2 = v;
            }
        }
        if !s.tcp_port.is_empty() || !s.tcp_c2.is_empty() {
            if let Ok(ps) = sys::processes() {
                s.procs = ps.into_iter().map(|p| (p.pid, (p.name, p.path))).collect();
            }
        }
        if round % SLOW_EVERY == 1 {
            s.files = Some(install_files());
            match bad_tasks(&re_task) {
                Ok(v) => s.tasks = Some(v),
                Err(e) => fail("讀取排程工作", e, &mut rec),
            }
        }
        for h in judge(&s, &mut c2_ips) {
            if seen.insert(h.key) {
                if h.level == MonLevel::Alarm {
                    alarms += 1;
                }
                rec.put(h.level, h.text);
            }
        }
        sink(Msg::MonTick(round));
        // 每 10 分鐘在紀錄檔留一行，證明監看一直在跑
        if round % (600 / POLL_SECS) == 0 {
            let mins = started.elapsed().as_secs() / 60;
            let line = if alarms == 0 { format!("已監看 {mins} 分鐘，沒有發現木馬活動") } else { format!("已監看 {mins} 分鐘，共 {alarms} 筆警報") };
            rec.put(MonLevel::Ok, line);
        }
        let t0 = Instant::now();
        while t0.elapsed() < Duration::from_secs(POLL_SECS) && !stop.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    let mins = started.elapsed().as_secs() / 60;
    rec.put(MonLevel::Info, format!("停止監看（共 {mins} 分鐘、{round} 輪、{alarms} 筆警報）"));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conn(remote: &str, pid: u32) -> TcpConn {
        TcpConn { local: "10.0.0.5".into(), lport: 50000, remote: remote.into(), rport: 8443, state: "Established".into(), pid }
    }

    #[test]
    fn judge_hits() {
        let mut s = Sample::default();
        s.dns_cache = vec![
            sys::DnsEntry { entry: "pakihjaknmcbag.cn".into(), data: "".into(), status: "0".into() },
            sys::DnsEntry { entry: "pakihjaknmcbag.cn".into(), data: "203.0.113.7".into(), status: "0".into() },
            sys::DnsEntry { entry: "www.example.com".into(), data: "198.51.100.1".into(), status: "0".into() },
        ];
        s.tcp_port = vec![conn("203.0.113.7", 900), conn("198.51.100.9", 1200), conn("198.51.100.10", 1300)];
        s.procs.insert(1200, ("svchost.exe".into(), r"C:\Windows\System32\svchost.exe".into()));
        s.procs.insert(1300, ("chrome.exe".into(), r"C:\Program Files\Google\Chrome\Application\chrome.exe".into()));
        s.files = Some(vec![]);
        let mut ips = HashSet::new();
        let v = judge(&s, &mut ips);
        assert!(ips.contains("203.0.113.7"));
        let levels: Vec<MonLevel> = v.iter().map(|h| h.level).collect();
        // DNS 快取（警報）、連 C2 IP 的那條在 tcp_port 裡略過、svchost（警報）、chrome（注意）
        assert_eq!(levels, vec![MonLevel::Alarm, MonLevel::Alarm, MonLevel::Warn]);
        assert!(v[0].text.contains("pakihjaknmcbag.cn → 203.0.113.7"));
        assert!(v[2].text.contains("chrome.exe"));
    }

    #[test]
    fn judge_dns_without_address() {
        let mut s = Sample::default();
        s.dns_cache = vec![sys::DnsEntry { entry: "laoshu168.shop".into(), data: " ".into(), status: "9003".into() }];
        let v = judge(&s, &mut HashSet::new());
        assert_eq!(v.len(), 1);
        assert!(v[0].text.ends_with("（laoshu168.shop，沒有位址）"));
    }

    #[test]
    fn judge_reinfection() {
        let mut s = Sample::default();
        s.files = Some(vec![format!(r"{INSTALL_DIR}\Rainmeter.dll")]);
        s.tasks = Some(vec![(r"\Microsoft\Windows\USB\Google  Chrome App Help Viewer".into(), "x.exe".into())]);
        let v = judge(&s, &mut HashSet::new());
        assert_eq!(v.len(), 2);
        assert!(v.iter().all(|h| h.level == MonLevel::Alarm));
    }
}
