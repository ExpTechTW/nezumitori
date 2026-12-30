//! 開發用：用示範資料把每個畫面狀態畫成 PNG（--snapshot <資料夾> --demo <findings.json>）。
//! 不開視窗、不讀取也不修改系統；用的是與正式視窗相同的軟體繪圖與同一份狀態邏輯。

use super::*;
use slint::Rgb8Pixel;
use slint::platform::software_renderer::{MinimalSoftwareWindow, RepaintBufferType};
use slint::platform::{Platform, WindowAdapter, WindowEvent};
use std::cell::Cell;
use std::io::Write;
use std::path::Path;

thread_local! {
    static CLOCK: Cell<Duration> = const { Cell::new(Duration::ZERO) };
}

struct SnapPlatform {
    window: Rc<MinimalSoftwareWindow>,
}

impl Platform for SnapPlatform {
    fn create_window_adapter(&self) -> Result<Rc<dyn WindowAdapter>, slint::PlatformError> {
        Ok(self.window.clone())
    }
    fn duration_since_start(&self) -> Duration {
        CLOCK.with(|c| c.get())
    }
}

fn png(path: &Path, w: u32, h: u32, px: &[Rgb8Pixel]) -> std::io::Result<()> {
    let mut raw = Vec::with_capacity((w as usize * 3 + 1) * h as usize);
    for row in px.chunks(w as usize) {
        raw.push(0);
        for p in row {
            raw.extend_from_slice(&[p.r, p.g, p.b]);
        }
    }
    let mut z = flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::best());
    z.write_all(&raw)?;
    let data = z.finish()?;
    let mut out = b"\x89PNG\r\n\x1a\n".to_vec();
    let mut chunk = |ty: &[u8], body: &[u8]| {
        out.extend_from_slice(&(body.len() as u32).to_be_bytes());
        out.extend_from_slice(ty);
        out.extend_from_slice(body);
        let mut crc = flate2::Crc::new();
        crc.update(ty);
        crc.update(body);
        out.extend_from_slice(&crc.sum().to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&w.to_be_bytes());
    ihdr.extend_from_slice(&h.to_be_bytes());
    ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &data);
    chunk(b"IEND", &[]);
    std::fs::write(path, out)
}

struct Shooter {
    window: Rc<MinimalSoftwareWindow>,
    dir: PathBuf,
    w: u32,
    h: u32,
    themes: Vec<(i32, &'static str)>,
}

impl Shooter {
    fn shot(&self, ui: &MainWindow, st: &RefCell<State>, name: &str) {
        st.borrow_mut().sync(ui);
        for (force, suffix) in &self.themes {
            ui.global::<Theme>().set_force(*force);
            // 讓動畫跑完（按鈕顏色、進度條）
            CLOCK.with(|c| c.set(c.get() + Duration::from_secs(2)));
            slint::platform::update_timers_and_animations();
            self.window.request_redraw();
            let mut buf = vec![Rgb8Pixel { r: 0, g: 0, b: 0 }; (self.w * self.h) as usize];
            self.window.draw_if_needed(|r| {
                r.render(&mut buf, self.w as usize);
            });
            let path = self.dir.join(format!("{name}{suffix}.png"));
            match png(&path, self.w, self.h, &buf) {
                Ok(()) => println!("{}", path.display()),
                Err(e) => eprintln!("{}：{e}", path.display()),
            }
        }
    }
}

/// 同步跑一次工作，收集全部訊息。
fn collect(f: impl FnOnce(&Sink) -> Outcome) -> (Vec<Msg>, Outcome) {
    let bag: Arc<std::sync::Mutex<Vec<Msg>>> = Arc::default();
    let b2 = bag.clone();
    let sink: Sink = Arc::new(move |m| b2.lock().unwrap().push(m));
    let o = f(&sink);
    let msgs = std::mem::take(&mut *bag.lock().unwrap());
    (msgs, o)
}

/// theme：0 淺色與深色各一張、1 只要淺色、2 只要深色。scale：縮放比例（1.0 = 100%）。
pub fn run(ctx: Ctx, demo: Vec<Finding>, dir: &Path, theme: i32, scale: f32) -> Result<(), String> {
    // SAFETY: 單執行緒開發工具，在建立任何執行緒前設定
    unsafe { std::env::set_var("TRIAGE_DEMO_FAST", "1") };
    std::fs::create_dir_all(dir).map_err(|e| format!("{}：{e}", dir.display()))?;
    let window = MinimalSoftwareWindow::new(RepaintBufferType::NewBuffer);
    slint::platform::set_platform(Box::new(SnapPlatform { window: window.clone() })).map_err(|e| format!("{e:?}"))?;
    let ui = MainWindow::new().map_err(|e| e.to_string())?;
    apply_fonts(&ui);
    window.dispatch_event(WindowEvent::ScaleFactorChanged { scale_factor: scale });
    let (w, h) = ((1200.0 * scale).round() as u32, (720.0 * scale).round() as u32);
    ui.window().set_size(slint::PhysicalSize::new(w, h));
    ui.show().map_err(|e| e.to_string())?;
    let themes = match theme {
        1 => vec![(1, "")],
        2 => vec![(2, "")],
        _ => vec![(1, "-light"), (2, "-dark")],
    };
    let sh = Shooter { window, dir: dir.to_path_buf(), w, h, themes };
    let out = std::env::temp_dir().join("server_rs-triage-snapshot");

    let st = RefCell::new(State::new(ctx.clone(), Some(out.clone()), false, Some(demo)));
    st.borrow().attach(&ui);
    sh.shot(&ui, &st, "01-idle");

    // 檢查：先送一半訊息畫「檢查中」，再送完
    let spec = st.borrow_mut().prepare_check().ok_or("無法開始檢查")?;
    let (msgs, o) = collect(|s| engine::run_check(&spec, s));
    let half = msgs.len() * 2 / 3;
    let mut it = msgs.into_iter();
    for m in it.by_ref().take(half) {
        st.borrow_mut().on_msg(m);
    }
    sh.shot(&ui, &st, "02-checking");
    for m in it {
        st.borrow_mut().on_msg(m);
    }
    st.borrow_mut().on_msg(Msg::Done(Box::new(o)));
    ui.set_selected(0);
    sh.shot(&ui, &st, "03-checked");
    ui.set_selected(3);
    sh.shot(&ui, &st, "03b-checked-row4");
    ui.set_selected(0);
    ui.set_tab(1);
    sh.shot(&ui, &st, "04-advice");
    ui.set_tab(0);
    st.borrow().ask_clean(&ui);
    sh.shot(&ui, &st, "05-confirm-clean");
    ui.set_modal(ModalKind::None);

    // 清除：先送一半訊息畫「清除中」，再送完
    let (spec, targets) = st.borrow_mut().prepare_clean().ok_or("無法開始清除")?;
    ui.set_tab(2);
    let (msgs, o) = collect(|s| engine::run_clean(&spec, &targets, s, &mut |_| true));
    let half = msgs.iter().position(|m| matches!(m, Msg::DetectStart)).unwrap_or(msgs.len() / 2);
    let mut it = msgs.into_iter();
    for m in it.by_ref().take(half) {
        st.borrow_mut().on_msg(m);
    }
    sh.shot(&ui, &st, "06-cleaning");
    for m in it {
        st.borrow_mut().on_msg(m);
    }
    st.borrow_mut().on_msg(Msg::Done(Box::new(o)));
    sh.shot(&ui, &st, "07-cleaned");
    ui.set_tab(0);
    sh.shot(&ui, &st, "08-cleaned-findings");
    ui.set_modal(ModalKind::ConfirmReboot);
    sh.shot(&ui, &st, "09-confirm-reboot");
    ui.set_modal(ModalKind::None);
    ui.set_tab(3);
    sh.shot(&ui, &st, "10-log");
    ui.set_tab(0);
    ui.set_modal(ModalKind::About);
    sh.shot(&ui, &st, "11-about");
    ui.set_modal(ModalKind::None);

    // 乾淨的電腦
    let st = RefCell::new(State::new(ctx.clone(), Some(out.clone()), false, Some(Vec::new())));
    st.borrow().attach(&ui);
    let spec = st.borrow_mut().prepare_check().ok_or("無法開始檢查")?;
    let (msgs, o) = collect(|s| engine::run_check(&spec, s));
    for m in msgs {
        st.borrow_mut().on_msg(m);
    }
    st.borrow_mut().on_msg(Msg::Done(Box::new(o)));
    sh.shot(&ui, &st, "12-clean-system");

    // 監看（假資料：快照模式不啟動背景執行緒，也不讀取系統）。IP 用文件專用的 203.0.113.0/24
    ui.set_tab(4);
    sh.shot(&ui, &st, "13-monitor-help");
    st.borrow_mut().prepare_monitor().ok_or("無法開始監看")?;
    let log = st.borrow().mon_log.clone().unwrap_or_default();
    let dns = crate::engine::monitor::DNS_LOG;
    let rows: Vec<(MonLevel, String)> = vec![
        (
            MonLevel::Info,
            format!(
                "開始監看（{}，{TOOL_VERSION}）：每 {POLL_SECS} 秒檢查 DNS 快取、DNS 查詢記錄與連線（C2 網域 {}、埠 {C2_PORT}），每 30 秒檢查木馬資料夾與排程工作。",
                ctx.computer,
                c2_list()
            ),
        ),
        (MonLevel::Info, format!("監看紀錄檔：{}", log.display())),
        (
            MonLevel::Info,
            format!("已調整 Windows 的 DNS 查詢記錄（{dns}）：開啟、大小上限 1028 KB → 20 MB。關閉本工具後仍會繼續記錄，之後再檢查就看得到這段期間有沒有查詢 C2 網域。要恢復預設：wevtutil sl {dns} /e:false /ms:1052672"),
        ),
        (MonLevel::Warn, "chrome.exe（PID 5120）連到 203.0.113.20:8443（Established）。8443 是木馬的 C2 埠，但正常程式也可能使用：請確認這個程式".into()),
        (MonLevel::Ok, "已監看 10 分鐘，沒有發現木馬活動".into()),
    ];
    for (lv, t) in rows {
        st.borrow_mut().on_msg(Msg::Mon(lv, t));
    }
    st.borrow_mut().on_msg(Msg::MonTick(120));
    sh.shot(&ui, &st, "14-monitor");
    st.borrow_mut().on_msg(Msg::Mon(MonLevel::Alarm, "DNS 快取：這台電腦查詢了 C2 網域 pakihjaknmcbag.cn（pakihjaknmcbag.cn → 203.0.113.7）".into()));
    st.borrow_mut().on_msg(Msg::Mon(MonLevel::Alarm, "連線到 C2 的 IP：10.0.0.5:50412 → 203.0.113.7:8443 Established，PID 1204 svchost.exe".into()));
    sh.shot(&ui, &st, "15-monitor-alarm");
    // 對話框還開著時又來一筆：接在後面，不蓋掉前兩筆
    st.borrow_mut().on_msg(Msg::Mon(MonLevel::Alarm, format!(r"木馬資料夾又出現檔案：{INSTALL_DIR}\Rainmeter.dll")));
    sh.shot(&ui, &st, "15b-monitor-alarm-more");
    ui.set_modal(ModalKind::None);
    sh.shot(&ui, &st, "16-monitor-alarm-tab");
    Ok(())
}
