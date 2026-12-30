//! 共用小工具：不分大小寫比對、雜湊、側錄檔判斷、時間格式、UTF-8（含 BOM）輸出。
#![cfg_attr(not(windows), allow(dead_code))]

use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::Path;

pub fn lower(s: &str) -> String {
    s.to_lowercase()
}

pub fn eq_ci(a: &str, b: &str) -> bool {
    lower(a) == lower(b)
}

pub fn starts_ci(s: &str, prefix: &str) -> bool {
    lower(s).starts_with(&lower(prefix))
}

pub fn contains_ci(s: &str, needle: &str) -> bool {
    lower(s).contains(&lower(needle))
}

pub fn ends_ci(s: &str, suffix: &str) -> bool {
    lower(s).ends_with(&lower(suffix))
}

/// 檔名（最後一段）。
pub fn leaf(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// 副檔名（含點、小寫），沒有則空字串。
pub fn ext_lower(name: &str) -> String {
    match name.rfind('.') {
        Some(i) if i > 0 || name.len() > 1 => lower(&name[i..]),
        _ => String::new(),
    }
}

pub fn parent_dir(path: &str) -> &str {
    match path.rfind(['\\', '/']) {
        Some(i) => &path[..i],
        None => "",
    }
}

pub fn join(dir: &str, name: &str) -> String {
    if dir.ends_with('\\') || dir.ends_with('/') {
        format!("{dir}{name}")
    } else {
        format!("{dir}\\{name}")
    }
}

/// SHA-256（大寫十六進位），讀不到回傳 None。
pub fn sha256_file(path: &str) -> Option<String> {
    let mut f = File::open(path).ok()?;
    let mut h = Sha256::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    let out = h.finalize();
    Some(out.iter().map(|b| format!("{b:02X}")).collect())
}

/// 鍵盤側錄檔：UTF-16LE 文字（BOM FF FE 不加密），其餘每個位元組 XOR 0x62，
/// 所以 ASCII 字元的高位元組都是 0x62。讀前 514 位元組，奇數位置（從 3 起）有八成以上是 0x62。
pub fn is_keylog_file(path: &str) -> bool {
    let Ok(mut f) = File::open(path) else { return false };
    let mut buf = [0u8; 514];
    let mut n = 0;
    while n < buf.len() {
        match f.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(_) => return false,
        }
    }
    is_keylog_bytes(&buf[..n])
}

pub fn is_keylog_bytes(buf: &[u8]) -> bool {
    let n = buf.len();
    if n < 10 || buf[0] != 0xFF || buf[1] != 0xFE {
        return false;
    }
    let (mut hits, mut total) = (0usize, 0usize);
    let mut i = 3;
    while i < n {
        total += 1;
        if buf[i] == 0x62 {
            hits += 1;
        }
        i += 2;
    }
    total > 0 && hits * 10 >= total * 8
}

pub fn now_str() -> String {
    chrono::Local::now().format("%Y-%m-%d %H:%M:%S").to_string()
}

pub fn stamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

pub fn hms() -> String {
    chrono::Local::now().format("%H:%M:%S").to_string()
}

/// 事件記錄的 SystemTime（UTC，ISO 8601）轉成本地時間：(完整, 到分鐘)。
pub fn evt_time(system_time: &str) -> (String, String) {
    match chrono::DateTime::parse_from_rfc3339(system_time) {
        Ok(t) => {
            let l = t.with_timezone(&chrono::Local);
            (l.format("%Y-%m-%d %H:%M:%S").to_string(), l.format("%Y-%m-%d %H:%M").to_string())
        }
        Err(_) => {
            let s = system_time.replace('T', " ");
            let full: String = s.chars().take(19).collect();
            let min: String = s.chars().take(16).collect();
            (full, min)
        }
    }
}

/// WMI 的 CIM_DATETIME（yyyymmddHHMMSS.mmmmmm+UUU）轉成本地時間字串。
pub fn cim_time(s: &str) -> String {
    use chrono::{FixedOffset, NaiveDateTime, TimeZone};
    if s.len() >= 25 {
        if let Ok(naive) = NaiveDateTime::parse_from_str(&s[..14], "%Y%m%d%H%M%S") {
            let sign = if &s[21..22] == "-" { -1 } else { 1 };
            if let Ok(mins) = s[22..25].trim().parse::<i32>() {
                if let Some(off) = FixedOffset::east_opt(sign * mins * 60) {
                    if let Some(t) = off.from_local_datetime(&naive).single() {
                        return t.with_timezone(&chrono::Local).format("%Y-%m-%d %H:%M:%S").to_string();
                    }
                }
            }
            return naive.format("%Y-%m-%d %H:%M:%S").to_string();
        }
    }
    s.to_string()
}

/// 以 UTF-8（含 BOM）、CRLF 寫出文字檔（與 PowerShell 版相同，記事本開啟不會亂碼）。
pub fn write_lines_bom(path: &Path, lines: &[String]) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(b"\xEF\xBB\xBF")?;
    for l in lines {
        f.write_all(l.as_bytes())?;
        f.write_all(b"\r\n")?;
    }
    f.flush()
}

pub fn write_text_bom(path: &Path, text: &str) -> io::Result<()> {
    let mut f = File::create(path)?;
    f.write_all(b"\xEF\xBB\xBF")?;
    f.write_all(text.as_bytes())?;
    f.flush()
}

/// 千分位。
pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keylog_detect() {
        // "ab" 的 UTF-16LE 為 61 00 62 00，XOR 0x62 後為 03 62 00 62
        let mut v = vec![0xFF, 0xFE];
        for _ in 0..40 {
            v.extend_from_slice(&[0x03, 0x62, 0x00, 0x62]);
        }
        assert!(is_keylog_bytes(&v));
        assert!(!is_keylog_bytes(&[0xFF, 0xFE, 0x41, 0x00, 0x42, 0x00, 0x43, 0x00, 0x44, 0x00, 0x45, 0x00]));
    }

    #[test]
    fn helpers() {
        assert_eq!(leaf(r"C:\a\b\Rainmeter.dll"), "Rainmeter.dll");
        assert_eq!(ext_lower("x.HLP"), ".hlp");
        assert_eq!(ext_lower("noext"), "");
        assert!(starts_ci(r"c:\programdata\Microsoft OneDrive\setup\x", r"C:\ProgramData\Microsoft OneDrive\setup\"));
        assert_eq!(thousands(1234567), "1,234,567");
        assert_eq!(cim_time("20261229160412.000000+000").len(), 19);
    }
}
