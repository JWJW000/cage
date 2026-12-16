use super::client::RemoteShellKind;
use super::ConnectedSshSession;
use crate::Result;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerTelemetry {
    pub rtt_ms: u64,
    pub os_name: String,
    pub hostname: String,
    pub cpu_percent: Option<f64>,
    pub mem_used_mb: Option<u64>,
    pub mem_total_mb: Option<u64>,
    pub disk_used_pct: Option<u8>,
    pub load_1m: Option<String>,
    pub uptime_text: Option<String>,
    pub available: bool,
    #[serde(default)]
    pub desktop_protocol: Option<String>,
    #[serde(default)]
    pub desktop_port: Option<u16>,
    #[serde(default)]
    pub desktop_env_available: bool,
}

/// Zero-agent POSIX one-liner probing Linux (/proc + df) or macOS (sysctl + vm_stat + df),
/// plus active RDP (3389) / VNC (5900-5902) listeners and local graphical desktop presence.
/// Zero sleep: emits raw /proc/stat counters so Bastion computes delta CPU% in Rust across polls.
const PROBE_SCRIPT: &str = r#"OS=$(uname -s 2>/dev/null || echo unknown)
HOST=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)
echo "OS=$OS"
echo "HOST=$HOST"
if [ "$OS" = "Linux" ]; then
  if [ -r /proc/loadavg ]; then
    read -r l1 _ < /proc/loadavg && echo "LOAD=$l1"
  fi
  if [ -r /proc/uptime ]; then
    read -r up _ < /proc/uptime && echo "UPTIME_SECS=${up%%.*}"
  fi
  if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{if(t>0){if(a==0)a=f; printf "MEM_TOTAL_MB=%d\nMEM_USED_MB=%d\n", t/1024, (t-a)/1024}}' /proc/meminfo 2>/dev/null
  fi
  if [ -r /proc/stat ]; then
    read -r _ u n s i w q sq _ < /proc/stat && echo "CPU_STAT=$u $n $s $i $w $q $sq"
  fi
  df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print "DISK_PCT="$5}'
  awk 'FNR>1 && $4=="0A"{split($2,a,":"); p=toupper(a[2]); if(p=="0D3D") rdp=3389; else if(p=="170C") vnc=5900; else if(p=="170D" && !vnc) vnc=5901; else if(p=="170E" && !vnc) vnc=5902} END{if(rdp) printf "DESKTOP_PROTO=rdp\nDESKTOP_PORT=%d\n", rdp; else if(vnc) printf "DESKTOP_PROTO=vnc\nDESKTOP_PORT=%d\n", vnc}' /proc/net/tcp /proc/net/tcp6 2>/dev/null
  if ls /tmp/.X11-unix/X* /run/user/*/wayland-* >/dev/null 2>&1; then
    echo "DESKTOP_ENV=1"
  fi
elif [ "$OS" = "Darwin" ]; then
  sysctl -n vm.loadavg 2>/dev/null | awk '{print "LOAD="$2}'
  BOOT_SEC=$(sysctl -n kern.boottime 2>/dev/null | awk '{for(i=1;i<=NF;i++) if($i=="sec"){gsub(/,/,"",$(i+2)); print $(i+2); exit}}')
  NOW_SEC=$(date +%s 2>/dev/null || echo 0)
  if [ -n "$BOOT_SEC" ] && [ "$NOW_SEC" -gt "$BOOT_SEC" ] 2>/dev/null; then
    echo "UPTIME_SECS=$((NOW_SEC - BOOT_SEC))"
  fi
  MEM_BYTES=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$MEM_BYTES" -gt 0 ] 2>/dev/null; then
    echo "MEM_TOTAL_MB=$((MEM_BYTES / 1048576))"
  fi
  vm_stat 2>/dev/null | awk '/page size of/{gsub(/\./,"",$8); ps=$8} /Pages active:/{gsub(/\./,"",$3); a=$3} /Pages wired down:/{gsub(/\./,"",$4); w=$4} /Pages occupied by compressor:/{gsub(/\./,"",$5); c=$5} END{if(ps>0) printf "MEM_USED_MB=%d\n", (a+w+c)*ps/1048576}'
  NCPUS=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)
  ps -A -o %cpu 2>/dev/null | awk -v c="$NCPUS" 'NR>1{s+=$1} END{if(c>0){v=s/c; if(v>100)v=100; printf "CPU_PCT=%.1f\n", v}}'
  df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print "DISK_PCT="$5}'
  netstat -an -p tcp 2>/dev/null | awk '/LISTEN/{if($4 ~ /[.:]3389$/) rdp=3389; else if($4 ~ /[.:]5900$/) vnc=5900; else if($4 ~ /[.:]5901$/ && !vnc) vnc=5901} END{if(rdp) printf "DESKTOP_PROTO=rdp\nDESKTOP_PORT=%d\n", rdp; else if(vnc) printf "DESKTOP_PROTO=vnc\nDESKTOP_PORT=%d\n", vnc}'
  echo "DESKTOP_ENV=1"
fi
"#;

/// Lightweight Windows fallback probe (works under cmd.exe and PowerShell)
/// to detect active RDP (3389) / VNC (5900-5902) listeners when the POSIX probe fails.
const WINDOWS_PROBE_SCRIPT: &str =
    r#"cmd /c "echo OS=Windows& echo HOST=%COMPUTERNAME%& netstat -ano -p tcp | findstr LISTENING""#;

pub async fn poll_server_telemetry(session: &ConnectedSshSession) -> Result<ServerTelemetry> {
    use std::sync::atomic::Ordering;

    match session.remote_shell_kind() {
        RemoteShellKind::Windows => {
            let (_code, stdout, _stderr, rtt_ms) =
                session.exec_command_with_rtt(WINDOWS_PROBE_SCRIPT, 5).await?;
            return Ok(parse_windows_probe_output(&stdout, rtt_ms));
        }
        RemoteShellKind::Unsupported => {
            return Ok(ServerTelemetry::default());
        }
        RemoteShellKind::Unknown | RemoteShellKind::Posix => {}
    }

    if session.is_windows_remote.load(Ordering::Relaxed) {
        session.set_remote_shell_kind(RemoteShellKind::Windows);
        let (_code, stdout, _stderr, rtt_ms) =
            session.exec_command_with_rtt(WINDOWS_PROBE_SCRIPT, 5).await?;
        return Ok(parse_windows_probe_output(&stdout, rtt_ms));
    }

    let (_code, stdout, _stderr, rtt_ms) = session.exec_command_with_rtt(PROBE_SCRIPT, 5).await?;
    let telemetry = {
        let mut prev = session.prev_cpu_sample.lock().ok();
        let prev_val = prev.as_deref().copied().flatten();
        let (telemetry, next_sample) = parse_telemetry_with_delta(&stdout, rtt_ms, prev_val);
        if let (Some(slot), Some(sample)) = (prev.as_deref_mut(), next_sample) {
            *slot = Some(sample);
        }
        telemetry
    };

    if telemetry.available || !telemetry.os_name.is_empty() {
        session.set_remote_shell_kind(RemoteShellKind::Posix);
        return Ok(telemetry);
    }

    if let Ok((_wcode, wout, _werr, wrtt)) =
        session.exec_command_with_rtt(WINDOWS_PROBE_SCRIPT, 5).await
    {
        let win = parse_windows_probe_output(&wout, wrtt);
        if !win.os_name.is_empty() || win.desktop_protocol.is_some() {
            session.set_remote_shell_kind(RemoteShellKind::Windows);
            return Ok(win);
        }
    }

    session.set_remote_shell_kind(RemoteShellKind::Unsupported);
    Ok(telemetry)
}

pub fn parse_windows_probe_output(stdout: &str, rtt_ms: u64) -> ServerTelemetry {
    let mut t = ServerTelemetry {
        rtt_ms,
        ..Default::default()
    };
    let mut rdp_port: Option<u16> = None;
    let mut vnc_port: Option<u16> = None;

    for raw_line in stdout.lines() {
        let line = raw_line.trim();
        if let Some((k, v)) = line.split_once('=') {
            let v = v.trim();
            if !v.is_empty() {
                match k.trim() {
                    "OS" => t.os_name = v.to_string(),
                    "HOST" => t.hostname = v.to_string(),
                    _ => {}
                }
            }
            continue;
        }
        if !line.to_ascii_uppercase().contains("LISTENING") {
            continue;
        }
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 || !cols[0].eq_ignore_ascii_case("TCP") {
            continue;
        }
        if let Some(port_str) = cols[1].rsplit(':').next() {
            if let Ok(port) = port_str.parse::<u16>() {
                match port {
                    3389 => rdp_port = Some(3389),
                    5900 => vnc_port = Some(5900),
                    5901 | 5902 if vnc_port.is_none() => vnc_port = Some(port),
                    _ => {}
                }
            }
        }
    }

    if let Some(port) = rdp_port {
        t.desktop_protocol = Some("rdp".into());
        t.desktop_port = Some(port);
    } else if let Some(port) = vnc_port {
        t.desktop_protocol = Some("vnc".into());
        t.desktop_port = Some(port);
    }
    if t.os_name.eq_ignore_ascii_case("Windows") {
        t.desktop_env_available = true;
    }
    t
}

pub fn parse_telemetry_output(stdout: &str, rtt_ms: u64) -> ServerTelemetry {
    parse_telemetry_with_delta(stdout, rtt_ms, None).0
}

fn parse_telemetry_with_delta(
    stdout: &str,
    rtt_ms: u64,
    prev_cpu: Option<(u64, u64)>,
) -> (ServerTelemetry, Option<(u64, u64)>) {
    let mut t = ServerTelemetry {
        rtt_ms,
        ..Default::default()
    };
    let mut uptime_secs: Option<u64> = None;
    let mut next_cpu_sample: Option<(u64, u64)> = None;

    for line in stdout.lines() {
        let Some((k, v)) = line.trim().split_once('=') else {
            continue;
        };
        let v = v.trim();
        if v.is_empty() {
            continue;
        }
        match k.trim() {
            "OS" => t.os_name = v.to_string(),
            "HOST" => t.hostname = v.to_string(),
            "CPU_PCT" => {
                if let Ok(pct) = v.parse::<f64>() {
                    if pct.is_finite() {
                        t.cpu_percent = Some(pct.clamp(0.0, 100.0));
                    }
                }
            }
            "CPU_STAT" => {
                let nums: Vec<u64> = v
                    .split_whitespace()
                    .filter_map(|s| s.parse::<u64>().ok())
                    .collect();
                if nums.len() >= 4 {
                    let total: u64 = nums.iter().copied().sum();
                    let idle = nums[3].saturating_add(nums.get(4).copied().unwrap_or(0));
                    next_cpu_sample = Some((total, idle));
                    if let Some((prev_total, prev_idle)) = prev_cpu {
                        let dt = total.saturating_sub(prev_total);
                        let di = idle.saturating_sub(prev_idle);
                        if dt > 0 {
                            let busy = dt.saturating_sub(di);
                            let pct = ((busy as f64) * 100.0 / (dt as f64)).clamp(0.0, 100.0);
                            t.cpu_percent = Some((pct * 10.0).round() / 10.0);
                        }
                    }
                }
            }
            "MEM_TOTAL_MB" => t.mem_total_mb = v.parse::<u64>().ok(),
            "MEM_USED_MB" => t.mem_used_mb = v.parse::<u64>().ok(),
            "DISK_PCT" => t.disk_used_pct = v.parse::<u8>().ok().map(|p| p.min(100)),
            "LOAD" => t.load_1m = Some(v.to_string()),
            "UPTIME_SECS" => uptime_secs = v.parse::<u64>().ok(),
            "DESKTOP_PROTO" => {
                let lower = v.to_ascii_lowercase();
                if lower == "rdp" || lower == "vnc" {
                    t.desktop_protocol = Some(lower);
                }
            }
            "DESKTOP_PORT" => {
                if let Ok(port) = v.parse::<u16>() {
                    if port > 0 {
                        t.desktop_port = Some(port);
                    }
                }
            }
            "DESKTOP_ENV" => {
                t.desktop_env_available = v == "1" || v.eq_ignore_ascii_case("true");
            }
            _ => {}
        }
    }

    if let Some(secs) = uptime_secs {
        t.uptime_text = Some(format_uptime(secs));
    }

    t.available = t.cpu_percent.is_some()
        || t.mem_total_mb.is_some()
        || t.disk_used_pct.is_some()
        || t.load_1m.is_some();
    (t, next_cpu_sample)
}

fn format_uptime(secs: u64) -> String {
    let days = secs / 86_400;
    let hours = (secs % 86_400) / 3_600;
    let mins = (secs % 3_600) / 60;
    if days > 0 {
        format!("{days}d {hours}h")
    } else if hours > 0 {
        format!("{hours}h {mins}m")
    } else {
        format!("{mins}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_linux_probe_output() {
        let raw = "\
OS=Linux
HOST=prod-api-01
LOAD=0.42
UPTIME_SECS=1213200
MEM_TOTAL_MB=16384
MEM_USED_MB=4280
CPU_PCT=14.6
DISK_PCT=48
";
        let t = parse_telemetry_output(raw, 19);
        assert!(t.available);
        assert_eq!(t.rtt_ms, 19);
        assert_eq!(t.os_name, "Linux");
        assert_eq!(t.hostname, "prod-api-01");
        assert_eq!(t.cpu_percent, Some(14.6));
        assert_eq!(t.mem_total_mb, Some(16384));
        assert_eq!(t.mem_used_mb, Some(4280));
        assert_eq!(t.disk_used_pct, Some(48));
        assert_eq!(t.load_1m.as_deref(), Some("0.42"));
        assert_eq!(t.uptime_text.as_deref(), Some("14d 1h"));
    }

    #[test]
    fn computes_linux_cpu_delta_without_remote_sleep() {
        let s1 = "OS=Linux\nHOST=n1\nCPU_STAT=100 0 50 850 0 0 0\nMEM_TOTAL_MB=4096\nMEM_USED_MB=1024\n";
        let (t1, sample1) = parse_telemetry_with_delta(s1, 3, None);
        assert!(t1.available);
        assert_eq!(t1.rtt_ms, 3);
        assert_eq!(t1.cpu_percent, None);
        assert_eq!(sample1, Some((1000, 850)));

        let s2 = "OS=Linux\nHOST=n1\nCPU_STAT=130 0 70 900 0 0 0\nMEM_TOTAL_MB=4096\nMEM_USED_MB=1024\n";
        let (t2, sample2) = parse_telemetry_with_delta(s2, 2, sample1);
        assert_eq!(t2.rtt_ms, 2);
        // dt = 100, di = 50 => busy = 50 => 50.0%
        assert_eq!(t2.cpu_percent, Some(50.0));
        assert_eq!(sample2, Some((1100, 900)));
    }

    #[test]
    fn parses_detected_remote_desktop_listener_and_gui_env() {
        let raw = "\
OS=Linux
HOST=ubuntu-workstation
MEM_TOTAL_MB=16384
MEM_USED_MB=4096
DESKTOP_PROTO=vnc
DESKTOP_PORT=5900
DESKTOP_ENV=1
";
        let t = parse_telemetry_output(raw, 12);
        assert!(t.available);
        assert_eq!(t.desktop_protocol.as_deref(), Some("vnc"));
        assert_eq!(t.desktop_port, Some(5900));
        assert!(t.desktop_env_available);
    }

    #[test]
    fn parses_windows_netstat_rdp_listener() {
        let raw = "\
OS=Windows\r
HOST=DESKTOP-TULU199\r
  TCP    0.0.0.0:22             0.0.0.0:0              LISTENING       3672\r
  TCP    0.0.0.0:3389           0.0.0.0:0              LISTENING       1968\r
  TCP    [::]:3389              [::]:0                 LISTENING       1968\r
";
        let t = parse_windows_probe_output(raw, 28);
        assert_eq!(t.os_name, "Windows");
        assert_eq!(t.hostname, "DESKTOP-TULU199");
        assert_eq!(t.rtt_ms, 28);
        assert_eq!(t.desktop_protocol.as_deref(), Some("rdp"));
        assert_eq!(t.desktop_port, Some(3389));
        assert!(t.desktop_env_available);
    }
}
