use super::ConnectedSshSession;
use crate::Result;
use serde::{Deserialize, Serialize};
use std::time::Instant;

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
}

/// Zero-agent POSIX one-liner probing Linux (/proc + df) or macOS (sysctl + vm_stat + df).
/// Uses standard POSIX sh constructs so it runs silently over a multiplexed exec channel.
const PROBE_SCRIPT: &str = r#"OS=$(uname -s 2>/dev/null || echo unknown)
HOST=$(hostname -s 2>/dev/null || hostname 2>/dev/null || echo unknown)
echo "OS=$OS"
echo "HOST=$HOST"
if [ "$OS" = "Linux" ]; then
  if [ -r /proc/loadavg ]; then
    awk '{print "LOAD="$1}' /proc/loadavg 2>/dev/null
  fi
  if [ -r /proc/uptime ]; then
    awk '{print "UPTIME_SECS="int($1)}' /proc/uptime 2>/dev/null
  fi
  if [ -r /proc/meminfo ]; then
    awk '/^MemTotal:/{t=$2} /^MemAvailable:/{a=$2} /^MemFree:/{f=$2} END{if(t>0){if(a==0)a=f; printf "MEM_TOTAL_MB=%d\nMEM_USED_MB=%d\n", t/1024, (t-a)/1024}}' /proc/meminfo 2>/dev/null
  fi
  if [ -r /proc/stat ]; then
    read -r _ u1 n1 s1 i1 w1 q1 sq1 _ < /proc/stat
    sleep 0.15 2>/dev/null || sleep 1
    read -r _ u2 n2 s2 i2 w2 q2 sq2 _ < /proc/stat
    awk -v u1="$u1" -v n1="$n1" -v s1="$s1" -v i1="$i1" -v w1="$w1" -v q1="$q1" -v sq1="$sq1" \
        -v u2="$u2" -v n2="$n2" -v s2="$s2" -v i2="$i2" -v w2="$w2" -v q2="$q2" -v sq2="$sq2" \
        'BEGIN{t1=u1+n1+s1+i1+w1+q1+sq1; t2=u2+n2+s2+i2+w2+q2+sq2; dt=t2-t1; di=(i2+w2)-(i1+w1); if(dt>0) printf "CPU_PCT=%.1f\n", (dt-di)*100/dt}'
  fi
  df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print "DISK_PCT="$5}'
elif [ "$OS" = "Darwin" ]; then
  sysctl -n vm.loadavg 2>/dev/null | awk '{print "LOAD="$2}'
  BOOT=$(sysctl -n kern.boottime 2>/dev/null | sed -n 's/.*sec = \([0-9]*\).*/\1/p')
  NOW=$(date +%s 2>/dev/null)
  if [ -n "$BOOT" ] && [ -n "$NOW" ]; then
    echo "UPTIME_SECS=$((NOW - BOOT))"
  fi
  MEM_BYTES=$(sysctl -n hw.memsize 2>/dev/null || echo 0)
  if [ "$MEM_BYTES" -gt 0 ] 2>/dev/null; then
    echo "MEM_TOTAL_MB=$((MEM_BYTES / 1048576))"
  fi
  vm_stat 2>/dev/null | awk '/page size of/{gsub(/\./,"",$8); ps=$8} /Pages active:/{gsub(/\./,"",$3); a=$3} /Pages wired down:/{gsub(/\./,"",$4); w=$4} /Pages occupied by compressor:/{gsub(/\./,"",$5); c=$5} END{if(ps>0) printf "MEM_USED_MB=%d\n", (a+w+c)*ps/1048576}'
  NCPUS=$(sysctl -n hw.ncpu 2>/dev/null || echo 1)
  ps -A -o %cpu 2>/dev/null | awk -v c="$NCPUS" 'NR>1{s+=$1} END{if(c>0){v=s/c; if(v>100)v=100; printf "CPU_PCT=%.1f\n", v}}'
  df -P / 2>/dev/null | awk 'NR==2{gsub(/%/,"",$5); print "DISK_PCT="$5}'
fi
"#;

pub async fn poll_server_telemetry(session: &ConnectedSshSession) -> Result<ServerTelemetry> {
    let started = Instant::now();
    let (_code, stdout, _stderr) = session.exec_command(PROBE_SCRIPT, 5).await?;
    let rtt_ms = started.elapsed().as_millis() as u64;
    Ok(parse_telemetry_output(&stdout, rtt_ms))
}

pub fn parse_telemetry_output(stdout: &str, rtt_ms: u64) -> ServerTelemetry {
    let mut t = ServerTelemetry {
        rtt_ms,
        ..Default::default()
    };
    let mut uptime_secs: Option<u64> = None;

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
            "MEM_TOTAL_MB" => t.mem_total_mb = v.parse::<u64>().ok(),
            "MEM_USED_MB" => t.mem_used_mb = v.parse::<u64>().ok(),
            "DISK_PCT" => t.disk_used_pct = v.parse::<u8>().ok().map(|p| p.min(100)),
            "LOAD" => t.load_1m = Some(v.to_string()),
            "UPTIME_SECS" => uptime_secs = v.parse::<u64>().ok(),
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
    t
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
}
