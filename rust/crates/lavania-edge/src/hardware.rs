//! Host hardware discriminator and resource tiering for Liquid AI LFM sidecars and local ASR.

use serde::{Deserialize, Serialize};

const BYTES_PER_GIB: f64 = 1024.0 * 1024.0 * 1024.0;
const FALLBACK_RAM_BYTES: u64 = 8 * 1024 * 1024 * 1024;

/// Hardware memory/compute tier classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum HardwareTier {
    /// Entry-level systems with up to 8 GiB physical RAM.
    S,
    /// Mid-range systems with > 8 GiB and up to 16 GiB physical RAM.
    M,
    /// High-memory hybrid systems with > 16 GiB and < 32 GiB physical RAM (e.g. 24 GiB).
    L,
    /// Workstation-class sovereign systems with >= 32 GiB physical RAM (e.g. 36 GiB M4 Max).
    XL,
}

/// Detected host hardware capabilities and local edge model recommendations.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HardwareProfile {
    pub os: String,
    pub arch: String,
    pub cpu_brand: String,
    pub cpu_cores: usize,
    pub total_ram_gb: f64,
    pub tier: HardwareTier,
    pub recommended_edge_model: String,
    pub recommended_edge_backend: String,
    pub search_cache_mb: usize,
    pub recommended_asr: String,
}

/// Deterministically classify host hardware capabilities into a Lavania execution profile.
///
/// Tier boundaries:
/// - `S`: `total_ram_gb <= 8.0`
/// - `M`: `8.0 < total_ram_gb <= 16.0`
/// - `L`: `16.0 < total_ram_gb < 32.0` (covers 24 GiB systems)
/// - `XL`: `total_ram_gb >= 32.0`
pub fn classify_hardware(
    os: &str,
    arch: &str,
    cpu_brand: &str,
    cpu_cores: usize,
    total_ram_bytes: u64,
) -> HardwareProfile {
    let total_ram_gb = (total_ram_bytes as f64) / BYTES_PER_GIB;
    let tier = if total_ram_gb <= 8.0 {
        HardwareTier::S
    } else if total_ram_gb <= 16.0 {
        HardwareTier::M
    } else if total_ram_gb < 32.0 {
        HardwareTier::L
    } else {
        HardwareTier::XL
    };

    let is_apple_silicon = os.eq_ignore_ascii_case("macos") && arch.eq_ignore_ascii_case("aarch64");
    let (recommended_edge_model, recommended_edge_backend, search_cache_mb) = match tier {
        HardwareTier::S => ("LFM2-350M-Extract-Q4_K_M", "llama-server", 32),
        HardwareTier::M => ("LFM2-350M-Extract-Q4_K_M", "llama-server", 64),
        HardwareTier::L => (
            "LFM2.5-1.2B-Instruct-4bit",
            if is_apple_silicon {
                "mlx-lm"
            } else {
                "llama-server"
            },
            128,
        ),
        HardwareTier::XL => (
            "LFM2.5-1.2B-Instruct-4bit",
            if is_apple_silicon {
                "mlx-lm"
            } else {
                "llama-server"
            },
            256,
        ),
    };

    let recommended_asr = if os.eq_ignore_ascii_case("macos") {
        "apple_speech"
    } else {
        match tier {
            HardwareTier::S => "sherpa_onnx/Moonshine-Tiny",
            HardwareTier::M | HardwareTier::L | HardwareTier::XL => "sherpa_onnx/SenseVoice-Small",
        }
    };

    let normalized_brand = cpu_brand.trim();
    let cpu_brand = if normalized_brand.is_empty() {
        "Unknown".to_string()
    } else {
        normalized_brand.to_string()
    };

    HardwareProfile {
        os: os.to_string(),
        arch: arch.to_string(),
        cpu_brand,
        cpu_cores: cpu_cores.max(1),
        total_ram_gb,
        tier,
        recommended_edge_model: recommended_edge_model.to_string(),
        recommended_edge_backend: recommended_edge_backend.to_string(),
        search_cache_mb,
        recommended_asr: recommended_asr.to_string(),
    }
}

/// Probe the current host machine and return a classified [`HardwareProfile`].
pub fn detect_hardware() -> HardwareProfile {
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let fallback_cores = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    let (cpu_brand, cpu_cores, total_ram_bytes) = probe_platform_hardware(fallback_cores);

    tracing::debug!(
        os = os,
        arch = arch,
        cpu_cores = cpu_cores,
        total_ram_bytes = total_ram_bytes,
        "detected host hardware"
    );

    classify_hardware(os, arch, &cpu_brand, cpu_cores, total_ram_bytes)
}

/// Parse Linux `/proc/meminfo` `MemTotal` entry into bytes.
pub fn parse_proc_meminfo_bytes(meminfo: &str) -> Option<u64> {
    for line in meminfo.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("MemTotal:") {
            let mut parts = rest.split_whitespace();
            let value = parts.next()?.parse::<u64>().ok()?;
            let unit = parts.next().unwrap_or("kB");
            return match unit {
                "kB" | "KB" => value.checked_mul(1024),
                "mB" | "MB" => value.checked_mul(1024 * 1024),
                "gB" | "GB" => value.checked_mul(1024 * 1024 * 1024),
                "B" => Some(value),
                _ => value.checked_mul(1024),
            };
        }
    }
    None
}

/// Parse Linux `/proc/cpuinfo` `model name` or `Hardware` entry into a CPU brand string.
pub fn parse_proc_cpuinfo_brand(cpuinfo: &str) -> Option<String> {
    for line in cpuinfo.lines() {
        if let Some((key, val)) = line.split_once(':') {
            let key = key.trim();
            if key.eq_ignore_ascii_case("model name") || key.eq_ignore_ascii_case("hardware") {
                let brand = val.trim();
                if !brand.is_empty() {
                    return Some(brand.to_string());
                }
            }
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn probe_platform_hardware(fallback_cores: usize) -> (String, usize, u64) {
    let total_ram_bytes = run_sysctl("hw.memsize")
        .and_then(|raw| raw.parse::<u64>().ok())
        .filter(|&bytes| bytes > 0)
        .unwrap_or(FALLBACK_RAM_BYTES);

    let cpu_brand =
        run_sysctl("machdep.cpu.brand_string").unwrap_or_else(|| "Apple Silicon".to_string());

    let cpu_cores = run_sysctl("hw.ncpu")
        .and_then(|raw| raw.parse::<usize>().ok())
        .filter(|&cores| cores > 0)
        .unwrap_or(fallback_cores);

    (cpu_brand, cpu_cores, total_ram_bytes)
}

#[cfg(target_os = "macos")]
fn run_sysctl(key: &str) -> Option<String> {
    let output = std::process::Command::new("sysctl")
        .args(["-n", key])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

#[cfg(target_os = "linux")]
fn probe_platform_hardware(fallback_cores: usize) -> (String, usize, u64) {
    let total_ram_bytes = std::fs::read_to_string("/proc/meminfo")
        .ok()
        .and_then(|content| parse_proc_meminfo_bytes(&content))
        .filter(|&bytes| bytes > 0)
        .unwrap_or(FALLBACK_RAM_BYTES);

    let cpu_brand = std::fs::read_to_string("/proc/cpuinfo")
        .ok()
        .and_then(|content| parse_proc_cpuinfo_brand(&content))
        .unwrap_or_else(|| "Unknown".to_string());

    (cpu_brand, fallback_cores, total_ram_bytes)
}

#[cfg(not(any(target_os = "macos", target_os = "linux")))]
fn probe_platform_hardware(fallback_cores: usize) -> (String, usize, u64) {
    let cpu_brand = std::env::var("PROCESSOR_IDENTIFIER")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| "Unknown".to_string());
    (cpu_brand, fallback_cores, FALLBACK_RAM_BYTES)
}
