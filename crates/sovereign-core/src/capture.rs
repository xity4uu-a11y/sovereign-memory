use crate::models::{MemoryRecord, SourceType};
use crate::privacy::{ExclusionReason, PrivacyGuard};
use crate::vault::Vault;
use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use tokio::sync::{watch, RwLock};

/// Default maximum Hamming distance (out of 64 bits) treated as an unchanged/static frame.
pub const DEFAULT_DHASH_THRESHOLD: u32 = 4;

#[derive(Debug, Error)]
pub enum CaptureError {
    #[error("screen capture command failed: {0}")]
    CaptureFailed(String),
    #[error("local OCR tool `tesseract` is not available on PATH; install Tesseract for offline screen OCR")]
    OcrUnavailable,
    #[error("local OCR execution failed: {0}")]
    OcrFailed(String),
    #[error("failed to decode image buffer: {0}")]
    ImageDecodeFailed(String),
    #[error("i/o error: {0}")]
    Io(#[from] std::io::Error),
}

/// 8-bit luminance frame used for 64-bit perceptual difference hashing.
#[derive(Debug, Clone)]
pub struct GrayscaleFrame {
    pub width: usize,
    pub height: usize,
    pub pixels: Vec<u8>,
}

impl GrayscaleFrame {
    pub fn new(width: usize, height: usize, pixels: Vec<u8>) -> Result<Self, CaptureError> {
        if width == 0 || height == 0 || pixels.len() != width * height {
            return Err(CaptureError::ImageDecodeFailed(format!(
                "invalid grayscale dimensions {}x{} for {} pixels",
                width,
                height,
                pixels.len()
            )));
        }
        Ok(Self {
            width,
            height,
            pixels,
        })
    }
}

/// Computes a 64-bit perceptual Difference Hash (`dHash`) by box-downsampling the input frame
/// to a `9 x 8` luminance grid and encoding horizontal gradient comparisons (`grid[y][x] > grid[y][x+1]`).
pub fn compute_dhash(frame: &GrayscaleFrame) -> u64 {
    const GRID_W: usize = 9;
    const GRID_H: usize = 8;

    let mut grid = [[0u32; GRID_W]; GRID_H];

    for (gy, row) in grid.iter_mut().enumerate() {
        let y_start = (gy * frame.height) / GRID_H;
        let y_end = (((gy + 1) * frame.height) / GRID_H).max(y_start + 1).min(frame.height);

        for (gx, cell) in row.iter_mut().enumerate() {
            let x_start = (gx * frame.width) / GRID_W;
            let x_end = (((gx + 1) * frame.width) / GRID_W).max(x_start + 1).min(frame.width);

            let mut sum = 0u64;
            let mut count = 0u64;
            for y in y_start..y_end {
                let row_offset = y * frame.width;
                for x in x_start..x_end {
                    sum += u64::from(frame.pixels[row_offset + x]);
                    count += 1;
                }
            }
            *cell = sum.checked_div(count).unwrap_or(0) as u32;
        }
    }

    let mut hash = 0u64;
    let mut bit = 0u32;
    for row in &grid {
        for x in 0..8 {
            if row[x] > row[x + 1] {
                hash |= 1u64 << bit;
            }
            bit += 1;
        }
    }
    hash
}

/// Returns the number of differing bits between two 64-bit perceptual hashes.
pub const fn hamming_distance(a: u64, b: u64) -> u32 {
    (a ^ b).count_ones()
}

/// Stateful deduplicator skipping static/unchanged desktop frames so idle screens
/// consume zero duplicate storage and zero unnecessary OCR cycles.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FrameDeduplicator {
    pub last_hash: Option<u64>,
    pub threshold: u32,
    pub frames_seen: u64,
    pub frames_skipped: u64,
}

impl Default for FrameDeduplicator {
    fn default() -> Self {
        Self::new(DEFAULT_DHASH_THRESHOLD)
    }
}

impl FrameDeduplicator {
    pub const fn new(threshold: u32) -> Self {
        Self {
            last_hash: None,
            threshold,
            frames_seen: 0,
            frames_skipped: 0,
        }
    }

    /// Evaluates `hash` against the previous captured frame.
    /// Returns `(should_capture, distance_opt)`.
    pub fn evaluate(&mut self, hash: u64) -> (bool, Option<u32>) {
        self.frames_seen += 1;
        if let Some(prev) = self.last_hash {
            let dist = hamming_distance(prev, hash);
            if dist <= self.threshold {
                self.frames_skipped += 1;
                return (false, Some(dist));
            }
            self.last_hash = Some(hash);
            return (true, Some(dist));
        }
        self.last_hash = Some(hash);
        (true, None)
    }
}

/// Pure-Rust decoder for uncompressed 24-bit and 32-bit Windows/OS BMP bitmaps.
pub fn decode_bmp_to_grayscale(bytes: &[u8]) -> Result<GrayscaleFrame, CaptureError> {
    if bytes.len() < 54 || &bytes[0..2] != b"BM" {
        return Err(CaptureError::ImageDecodeFailed(
            "not a valid BMP header".to_string(),
        ));
    }
    let pixel_offset = u32::from_le_bytes([bytes[10], bytes[11], bytes[12], bytes[13]]) as usize;
    let width = i32::from_le_bytes([bytes[18], bytes[19], bytes[20], bytes[21]]);
    let raw_height = i32::from_le_bytes([bytes[22], bytes[23], bytes[24], bytes[25]]);
    let bpp = u16::from_le_bytes([bytes[28], bytes[29]]);
    let compression = u32::from_le_bytes([bytes[30], bytes[31], bytes[32], bytes[33]]);

    if width <= 0 || raw_height == 0 {
        return Err(CaptureError::ImageDecodeFailed(
            "non-positive BMP dimensions".to_string(),
        ));
    }
    if compression != 0 || (bpp != 24 && bpp != 32) {
        return Err(CaptureError::ImageDecodeFailed(format!(
            "unsupported BMP format (bpp={bpp}, compression={compression})"
        )));
    }

    let w = width as usize;
    let h = raw_height.unsigned_abs() as usize;
    let top_down = raw_height < 0;
    let bytes_per_pixel = usize::from(bpp / 8);
    let row_stride = (w * bytes_per_pixel).div_ceil(4) * 4;

    if pixel_offset + row_stride * h > bytes.len() {
        return Err(CaptureError::ImageDecodeFailed(
            "truncated BMP pixel array".to_string(),
        ));
    }

    let mut pixels = vec![0u8; w * h];
    for y in 0..h {
        let src_row = if top_down { y } else { h - 1 - y };
        let row_start = pixel_offset + src_row * row_stride;
        for x in 0..w {
            let p = row_start + x * bytes_per_pixel;
            let b = u32::from(bytes[p]);
            let g = u32::from(bytes[p + 1]);
            let r = u32::from(bytes[p + 2]);
            // Standard ITU-R BT.601 luma approximation.
            let luma = (77 * r + 150 * g + 29 * b) >> 8;
            pixels[y * w + x] = luma as u8;
        }
    }

    GrayscaleFrame::new(w, h, pixels)
}

/// Computes a 64-bit `dHash` from an image file on disk. Uses native BMP decoding when the file
/// is a BMP, and falls back to a deterministic 9x8 byte-energy projection for compressed formats.
pub fn compute_dhash_from_file(path: &Path) -> Result<u64, CaptureError> {
    let bytes = std::fs::read(path)?;
    if bytes.len() >= 54 && &bytes[0..2] == b"BM" {
        if let Ok(frame) = decode_bmp_to_grayscale(&bytes) {
            return Ok(compute_dhash(&frame));
        }
    }
    if bytes.is_empty() {
        return Err(CaptureError::ImageDecodeFailed(
            "empty capture image file".to_string(),
        ));
    }
    // Deterministic 9x8 luminance projection fallback for non-BMP captures (e.g. PNG).
    let mut pixels = vec![0u8; 72];
    let chunk_size = (bytes.len() / 72).max(1);
    for (idx, slot) in pixels.iter_mut().enumerate() {
        let start = (idx * chunk_size).min(bytes.len() - 1);
        let end = ((idx + 1) * chunk_size).min(bytes.len());
        let sum: u64 = bytes[start..end].iter().map(|&b| u64::from(b)).sum();
        let len = (end - start).max(1) as u64;
        *slot = (sum / len) as u8;
    }
    let frame = GrayscaleFrame::new(9, 8, pixels)?;
    Ok(compute_dhash(&frame))
}

/// Detected OS screen-capture and local OCR capabilities.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureCapabilities {
    pub os: String,
    pub screen_capture_backend: String,
    pub screen_capture_available: bool,
    pub tesseract_available: bool,
    pub tesseract_version: Option<String>,
}

/// Probes the local machine for native screen-capture tools and local Tesseract OCR.
pub fn probe_environment() -> CaptureCapabilities {
    let os = std::env::consts::OS.to_string();
    let (backend, capture_ok) = match std::env::consts::OS {
        "windows" => ("powershell-system-drawing".to_string(), command_exists("powershell", &["-NoProfile", "-Command", "$PSVersionTable.PSVersion.ToString()"])),
        "macos" => ("screencapture".to_string(), command_exists("screencapture", &["-h"])),
        _ => {
            if command_exists("grim", &["-h"]) {
                ("grim".to_string(), true)
            } else if command_exists("scrot", &["--version"]) {
                ("scrot".to_string(), true)
            } else {
                ("grim/scrot".to_string(), false)
            }
        }
    };

    let tesseract_version = probe_tesseract_version();

    CaptureCapabilities {
        os,
        screen_capture_backend: backend,
        screen_capture_available: capture_ok,
        tesseract_available: tesseract_version.is_some(),
        tesseract_version,
    }
}

fn command_exists(program: &str, args: &[&str]) -> bool {
    Command::new(program).args(args).output().is_ok()
}

fn probe_tesseract_version() -> Option<String> {
    let output = Command::new("tesseract").arg("--version").output().ok()?;
    if !output.status.success() {
        return None;
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    stdout.lines().next().map(|l| l.trim().to_string())
}

/// Metadata produced by a native local screen capture.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureArtifact {
    pub image_path: PathBuf,
    pub app_name: String,
    pub window_title: String,
    pub dhash: u64,
}

/// Captures the primary display to `output_path` using native OS utilities (zero cloud calls).
pub fn capture_screen_to_file(output_path: &Path) -> Result<CaptureArtifact, CaptureError> {
    if let Some(parent) = output_path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }

    let (app_name, window_title) = match std::env::consts::OS {
        "windows" => capture_windows(output_path)?,
        "macos" => capture_macos(output_path)?,
        _ => capture_linux(output_path)?,
    };

    let dhash = compute_dhash_from_file(output_path)?;
    Ok(CaptureArtifact {
        image_path: output_path.to_path_buf(),
        app_name,
        window_title,
        dhash,
    })
}

fn capture_windows(output_path: &Path) -> Result<(String, String), CaptureError> {
    let escaped = output_path.to_string_lossy().replace('\'', "''");
    let script = format!(
        "Add-Type -AssemblyName System.Windows.Forms,System.Drawing; \
         $bounds = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds; \
         $bmp = New-Object System.Drawing.Bitmap($bounds.Width, $bounds.Height); \
         $gfx = [System.Drawing.Graphics]::FromImage($bmp); \
         $gfx.CopyFromScreen($bounds.Location, [System.Drawing.Point]::Empty, $bounds.Size); \
         $bmp.Save('{escaped}', [System.Drawing.Imaging.ImageFormat]::Bmp); \
         $gfx.Dispose(); $bmp.Dispose(); \
         $proc = Get-Process | Where-Object {{ $_.MainWindowTitle -ne '' }} | Select-Object -First 1; \
         if ($proc) {{ Write-Output ($proc.ProcessName + '|' + $proc.MainWindowTitle) }} else {{ Write-Output 'Desktop|Primary Display' }}"
    );

    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .output()
        .map_err(|e| CaptureError::CaptureFailed(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CaptureError::CaptureFailed(stderr.trim().to_string()));
    }

    let meta = String::from_utf8_lossy(&output.stdout);
    Ok(split_app_window(meta.trim()))
}

fn capture_macos(output_path: &Path) -> Result<(String, String), CaptureError> {
    let status = Command::new("screencapture")
        .args(["-x", &output_path.to_string_lossy()])
        .status()
        .map_err(|e| CaptureError::CaptureFailed(e.to_string()))?;

    if !status.success() {
        return Err(CaptureError::CaptureFailed(
            "screencapture exited with non-zero status".to_string(),
        ));
    }

    let meta = Command::new("osascript")
        .args([
            "-e",
            "tell application \"System Events\" to get {name, title of front window} of first application process whose frontmost is true",
        ])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().replace(", ", "|"))
        .unwrap_or_else(|| "Desktop|Primary Display".to_string());

    Ok(split_app_window(&meta))
}

fn capture_linux(output_path: &Path) -> Result<(String, String), CaptureError> {
    let target = output_path.to_string_lossy().to_string();
    let captured = Command::new("grim")
        .arg(&target)
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
        || Command::new("scrot")
            .arg(&target)
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

    if !captured {
        return Err(CaptureError::CaptureFailed(
            "neither `grim` nor `scrot` succeeded in capturing the display".to_string(),
        ));
    }

    let window = Command::new("xdotool")
        .args(["getactivewindow", "getwindowname"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "Primary Display".to_string());

    Ok(("Linux Desktop".to_string(), window))
}

fn split_app_window(raw: &str) -> (String, String) {
    if let Some((app, win)) = raw.split_once('|') {
        let a = app.trim();
        let w = win.trim();
        (
            if a.is_empty() { "Desktop".to_string() } else { a.to_string() },
            if w.is_empty() { "Primary Display".to_string() } else { w.to_string() },
        )
    } else {
        ("Desktop".to_string(), "Primary Display".to_string())
    }
}

/// Output from the local Tesseract OCR bridge.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OcrResult {
    pub text: String,
    pub engine: String,
    pub lang: String,
}

/// Runs local Tesseract OCR (`tesseract <path> stdout --psm 6 -l <lang>`) completely offline.
pub fn run_tesseract_ocr(image_path: &Path, lang: &str) -> Result<OcrResult, CaptureError> {
    if probe_tesseract_version().is_none() {
        return Err(CaptureError::OcrUnavailable);
    }

    let output = Command::new("tesseract")
        .arg(image_path)
        .arg("stdout")
        .args(["--psm", "6", "-l", lang])
        .output()
        .map_err(|e| CaptureError::OcrFailed(e.to_string()))?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(CaptureError::OcrFailed(stderr.trim().to_string()));
    }

    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    Ok(OcrResult {
        text,
        engine: "tesseract-local".to_string(),
        lang: lang.to_string(),
    })
}

/// Outcome of a privacy-checked, dHash-deduplicated screen capture cycle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum CaptureOutcome {
    Captured {
        record: Box<MemoryRecord>,
        dhash: u64,
        hamming_distance: Option<u32>,
        ocr_engine: String,
    },
    SkippedStatic {
        dhash: u64,
        hamming_distance: u32,
        threshold: u32,
    },
    ExcludedByPrivacy {
        app_name: String,
        window_title: String,
        reason: ExclusionReason,
    },
}

/// Processes a captured frame through `PrivacyGuard` BEFORE OCR/indexing, deduplicates via `dHash`,
/// runs PII scrubbing, and produces a ready-to-seal `MemoryRecord`.
pub fn process_captured_frame(
    app_name: &str,
    window_title: &str,
    dhash: u64,
    raw_ocr_text: &str,
    ocr_engine: &str,
    dedup: &mut FrameDeduplicator,
    guard: &PrivacyGuard,
) -> CaptureOutcome {
    // 1. Privacy Guard runs BEFORE any OCR text is indexed or stored.
    if let Some(reason) = guard.should_exclude(app_name, window_title, None) {
        return CaptureOutcome::ExcludedByPrivacy {
            app_name: app_name.to_string(),
            window_title: window_title.to_string(),
            reason,
        };
    }

    // 2. Perceptual dHash deduplication skips unchanged screens.
    let (should_keep, dist) = dedup.evaluate(dhash);
    if !should_keep {
        return CaptureOutcome::SkippedStatic {
            dhash,
            hamming_distance: dist.unwrap_or(0),
            threshold: dedup.threshold,
        };
    }

    // 3. Pre-index PII & secret scrubbing.
    let scrubbed = guard.scrub_text(raw_ocr_text);
    let mut record = MemoryRecord::new(
        SourceType::ScreenOcr,
        Utc::now(),
        app_name,
        window_title,
        window_title,
        scrubbed.cleaned,
        None,
        Some(format!("dhash:0x{dhash:016x}")),
        vec!["screen_ocr".to_string(), ocr_engine.to_string()],
    );
    record.dhash = Some(dhash);
    record.redactions_applied = scrubbed.redactions;

    CaptureOutcome::Captured {
        record: Box::new(record),
        dhash,
        hamming_distance: dist,
        ocr_engine: ocr_engine.to_string(),
    }
}

/// Detects the active foreground application name and window title per OS without capturing pixels.
/// Returns `None` gracefully in headless or CI environments without failing.
pub fn detect_active_window() -> Option<(String, String)> {
    match std::env::consts::OS {
        "windows" => detect_active_window_windows(),
        "macos" => detect_active_window_macos(),
        _ => detect_active_window_linux(),
    }
}

/// Detects the active foreground window title cleanly per OS:
/// - Windows: PowerShell Win32 foreground window (`GetForegroundWindow` / `GetWindowText`) with main-window fallback
/// - macOS: `osascript` frontmost application process and window title
/// - Linux: `xdotool` active window name with `xprop` `_NET_ACTIVE_WINDOW` fallback
///
/// Returns `None` gracefully in headless/CI environments without failing.
pub fn detect_active_window_title() -> Option<String> {
    let (app, title) = detect_active_window()?;
    if title.is_empty() && app.is_empty() {
        return None;
    }
    if app.is_empty()
        || app.eq_ignore_ascii_case("desktop")
        || title
            .to_ascii_lowercase()
            .contains(&app.to_ascii_lowercase())
    {
        Some(if title.is_empty() { app } else { title })
    } else if title.is_empty() {
        Some(app)
    } else {
        Some(format!("{app} - {title}"))
    }
}

fn detect_active_window_windows() -> Option<(String, String)> {
    let script = "\
$ErrorActionPreference = 'SilentlyContinue'; \
$sig = '[DllImport(\"user32.dll\")] public static extern IntPtr GetForegroundWindow(); \
[DllImport(\"user32.dll\", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, System.Text.StringBuilder s, int n); \
[DllImport(\"user32.dll\")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);'; \
$t = Add-Type -MemberDefinition $sig -Name 'SmemFgWin' -Namespace 'SmemWin32' -PassThru; \
if ($t) { \
  $h = $t::GetForegroundWindow(); \
  if ($h -ne [IntPtr]::Zero) { \
    $sb = New-Object System.Text.StringBuilder 512; \
    [void]$t::GetWindowText($h, $sb, 512); \
    $title = $sb.ToString().Trim(); \
    $pidOut = 0; \
    [void]$t::GetWindowThreadProcessId($h, [ref]$pidOut); \
    $proc = if ($pidOut -gt 0) { (Get-Process -Id $pidOut).ProcessName } else { '' }; \
    if ($title -ne '' -or $proc -ne '') { Write-Output ($proc + '|' + $title); exit 0 } \
  } \
}; \
$p = Get-Process | Where-Object { $_.MainWindowHandle -ne 0 -and $_.MainWindowTitle -ne '' } | Select-Object -First 1; \
if ($p) { Write-Output ($p.ProcessName + '|' + $p.MainWindowTitle) }";

    let output = Command::new("powershell")
        .args(["-NoProfile", "-NonInteractive", "-Command", script])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    parse_pipe_window_output(&String::from_utf8_lossy(&output.stdout))
}

fn detect_active_window_macos() -> Option<(String, String)> {
    let output = Command::new("osascript")
        .args([
            "-e",
            "tell application \"System Events\" to get {name, title of front window} of first application process whose frontmost is true",
        ])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let raw = String::from_utf8_lossy(&output.stdout);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((app, title)) = trimmed.split_once(", ") {
        let a = app.trim();
        let t = title.trim();
        if a.is_empty() && t.is_empty() {
            return None;
        }
        return Some((
            if a.is_empty() { "Desktop".to_string() } else { a.to_string() },
            t.to_string(),
        ));
    }
    Some(("macOS".to_string(), trimmed.to_string()))
}

fn detect_active_window_linux() -> Option<(String, String)> {
    if let Ok(output) = Command::new("xdotool")
        .args(["getactivewindow", "getwindowname"])
        .output()
    {
        if output.status.success() {
            let title = String::from_utf8_lossy(&output.stdout).trim().to_string();
            if !title.is_empty() {
                return Some(("Linux Desktop".to_string(), title));
            }
        }
    }

    let root_out = Command::new("xprop")
        .args(["-root", "_NET_ACTIVE_WINDOW"])
        .output()
        .ok()?;
    if !root_out.status.success() {
        return None;
    }
    let win_id = parse_xprop_active_window_id(&String::from_utf8_lossy(&root_out.stdout))?;
    let name_out = Command::new("xprop")
        .args(["-id", &win_id, "WM_NAME"])
        .output()
        .ok()?;
    if !name_out.status.success() {
        return None;
    }
    let title = parse_xprop_wm_name(&String::from_utf8_lossy(&name_out.stdout))?;
    Some(("Linux Desktop".to_string(), title))
}

fn parse_pipe_window_output(raw: &str) -> Option<(String, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some((app, title)) = trimmed.split_once('|') {
        let a = app.trim();
        let t = title.trim();
        if a.is_empty() && t.is_empty() {
            return None;
        }
        Some((
            if a.is_empty() { "Desktop".to_string() } else { a.to_string() },
            t.to_string(),
        ))
    } else {
        Some(("Desktop".to_string(), trimmed.to_string()))
    }
}

fn parse_xprop_active_window_id(raw: &str) -> Option<String> {
    let candidate = raw
        .split_whitespace()
        .rev()
        .find(|tok| tok.starts_with("0x"))?
        .trim_end_matches(',');
    if candidate == "0x0" {
        return None;
    }
    Some(candidate.to_string())
}

fn parse_xprop_wm_name(raw: &str) -> Option<String> {
    let (_, rhs) = raw.split_once('=')?;
    let trimmed = rhs.trim();
    let stripped = trimmed
        .strip_prefix('"')
        .and_then(|s| s.strip_suffix('"'))
        .unwrap_or(trimmed)
        .trim();
    if stripped.is_empty() {
        return None;
    }
    Some(stripped.to_string())
}

/// Configuration for the continuous local screen-capture daemon loop.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CaptureLoopConfig {
    pub interval_secs: u64,
    pub max_frames: Option<usize>,
    pub ocr_lang: String,
    pub dhash_threshold: u32,
}

impl Default for CaptureLoopConfig {
    fn default() -> Self {
        Self {
            interval_secs: 5,
            max_frames: None,
            ocr_lang: "eng".to_string(),
            dhash_threshold: DEFAULT_DHASH_THRESHOLD,
        }
    }
}

/// Telemetry counters returned when `run_capture_loop` finishes cleanly.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CaptureLoopStats {
    pub ticks: usize,
    pub captured: usize,
    pub skipped_static: usize,
    pub skipped_paused: usize,
    pub excluded_by_privacy: usize,
    pub errors: usize,
}

static LOOP_CAPTURE_SEQ: AtomicU64 = AtomicU64::new(1);

/// Captures a single frame from the OS display, runs `PrivacyGuard` + `dHash` dedup BEFORE OCR,
/// invokes local Tesseract OCR, scrubs PII, and deletes the temporary bitmap immediately.
pub fn capture_os_frame_and_process(
    ocr_lang: &str,
    dedup: &mut FrameDeduplicator,
    guard: &PrivacyGuard,
) -> Result<CaptureOutcome, CaptureError> {
    let seq = LOOP_CAPTURE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_img = std::env::temp_dir().join(format!(
        "sovereign-memory-loop-{}-{}.bmp",
        std::process::id(),
        seq
    ));

    let artifact = capture_screen_to_file(&tmp_img)?;

    // Post-capture double-check in case window focus changed during capture.
    if let Some(reason) = guard.should_exclude(&artifact.app_name, &artifact.window_title, None) {
        let _ = std::fs::remove_file(&artifact.image_path);
        return Ok(CaptureOutcome::ExcludedByPrivacy {
            app_name: artifact.app_name,
            window_title: artifact.window_title,
            reason,
        });
    }

    // Deduplicate via dHash BEFORE spending CPU cycles on OCR.
    let (should_keep, dist) = dedup.evaluate(artifact.dhash);
    if !should_keep {
        let _ = std::fs::remove_file(&artifact.image_path);
        return Ok(CaptureOutcome::SkippedStatic {
            dhash: artifact.dhash,
            hamming_distance: dist.unwrap_or(0),
            threshold: dedup.threshold,
        });
    }

    let ocr_res = run_tesseract_ocr(&artifact.image_path, ocr_lang);
    let _ = std::fs::remove_file(&artifact.image_path);

    let (raw_text, ocr_engine) = match ocr_res {
        Ok(res) if !res.text.trim().is_empty() => (res.text, res.engine),
        Ok(_) => (
            format!(
                "Active window snapshot: {} - {}",
                artifact.app_name, artifact.window_title
            ),
            "tesseract-empty-fallback".to_string(),
        ),
        Err(err) => (
            format!(
                "[OCR unavailable locally: {err}] Window captured: {} - {}",
                artifact.app_name, artifact.window_title
            ),
            "offline-metadata-fallback".to_string(),
        ),
    };

    let scrubbed = guard.scrub_text(&raw_text);
    let mut record = MemoryRecord::new(
        SourceType::ScreenOcr,
        Utc::now(),
        &artifact.app_name,
        &artifact.window_title,
        &artifact.window_title,
        scrubbed.cleaned,
        None,
        Some(format!("dhash:0x{:016x}", artifact.dhash)),
        vec!["screen_ocr".to_string(), ocr_engine.clone()],
    );
    record.dhash = Some(artifact.dhash);
    record.redactions_applied = scrubbed.redactions;

    Ok(CaptureOutcome::Captured {
        record: Box::new(record),
        dhash: artifact.dhash,
        hamming_distance: dist,
        ocr_engine,
    })
}

/// Runs the continuous local capture daemon:
/// 1. Inspects active window title against `PrivacyGuard` BEFORE capturing any pixel.
/// 2. Captures -> `dHash` dedup -> local `tesseract` OCR -> PII scrub -> encrypted `.smem` commit.
/// 3. Sleeps cleanly until the next interval and shuts down gracefully on `shutdown` signal.
pub async fn run_capture_loop(
    vault: Arc<RwLock<Vault>>,
    config: CaptureLoopConfig,
    shutdown: watch::Receiver<bool>,
) -> CaptureLoopStats {
    run_capture_loop_with(
        vault,
        config,
        detect_active_window,
        capture_os_frame_and_process,
        shutdown,
    )
    .await
}

/// Testable core implementation of `run_capture_loop` with injectable window-probe and capture callbacks.
pub async fn run_capture_loop_with<W, C>(
    vault: Arc<RwLock<Vault>>,
    config: CaptureLoopConfig,
    mut window_probe: W,
    mut capture_fn: C,
    mut shutdown: watch::Receiver<bool>,
) -> CaptureLoopStats
where
    W: FnMut() -> Option<(String, String)>,
    C: FnMut(&str, &mut FrameDeduplicator, &PrivacyGuard) -> Result<CaptureOutcome, CaptureError>,
{
    let mut stats = CaptureLoopStats::default();
    let mut dedup = FrameDeduplicator::new(config.dhash_threshold);
    let interval = Duration::from_secs(config.interval_secs);

    loop {
        if let Some(max) = config.max_frames {
            if stats.ticks >= max {
                break;
            }
        }
        if *shutdown.borrow() {
            break;
        }

        stats.ticks += 1;

        // Snapshot PrivacyGuard and pause state without holding the vault lock during OS I/O.
        let guard_opt = {
            let v = vault.read().await;
            if !v.is_unlocked() || v.is_capture_paused() {
                None
            } else {
                v.privacy_guard().ok().cloned()
            }
        };

        let Some(guard) = guard_opt else {
            stats.skipped_paused += 1;
            if reached_limit_or_shutdown(&config, &stats, &shutdown) {
                break;
            }
            if wait_interval_or_shutdown(interval, &mut shutdown).await {
                break;
            }
            continue;
        };

        // 1. Pre-capture active-window inspection BEFORE capturing any pixel.
        if let Some((app_name, window_title)) = window_probe() {
            if guard.should_exclude(&app_name, &window_title, None).is_some() {
                stats.excluded_by_privacy += 1;
                if reached_limit_or_shutdown(&config, &stats, &shutdown) {
                    break;
                }
                if wait_interval_or_shutdown(interval, &mut shutdown).await {
                    break;
                }
                continue;
            }
        }

        // 2. Capture -> dHash dedup -> OCR -> PII scrub.
        match capture_fn(&config.ocr_lang, &mut dedup, &guard) {
            Ok(CaptureOutcome::Captured { record, .. }) => {
                let mut v = vault.write().await;
                match v.add_records(vec![*record]) {
                    Ok((inserted, _)) => stats.captured += inserted,
                    Err(_) => stats.errors += 1,
                }
            }
            Ok(CaptureOutcome::SkippedStatic { .. }) => {
                stats.skipped_static += 1;
            }
            Ok(CaptureOutcome::ExcludedByPrivacy { .. }) => {
                stats.excluded_by_privacy += 1;
            }
            Err(_) => {
                stats.errors += 1;
            }
        }

        if reached_limit_or_shutdown(&config, &stats, &shutdown) {
            break;
        }
        if wait_interval_or_shutdown(interval, &mut shutdown).await {
            break;
        }
    }

    stats
}

fn reached_limit_or_shutdown(
    config: &CaptureLoopConfig,
    stats: &CaptureLoopStats,
    shutdown: &watch::Receiver<bool>,
) -> bool {
    if *shutdown.borrow() {
        return true;
    }
    config.max_frames.is_some_and(|max| stats.ticks >= max)
}

async fn wait_interval_or_shutdown(
    interval: Duration,
    shutdown: &mut watch::Receiver<bool>,
) -> bool {
    tokio::select! {
        _ = tokio::time::sleep(interval) => false,
        res = shutdown.changed() => res.is_err() || *shutdown.borrow(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn gradient_frame(width: usize, height: usize, invert: bool, offset: i16) -> GrayscaleFrame {
        let mut pixels = Vec::with_capacity(width * height);
        for y in 0..height {
            for x in 0..width {
                let base = if invert {
                    ((width - 1 - x) * 255 / width.max(1)) as i16
                } else {
                    (x * 255 / width.max(1)) as i16
                };
                let vertical = ((y * 32) / height.max(1)) as i16;
                let v = (base + vertical + offset).clamp(0, 255) as u8;
                pixels.push(v);
            }
        }
        GrayscaleFrame::new(width, height, pixels).unwrap()
    }

    fn build_synthetic_24bit_bmp(width: usize, height: usize) -> Vec<u8> {
        let row_stride = (width * 3).div_ceil(4) * 4;
        let pixel_bytes = row_stride * height;
        let file_size = 54 + pixel_bytes;
        let mut bmp = vec![0u8; file_size];
        bmp[0..2].copy_from_slice(b"BM");
        bmp[2..6].copy_from_slice(&(file_size as u32).to_le_bytes());
        bmp[10..14].copy_from_slice(&54u32.to_le_bytes());
        bmp[14..18].copy_from_slice(&40u32.to_le_bytes());
        bmp[18..22].copy_from_slice(&(width as i32).to_le_bytes());
        bmp[22..26].copy_from_slice(&(height as i32).to_le_bytes());
        bmp[26..28].copy_from_slice(&1u16.to_le_bytes());
        bmp[28..30].copy_from_slice(&24u16.to_le_bytes());

        for y in 0..height {
            let row_start = 54 + y * row_stride;
            for x in 0..width {
                let val = ((x * 255) / width.max(1)) as u8;
                bmp[row_start + x * 3] = val;
                bmp[row_start + x * 3 + 1] = val;
                bmp[row_start + x * 3 + 2] = val;
            }
        }
        bmp
    }

    #[test]
    fn dhash_deduplicator_skips_static_frames_and_captures_changes() {
        let f1 = gradient_frame(90, 80, false, 0);
        let f2_slight = gradient_frame(90, 80, false, 3);
        let f3_distinct = gradient_frame(90, 80, true, 0);

        let h1 = compute_dhash(&f1);
        let h2 = compute_dhash(&f2_slight);
        let h3 = compute_dhash(&f3_distinct);

        assert!(hamming_distance(h1, h2) <= 4);
        assert!(hamming_distance(h1, h3) > 32);

        let mut dedup = FrameDeduplicator::default();
        assert!(dedup.evaluate(h1).0);
        assert!(!dedup.evaluate(h2).0);
        assert_eq!(dedup.frames_skipped, 1);
        assert!(dedup.evaluate(h3).0);
    }

    #[test]
    fn pure_rust_bmp_decoder_computes_dhash() {
        let bmp = build_synthetic_24bit_bmp(36, 32);
        let frame = decode_bmp_to_grayscale(&bmp).expect("bmp decodes");
        assert_eq!(frame.width, 36);
        assert_eq!(frame.height, 32);
        let hash = compute_dhash(&frame);
        // Strictly increasing left-to-right gradient means row[x] <= row[x+1] everywhere -> hash 0.
        assert_eq!(hash, 0);
    }

    #[test]
    fn process_frame_drops_private_windows_before_dedup_or_indexing() {
        let mut dedup = FrameDeduplicator::default();
        let guard = PrivacyGuard::default();

        let outcome = process_captured_frame(
            "1Password",
            "Personal Vault",
            0xAABB_CCDD_1122_3344,
            "sensitive secret should never enter index",
            "tesseract-local",
            &mut dedup,
            &guard,
        );

        assert!(matches!(outcome, CaptureOutcome::ExcludedByPrivacy { .. }));
        assert_eq!(dedup.frames_seen, 0);
    }

    #[test]
    fn probe_environment_runs_cleanly() {
        let caps = probe_environment();
        assert!(!caps.os.is_empty());
        assert!(!caps.screen_capture_backend.is_empty());
    }

    #[test]
    fn active_window_parsers_and_probe_handle_all_os_formats() {
        assert_eq!(
            parse_pipe_window_output("Code|capture.rs - sovereign-memory\r\n"),
            Some(("Code".to_string(), "capture.rs - sovereign-memory".to_string()))
        );
        assert_eq!(parse_pipe_window_output("   \n"), None);
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x4200007"),
            Some("0x4200007".to_string())
        );
        assert_eq!(
            parse_xprop_active_window_id("_NET_ACTIVE_WINDOW(WINDOW): window id # 0x0"),
            None
        );
        assert_eq!(
            parse_xprop_wm_name("WM_NAME(STRING) = \"Firefox - Async Rust\""),
            Some("Firefox - Async Rust".to_string())
        );
        // Should never panic even in headless or non-GUI environments.
        let _ = detect_active_window_title();
    }

    #[tokio::test]
    async fn capture_loop_checks_privacy_before_capture_dedups_static_and_seals_vault() {
        use crate::crypto::KdfParams;
        use std::sync::atomic::AtomicUsize;
        use tempfile::tempdir;

        let dir = tempdir().unwrap();
        let vault_path = dir.path().join("loop.smem");
        let vault = Vault::init(&vault_path, "loop-pass", KdfParams::fast_for_test(), false)
            .expect("vault init");
        let shared = Arc::new(RwLock::new(vault));

        let (_tx, rx) = watch::channel(false);
        let windows = [
            Some(("1Password".to_string(), "Personal Vault".to_string())),
            Some(("VS Code".to_string(), "capture.rs - sovereign-memory".to_string())),
            Some(("VS Code".to_string(), "capture.rs - sovereign-memory".to_string())),
            Some(("Firefox".to_string(), "Async Rust Docs".to_string())),
        ];
        let mut win_idx = 0usize;
        let capture_calls = Arc::new(AtomicUsize::new(0));
        let capture_calls_ref = Arc::clone(&capture_calls);

        let frames = [
            ("VS Code", "capture.rs - sovereign-memory", 0xAAAA_BBBB_0000_0001u64, "fn main() { password=demo_loop_secret }"),
            ("VS Code", "capture.rs - sovereign-memory", 0xAAAA_BBBB_0000_0001u64, "unchanged static frame"),
            ("Firefox", "Async Rust Docs", 0x5555_4444_FFFF_FFFEu64, "Pin<Box<T>> and Tokio work-stealing"),
        ];
        let mut frame_idx = 0usize;

        let stats = run_capture_loop_with(
            Arc::clone(&shared),
            CaptureLoopConfig {
                interval_secs: 0,
                max_frames: Some(4),
                ocr_lang: "eng".to_string(),
                dhash_threshold: 4,
            },
            || {
                let item = windows[win_idx].clone();
                win_idx += 1;
                item
            },
            |_lang, dedup, guard| {
                capture_calls_ref.fetch_add(1, Ordering::SeqCst);
                let (app, win, dhash, text) = frames[frame_idx];
                frame_idx += 1;
                Ok(process_captured_frame(
                    app,
                    win,
                    dhash,
                    text,
                    "mock-ocr",
                    dedup,
                    guard,
                ))
            },
            rx,
        )
        .await;

        assert_eq!(stats.ticks, 4);
        assert_eq!(stats.excluded_by_privacy, 1);
        // Tick 1 was 1Password -> capture callback MUST NOT be called for tick 1 (only ticks 2, 3, 4).
        assert_eq!(capture_calls.load(Ordering::SeqCst), 3);
        assert_eq!(stats.skipped_static, 1);
        assert_eq!(stats.captured, 2);
        assert_eq!(stats.errors, 0);

        // Verify persisted encrypted vault contains both scrubbed records and zero plaintext secrets.
        let reopened = Vault::open(&vault_path, "loop-pass").expect("reopen loop vault");
        let records = reopened.records().unwrap();
        assert_eq!(records.len(), 2);
        assert!(records[0].content.contains("[REDACTED:PASSWORD]"));
        assert!(!records[0].content.contains("demo_loop_secret"));
        assert!(records[1].content.contains("Tokio work-stealing"));
    }
}
