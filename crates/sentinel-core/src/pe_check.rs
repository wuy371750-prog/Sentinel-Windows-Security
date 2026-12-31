//! 纯 Rust 轻量 PE 静态启发式检查（零额外依赖）。
//! 识别：高熵节（疑似加壳/加密）、同时具备可写+可执行权限的节（RWX）、异常大的尾部附加数据（Overlay）。

const IMAGE_SCN_MEM_EXECUTE: u32 = 0x2000_0000;
const IMAGE_SCN_MEM_WRITE: u32 = 0x8000_0000;

#[derive(Debug, Default, Clone)]
pub struct PeSummary {
    pub is_pe: bool,
    pub is_64bit: bool,
    pub sections: usize,
    pub rwx_sections: Vec<String>,
    pub high_entropy_sections: Vec<(String, f64)>,
    pub overlay_bytes: usize,
    pub warnings: Vec<String>,
}

fn read_u16_le(data: &[u8], off: usize) -> Option<u16> {
    let b = data.get(off..off + 2)?;
    Some(u16::from_le_bytes([b[0], b[1]]))
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut h = 0.0;
    for c in counts {
        if c > 0 {
            let p = (c as f64) / len;
            h -= p * p.log2();
        }
    }
    h
}

pub fn analyze_pe(data: &[u8]) -> PeSummary {
    let mut out = PeSummary::default();
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return out;
    }
    let Some(pe_off_u32) = read_u32_le(data, 0x3C) else {
        return out;
    };
    let pe_off = pe_off_u32 as usize;
    if data.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return out;
    }
    let Some(num_sections) = read_u16_le(data, pe_off + 6) else {
        return out;
    };
    let Some(opt_size) = read_u16_le(data, pe_off + 20) else {
        return out;
    };
    let opt_off = pe_off + 24;
    let opt_magic = read_u16_le(data, opt_off).unwrap_or(0);

    out.is_pe = true;
    out.is_64bit = opt_magic == 0x20B;
    out.sections = num_sections as usize;

    let sec_table = opt_off + opt_size as usize;
    let mut max_end = 0usize;

    for i in 0..(num_sections as usize).min(96) {
        let off = sec_table + i * 40;
        let Some(name_raw) = data.get(off..off + 8) else {
            break;
        };
        let name_end = name_raw.iter().position(|&b| b == 0).unwrap_or(8);
        let name = String::from_utf8_lossy(&name_raw[..name_end]).to_string();

        let raw_size = read_u32_le(data, off + 16).unwrap_or(0) as usize;
        let raw_ptr = read_u32_le(data, off + 20).unwrap_or(0) as usize;
        let chars = read_u32_le(data, off + 36).unwrap_or(0);

        if (chars & IMAGE_SCN_MEM_WRITE) != 0 && (chars & IMAGE_SCN_MEM_EXECUTE) != 0 {
            out.rwx_sections.push(name.clone());
        }

        if raw_size > 0 {
            if let Some(end) = raw_ptr.checked_add(raw_size) {
                if end <= data.len() {
                    max_end = max_end.max(end);
                    let sec_bytes = &data[raw_ptr..end];
                    // 仅对 >= 4KB 的节计算熵，避免小节噪音
                    if sec_bytes.len() >= 4096 {
                        let e = shannon_entropy(sec_bytes);
                        if e >= 7.35 {
                            out.high_entropy_sections.push((name.clone(), e));
                        }
                    }
                }
            }
        }
    }

    if max_end > 0 && data.len() > max_end {
        out.overlay_bytes = data.len() - max_end;
    }

    if !out.rwx_sections.is_empty() {
        out.warnings.push(format!(
            "PE 含可写且可执行节 (RWX): {}，常见于加壳/注入器",
            out.rwx_sections.join(", ")
        ));
    }
    if !out.high_entropy_sections.is_empty() {
        let desc: Vec<String> = out
            .high_entropy_sections
            .iter()
            .map(|(n, e)| format!("{n}({e:.2})"))
            .collect();
        out.warnings.push(format!(
            "PE 存在高熵节（疑似压缩/加密/加壳）: {}",
            desc.join(", ")
        ));
    }
    if out.overlay_bytes > 8 * 1024 * 1024 {
        out.warnings.push(format!(
            "PE 含较大尾部附加数据 (Overlay): {} MB",
            out.overlay_bytes / (1024 * 1024)
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entropy_zero_and_high() {
        let zeros = vec![0u8; 4096];
        assert!(shannon_entropy(&zeros) < 0.01);
        let ramp: Vec<u8> = (0..4096).map(|i| (i % 256) as u8).collect();
        assert!(shannon_entropy(&ramp) > 7.99);
    }

    #[test]
    fn non_pe_returns_false() {
        assert!(!analyze_pe(b"hello world").is_pe);
    }
}
