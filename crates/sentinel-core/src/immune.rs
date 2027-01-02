//! 免疫记忆：从用户确认过的威胁中学习（抗体），记住用户信任的文件（耐受）。
//! 只由用户的明确操作写入，扫描本身从不学习，避免误报自我放大。
use crate::quarantine;
use crate::util::{clean, hex};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::path::PathBuf;

const SKETCH: usize = 128;
const MIN_CHUNKS: usize = 32;
pub const SIMILAR: f64 = 0.6;

/// 相似指纹：按内容切块（插入或追加数据只影响附近的块），保留最小的一批块哈希。
pub fn fingerprint(data: &[u8]) -> Vec<u64> {
    let mut gear = [0u64; 256];
    let mut x = 0x9E37_79B9_7F4A_7C15u64;
    for g in gear.iter_mut() {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        *g = x;
    }
    let mut set = BTreeSet::new();
    let (mut roll, mut chunk) = (0u64, 0xcbf2_9ce4_8422_2325u64);
    let mut length = 0;
    for (i, &b) in data.iter().enumerate() {
        roll = (roll << 1).wrapping_add(gear[b as usize]);
        chunk = (chunk ^ b as u64).wrapping_mul(0x100_0000_01b3);
        length += 1;
        if (length >= 16 && roll >> 58 == 0) || length >= 256 || i + 1 == data.len() {
            // 全零等单调填充不能代表任何东西。
            if data[i + 1 - length..=i].iter().any(|&c| c != data[i]) {
                set.insert(chunk);
                if set.len() > SKETCH {
                    set.pop_last();
                }
            }
            chunk = 0xcbf2_9ce4_8422_2325;
            length = 0;
        }
    }
    if set.len() < MIN_CHUNKS {
        return Vec::new(); // 内容太少，相似度不可靠，只用精确哈希。
    }
    set.into_iter().collect()
}

/// 用两个 bottom-k 草图估计 Jaccard 相似度。
fn similarity(a: &[u64], b: &[u64]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let union: BTreeSet<u64> = a.iter().chain(b).copied().collect();
    let sample: Vec<u64> = union.into_iter().take(SKETCH).collect();
    let both = sample
        .iter()
        .filter(|h| a.binary_search(h).is_ok() && b.binary_search(h).is_ok())
        .count();
    both as f64 / sample.len() as f64
}

pub struct Antibody {
    pub label: String,
    print: Vec<u64>,
}

#[derive(Default)]
pub struct Memory {
    pub antibodies: HashMap<String, Antibody>,
    pub trusted: HashMap<String, String>,
}

fn file(name: &str) -> Result<PathBuf, String> {
    Ok(quarantine::base()?.join(name))
}

fn read_lines(name: &str) -> Result<Vec<Vec<String>>, String> {
    match fs::read_to_string(file(name)?) {
        Ok(text) => Ok(text
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| l.split('\t').map(String::from).collect())
            .collect()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(e) => Err(format!("读取免疫记忆 {name} 失败: {e}")),
    }
}

impl Memory {
    /// 文件损坏时报错，不静默丢弃记忆。
    pub fn load() -> Result<Self, String> {
        let mut memory = Memory::default();
        let valid = |h: &str| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit());
        for row in read_lines("immune.txt")? {
            let [hash, label, print] = row.as_slice() else {
                return Err("immune.txt 格式损坏".into());
            };
            let print = print
                .split(',')
                .filter(|s| !s.is_empty())
                .map(|s| u64::from_str_radix(s, 16));
            let mut print = print
                .collect::<Result<Vec<_>, _>>()
                .map_err(|_| "immune.txt 指纹损坏")?;
            print.sort_unstable();
            if !valid(hash) {
                return Err("immune.txt 哈希损坏".into());
            }
            memory.antibodies.insert(
                hash.clone(),
                Antibody {
                    label: clean(label),
                    print,
                },
            );
        }
        for row in read_lines("trusted.txt")? {
            let [hash, label] = row.as_slice() else {
                return Err("trusted.txt 格式损坏".into());
            };
            if !valid(hash) {
                return Err("trusted.txt 哈希损坏".into());
            }
            memory.trusted.insert(hash.clone(), clean(label));
        }
        Ok(memory)
    }

    /// 先写临时文件再替换，中途失败不会毁掉旧记忆。
    fn save(&self) -> Result<(), String> {
        let immune: String = self
            .antibodies
            .iter()
            .map(|(h, a)| {
                let print: Vec<String> = a.print.iter().map(|v| format!("{v:x}")).collect();
                format!("{h}\t{}\t{}\n", a.label, print.join(","))
            })
            .collect();
        let trusted: String = self
            .trusted
            .iter()
            .map(|(h, l)| format!("{h}\t{l}\n"))
            .collect();
        for (name, text) in [("immune.txt", immune), ("trusted.txt", trusted)] {
            let target = file(name)?;
            let temp = target.with_extension("tmp");
            fs::write(&temp, text)
                .and_then(|()| fs::rename(&temp, &target))
                .map_err(|e| format!("保存免疫记忆失败: {e}"))?;
        }
        Ok(())
    }

    /// 返回与数据最相似的抗体（达到阈值时）。
    pub fn variant_of(&self, data: &[u8]) -> Option<(&str, f64)> {
        if self.antibodies.is_empty() {
            return None;
        }
        let print = fingerprint(data);
        self.antibodies
            .values()
            .map(|a| (a.label.as_str(), similarity(&print, &a.print)))
            .filter(|(_, s)| *s >= SIMILAR)
            .max_by(|a, b| a.1.total_cmp(&b.1))
    }
}

pub fn digest(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

pub fn learn(data: &[u8], label: &str) -> Result<(), String> {
    learn_hash(hex(&Sha256::digest(data)), Some(data), label)
}

/// 大文件只记精确哈希（data 为 None），避免整份读入内存。
pub fn learn_hash(hash: String, data: Option<&[u8]>, label: &str) -> Result<(), String> {
    let mut memory = Memory::load()?;
    memory.trusted.remove(&hash);
    let print = data.map(fingerprint).unwrap_or_default();
    let variants = !print.is_empty();
    memory.antibodies.insert(
        hash,
        Antibody {
            label: clean(label).replace('\t', " "),
            print,
        },
    );
    memory.save()?;
    println!(
        "已生成抗体{}",
        if variants {
            "（可识别相似变种）"
        } else {
            "（内容太少，只能识别完全相同的副本）"
        }
    );
    Ok(())
}

/// 撤销抗体；trust 为真时同时记为信任。
pub fn forget(hash: &str, trust: Option<&str>) -> Result<bool, String> {
    let mut memory = Memory::load()?;
    let had = memory.antibodies.remove(hash).is_some();
    if let Some(label) = trust {
        memory
            .trusted
            .insert(hash.to_string(), clean(label).replace('\t', " "));
    } else {
        memory.trusted.remove(hash);
    }
    memory.save()?;
    Ok(had)
}

pub fn show_memory() -> Result<(), String> {
    let memory = Memory::load()?;
    for (hash, a) in &memory.antibodies {
        println!("抗体  {hash}  {}", a.label);
    }
    for (hash, label) in &memory.trusted {
        println!("信任  {hash}  {label}");
    }
    println!(
        "抗体 {} 个，信任 {} 个",
        memory.antibodies.len(),
        memory.trusted.len()
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(seed: u64, n: usize) -> Vec<u8> {
        let mut x = seed;
        (0..n)
            .map(|_| {
                x ^= x << 13;
                x ^= x >> 7;
                x ^= x << 17;
                b'a' + (x % 26) as u8
            })
            .collect()
    }

    #[test]
    fn appended_variant_is_similar_and_unrelated_is_not() {
        let a = text(1, 20_000);
        let mut b = a.clone();
        b.extend(text(2, 1_000));
        assert!(similarity(&fingerprint(&a), &fingerprint(&b)) >= SIMILAR);
        assert!(similarity(&fingerprint(&a), &fingerprint(&text(3, 20_000))) < 0.1);
    }

    #[test]
    fn tiny_or_uniform_data_has_no_fingerprint() {
        assert!(fingerprint(b"short").is_empty());
        assert!(fingerprint(&[0u8; 100_000]).is_empty());
    }
}
