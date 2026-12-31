//! 扫描结果缓存：按 (路径, 大小, 修改时间, 规则版本) 跳过未变化的干净文件。
//! 实时监控若没有缓存，每次打开系统 DLL 都全量扫描会导致系统严重卡顿。
use std::collections::HashMap;
use std::fs;
use std::path::Path;
use std::time::UNIX_EPOCH;

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CacheKey {
    pub path: String,
    pub size: u64,
    pub mtime_nanos: u64,
    pub rules_epoch: u64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedVerdict {
    Clean,
    Suspicious,
    Malicious,
}

/// Windows 路径不区分大小写；含换行的路径无法按行保存，不缓存。
fn normalize(path: &Path) -> Option<String> {
    let full = fs::canonicalize(path).ok()?;
    let text = full.to_str()?;
    if text.contains(['\r', '\n']) {
        return None;
    }
    Some(if cfg!(windows) {
        text.to_lowercase()
    } else {
        text.to_string()
    })
}

pub struct ScanCache {
    map: HashMap<CacheKey, CachedVerdict>,
    max_entries: usize,
    rules_epoch: u64,
}

impl ScanCache {
    pub fn new(max_entries: usize, rules_epoch: u64) -> Self {
        Self {
            map: HashMap::new(),
            max_entries: max_entries.max(16),
            rules_epoch,
        }
    }

    pub fn bump_rules_epoch(&mut self) {
        self.rules_epoch = self.rules_epoch.wrapping_add(1);
        self.map.clear();
    }

    pub fn make_key(&self, path: &Path) -> Option<CacheKey> {
        let meta = fs::metadata(path).ok()?;
        if !meta.is_file() {
            return None;
        }
        let mtime_nanos = meta
            .modified()
            .ok()?
            .duration_since(UNIX_EPOCH)
            .ok()?
            .as_nanos() as u64;
        Some(CacheKey {
            path: normalize(path)?,
            size: meta.len(),
            mtime_nanos,
            rules_epoch: self.rules_epoch,
        })
    }

    /// 读取上次保存的干净记录。版本不符（规则、哈希库或记忆有变化）或损坏时从空缓存开始。
    pub fn load(file: &Path, max_entries: usize, rules_epoch: u64) -> Self {
        let mut cache = Self::new(max_entries, rules_epoch);
        let Ok(text) = fs::read_to_string(file) else {
            return cache;
        };
        let mut lines = text.lines();
        if lines.next() != Some(rules_epoch.to_string().as_str()) {
            return cache;
        }
        for line in lines {
            let mut f = line.splitn(3, '\t');
            if let (Some(Ok(size)), Some(Ok(mtime_nanos)), Some(path)) =
                (f.next().map(str::parse), f.next().map(str::parse), f.next())
            {
                cache.insert(
                    CacheKey {
                        path: path.to_string(),
                        size,
                        mtime_nanos,
                        rules_epoch,
                    },
                    CachedVerdict::Clean,
                );
            }
        }
        cache
    }

    /// 只保存干净结果；先写临时文件再替换。
    pub fn save(&self, file: &Path) -> std::io::Result<()> {
        let mut text = format!("{}\n", self.rules_epoch);
        for (k, v) in &self.map {
            if *v == CachedVerdict::Clean {
                text.push_str(&format!("{}\t{}\t{}\n", k.size, k.mtime_nanos, k.path));
            }
        }
        let temp = file.with_extension("tmp");
        fs::write(&temp, text)?;
        fs::rename(temp, file)
    }

    pub fn get(&self, key: &CacheKey) -> Option<CachedVerdict> {
        self.map.get(key).copied()
    }

    pub fn insert(&mut self, key: CacheKey, verdict: CachedVerdict) {
        if self.map.len() >= self.max_entries {
            // 简单有界淘汰：满时清理一半，避免引入额外依赖
            let drop_n = self.max_entries / 2;
            let keys: Vec<CacheKey> = self.map.keys().take(drop_n).cloned().collect();
            for k in keys {
                self.map.remove(&k);
            }
        }
        self.map.insert(key, verdict);
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_evicts_and_invalidates() {
        let mut c = ScanCache::new(16, 1);
        for i in 0..20 {
            let k = CacheKey {
                path: format!("c:\\test\\f{i}.exe"),
                size: 100,
                mtime_nanos: i,
                rules_epoch: 1,
            };
            c.insert(k, CachedVerdict::Clean);
        }
        assert!(c.len() <= 16);
        c.bump_rules_epoch();
        assert!(c.is_empty());
    }
}
