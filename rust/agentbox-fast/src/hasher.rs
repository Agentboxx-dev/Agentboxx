//! Parallel, symlink-safe workspace hashing matching `agentbox.workspace.workspace_hash`.

use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::{self, File};
use std::io::{self, Read};
use std::path::{Path, PathBuf};

pub const RACY_NS: i128 = 2_000_000_000;
pub type CacheEntry = (u64, i128, i128, String);

enum WalkItem {
    Line(String),
    NeedHash {
        full: String,
        rel: String,
        size: u64,
        mtime_ns: i128,
    },
}

fn mtime_ns_from_meta(meta: &fs::Metadata) -> i128 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        (meta.mtime() as i128) * 1_000_000_000 + (meta.mtime_nsec() as i128)
    }
    #[cfg(not(unix))]
    {
        use std::time::UNIX_EPOCH;
        meta.modified()
            .ok()
            .and_then(|t| t.duration_since(UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as i128)
            .unwrap_or(0)
    }
}

fn sha256_file(path: &Path) -> io::Result<String> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

fn rel_posix(root: &Path, full: &Path) -> String {
    let rel = full.strip_prefix(root).unwrap_or(full);
    rel.iter()
        .map(|c| c.to_string_lossy())
        .collect::<Vec<_>>()
        .join("/")
}

fn push_entry(
    full: &Path,
    rel: String,
    max_file_bytes: u64,
    cache_in: Option<&HashMap<String, CacheEntry>>,
    seen: &mut HashMap<String, CacheEntry>,
    items: &mut Vec<WalkItem>,
) {
    let full_str = full.to_string_lossy().into_owned();
    let Ok(st) = fs::symlink_metadata(full) else {
        items.push(WalkItem::Line(format!("X:{rel}\n")));
        return;
    };
    let ft = st.file_type();
    if ft.is_symlink() {
        let target = fs::read_link(full)
            .map(|p| p.to_string_lossy().into_owned())
            .unwrap_or_else(|_| "?".into());
        items.push(WalkItem::Line(format!("L:{rel}:{target}\n")));
        return;
    }
    if !ft.is_file() {
        items.push(WalkItem::Line(format!("S:{rel}\n")));
        return;
    }
    let size = st.len();
    let mtime_ns = mtime_ns_from_meta(&st);
    if size > max_file_bytes {
        items.push(WalkItem::Line(format!("B:{rel}:{size}:{mtime_ns}\n")));
        return;
    }
    if let Some(cache) = cache_in {
        if let Some(cached) = cache.get(&full_str) {
            if cached.0 == size && cached.1 == mtime_ns && cached.1 + RACY_NS <= cached.2 {
                items.push(WalkItem::Line(format!("F:{rel}:{}\n", cached.3)));
                seen.insert(full_str, cached.clone());
                return;
            }
        }
    }
    items.push(WalkItem::NeedHash {
        full: full_str,
        rel,
        size,
        mtime_ns,
    });
}

fn walk_dir(
    dir: &Path,
    root: &Path,
    ignore: &HashSet<String>,
    max_file_bytes: u64,
    cache_in: Option<&HashMap<String, CacheEntry>>,
    seen: &mut HashMap<String, CacheEntry>,
    items: &mut Vec<WalkItem>,
) {
    let Ok(rd) = fs::read_dir(dir) else {
        return;
    };
    let mut symlink_dirs: Vec<(String, PathBuf)> = Vec::new();
    let mut subdirs: Vec<(String, PathBuf)> = Vec::new();
    let mut files: Vec<(String, PathBuf)> = Vec::new();

    for entry in rd.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        let ft = match entry.file_type() {
            Ok(t) => t,
            Err(_) => {
                files.push((name, path));
                continue;
            }
        };
        if ft.is_symlink() {
            let target_is_dir = fs::metadata(&path).map(|m| m.is_dir()).unwrap_or(false);
            if target_is_dir {
                if !ignore.contains(&name) {
                    symlink_dirs.push((name, path));
                }
            } else {
                files.push((name, path));
            }
        } else if ft.is_dir() {
            if !ignore.contains(&name) {
                subdirs.push((name, path));
            }
        } else {
            files.push((name, path));
        }
    }

    symlink_dirs.sort_by(|a, b| a.0.cmp(&b.0));
    files.sort_by(|a, b| a.0.cmp(&b.0));
    subdirs.sort_by(|a, b| a.0.cmp(&b.0));

    for (_, p) in symlink_dirs {
        let rel = rel_posix(root, &p);
        push_entry(&p, rel, max_file_bytes, cache_in, seen, items);
    }
    for (_, p) in files {
        let rel = rel_posix(root, &p);
        push_entry(&p, rel, max_file_bytes, cache_in, seen, items);
    }
    for (_, p) in subdirs {
        walk_dir(&p, root, ignore, max_file_bytes, cache_in, seen, items);
    }
}

pub fn workspace_hash_impl(
    root: &Path,
    ignore: &HashSet<String>,
    max_file_bytes: u64,
    now_ns: i128,
    cache_in: Option<&HashMap<String, CacheEntry>>,
) -> (String, HashMap<String, CacheEntry>) {
    let mut seen: HashMap<String, CacheEntry> = HashMap::new();
    let mut items: Vec<WalkItem> = Vec::new();
    walk_dir(
        root,
        root,
        ignore,
        max_file_bytes,
        cache_in,
        &mut seen,
        &mut items,
    );

    let to_hash: Vec<(usize, &str, &str, u64, i128)> = items
        .iter()
        .enumerate()
        .filter_map(|(i, item)| match item {
            WalkItem::NeedHash {
                full,
                rel,
                size,
                mtime_ns,
            } => Some((i, full.as_str(), rel.as_str(), *size, *mtime_ns)),
            WalkItem::Line(_) => None,
        })
        .collect();

    type HashedEntry<'a> = (usize, String, Option<(&'a str, u64, i128, String)>);
    let hashed: Vec<HashedEntry<'_>> = to_hash
        .par_iter()
        .map(
            |&(idx, full, rel, size, mtime_ns)| match sha256_file(Path::new(full)) {
                Ok(digest) => (
                    idx,
                    format!("F:{rel}:{digest}\n"),
                    Some((full, size, mtime_ns, digest)),
                ),
                Err(_) => (idx, format!("X:{rel}\n"), None),
            },
        )
        .collect();

    let mut resolved: HashMap<usize, String> = HashMap::with_capacity(hashed.len());
    for (idx, line, entry_opt) in hashed {
        resolved.insert(idx, line);
        if let Some((full, size, mtime_ns, digest)) = entry_opt {
            seen.insert(full.to_string(), (size, mtime_ns, now_ns, digest));
        }
    }

    let mut final_hasher = Sha256::new();
    for (idx, item) in items.iter().enumerate() {
        match item {
            WalkItem::Line(line) => final_hasher.update(line.as_bytes()),
            WalkItem::NeedHash { .. } => {
                if let Some(line) = resolved.get(&idx) {
                    final_hasher.update(line.as_bytes());
                }
            }
        }
    }
    let hex_digest = hex::encode(final_hasher.finalize());
    (hex_digest[..16].to_string(), seen)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hashes_files_consistently_and_tracks_changes() {
        let dir = std::env::temp_dir().join(format!("agentbox_fast_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(dir.join("sub")).unwrap();
        fs::write(dir.join("a.txt"), b"hello").unwrap();
        fs::write(dir.join("sub/b.txt"), b"world").unwrap();

        let ignore = HashSet::new();
        let (h1, seen1) = workspace_hash_impl(&dir, &ignore, 5 * 1024 * 1024, 10_000_000_000, None);
        let (h2, _) = workspace_hash_impl(&dir, &ignore, 5 * 1024 * 1024, 10_000_000_000, None);
        assert_eq!(h1, h2);
        assert_eq!(seen1.len(), 2);

        fs::write(dir.join("a.txt"), b"hello!").unwrap();
        let (h3, _) = workspace_hash_impl(&dir, &ignore, 5 * 1024 * 1024, 10_000_000_000, None);
        assert_ne!(h1, h3);
        let _ = fs::remove_dir_all(&dir);
    }
}
