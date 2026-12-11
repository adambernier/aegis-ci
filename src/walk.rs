use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};

use ignore::WalkBuilder;
use thiserror::Error;

pub const DEFAULT_MAX_FILE_SIZE: u64 = 5 * 1024 * 1024;
pub const DEFAULT_BINARY_SNIFF_BYTES: usize = 8192;

#[derive(Debug, Error)]
pub enum WalkError {
    #[error("scan target does not exist: {0}")]
    TargetNotFound(PathBuf),
    #[error("failed to read metadata for {path}: {source}")]
    Metadata {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
}

#[derive(Debug, Clone)]
pub struct WalkOptions {
    pub max_file_size: u64,
    pub binary_sniff_bytes: usize,
    pub excludes: Vec<String>,
}

impl Default for WalkOptions {
    fn default() -> Self {
        Self {
            max_file_size: DEFAULT_MAX_FILE_SIZE,
            binary_sniff_bytes: DEFAULT_BINARY_SNIFF_BYTES,
            excludes: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WalkedFile {
    pub abs_path: PathBuf,
    pub rel_path: String,
    pub size: u64,
}

#[derive(Debug, Default)]
pub struct WalkResult {
    pub files: Vec<WalkedFile>,
    pub skipped_binary: usize,
    pub skipped_too_large: usize,
    pub warnings: Vec<String>,
}

pub fn walk_repo(root: &Path, opts: &WalkOptions) -> Result<WalkResult, WalkError> {
    if !root.exists() {
        return Err(WalkError::TargetNotFound(root.to_path_buf()));
    }

    let root_meta = fs::metadata(root).map_err(|source| WalkError::Metadata {
        path: root.to_path_buf(),
        source,
    })?;

    let mut result = WalkResult::default();

    if root_meta.is_file() {
        let rel = root
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| normalize_path(root));
        inspect_file(root, rel, root_meta.len(), opts, &mut result);
        return Ok(result);
    }

    let walker = WalkBuilder::new(root)
        .hidden(false)
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .require_git(false)
        .filter_entry(|entry| {
            let is_git_dir =
                entry.file_name() == ".git" && entry.file_type().is_some_and(|ft| ft.is_dir());
            !is_git_dir
        })
        .build();

    for entry in walker {
        let entry = match entry {
            Ok(e) => e,
            Err(err) => {
                result.warnings.push(format!("walk warning: {err}"));
                continue;
            }
        };

        if !entry.file_type().is_some_and(|ft| ft.is_file()) {
            continue;
        }

        let path = entry.path();
        let meta = match entry.metadata() {
            Ok(m) => m,
            Err(err) => {
                result
                    .warnings
                    .push(format!("metadata warning for {}: {err}", path.display()));
                continue;
            }
        };

        let rel = path
            .strip_prefix(root)
            .map(normalize_path)
            .unwrap_or_else(|_| normalize_path(path));

        if is_excluded(&rel, &opts.excludes) {
            continue;
        }

        inspect_file(path, rel, meta.len(), opts, &mut result);
    }

    result.files.sort_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Ok(result)
}

fn inspect_file(
    path: &Path,
    rel_path: String,
    size: u64,
    opts: &WalkOptions,
    result: &mut WalkResult,
) {
    if size > opts.max_file_size {
        result.skipped_too_large += 1;
        return;
    }

    if has_binary_extension(path) {
        result.skipped_binary += 1;
        return;
    }

    match is_binary_file(path, opts.binary_sniff_bytes) {
        Ok(true) => {
            result.skipped_binary += 1;
        }
        Ok(false) => {
            result.files.push(WalkedFile {
                abs_path: path.to_path_buf(),
                rel_path,
                size,
            });
        }
        Err(err) => {
            result
                .warnings
                .push(format!("read warning for {}: {err}", path.display()));
        }
    }
}

/// Known binary document, media, font, archive, model-weight, and compiled file extensions.
/// Some formats (notably PDF and Adobe Illustrator) start with pure ASCII headers (`%PDF-`)
/// and otherwise slip past initial-chunk NUL-byte sniffing.
pub fn has_binary_extension(path: &Path) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    matches!(
        ext.to_ascii_lowercase().as_str(),
        "pdf"
            | "ai"
            | "eps"
            | "psd"
            | "png"
            | "jpg"
            | "jpeg"
            | "gif"
            | "webp"
            | "ico"
            | "bmp"
            | "tiff"
            | "tif"
            | "avif"
            | "heic"
            | "mp3"
            | "mp4"
            | "wav"
            | "ogg"
            | "flac"
            | "webm"
            | "mov"
            | "avi"
            | "mkv"
            | "woff"
            | "woff2"
            | "ttf"
            | "otf"
            | "eot"
            | "zip"
            | "gz"
            | "tgz"
            | "bz2"
            | "xz"
            | "zst"
            | "7z"
            | "rar"
            | "tar"
            | "jar"
            | "war"
            | "ear"
            | "class"
            | "pyc"
            | "pyo"
            | "so"
            | "dylib"
            | "dll"
            | "exe"
            | "bin"
            | "o"
            | "a"
            | "lib"
            | "wasm"
            | "sqlite"
            | "sqlite3"
            | "db"
            | "parquet"
            | "arrow"
            | "feather"
            | "pickle"
            | "pkl"
            | "pt"
            | "pth"
            | "onnx"
            | "safetensors"
            | "gguf"
            | "docx"
            | "xlsx"
            | "pptx"
            | "odt"
            | "ods"
            | "odp"
            | "dmg"
            | "deb"
            | "rpm"
            | "apk"
            | "ipa"
    )
}

pub fn is_binary_bytes(bytes: &[u8]) -> bool {
    bytes.contains(&0) || bytes.starts_with(b"%PDF-")
}

fn is_binary_file(path: &Path, sniff_bytes: usize) -> std::io::Result<bool> {
    let file = File::open(path)?;
    let mut buf = Vec::with_capacity(sniff_bytes.min(8192));
    file.take(sniff_bytes as u64).read_to_end(&mut buf)?;
    Ok(is_binary_bytes(&buf))
}

pub fn matches_path_prefix(rel_path: &str, raw_pattern: &str) -> bool {
    let norm_path = rel_path.trim().replace('\\', "/");
    let norm_path = norm_path.trim_start_matches("./");
    let pat = raw_pattern.trim().replace('\\', "/");
    let pat = pat.trim_start_matches("./").trim_end_matches('/');
    if pat.is_empty() {
        return false;
    }
    norm_path == pat
        || norm_path
            .strip_prefix(pat)
            .is_some_and(|rest| rest.starts_with('/'))
}

fn is_excluded(rel_path: &str, excludes: &[String]) -> bool {
    excludes
        .iter()
        .any(|raw| matches_path_prefix(rel_path, raw))
}

fn normalize_path(path: &Path) -> String {
    path.components()
        .filter_map(|c| match c {
            std::path::Component::CurDir => None,
            other => Some(other.as_os_str().to_string_lossy().into_owned()),
        })
        .collect::<Vec<_>>()
        .join("/")
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn scans_hidden_configs_while_skipping_git_gitignore_binary_and_large_files() {
        let dir = TempDir::new().expect("tempdir");
        let root = dir.path();

        fs::write(root.join(".gitignore"), "ignored.txt\n").unwrap();
        fs::write(root.join("ignored.txt"), "should be ignored").unwrap();
        fs::write(root.join("README.md"), "# hello\n").unwrap();
        fs::write(root.join(".cursorrules"), "be helpful\n").unwrap();

        fs::create_dir_all(root.join(".github/workflows")).unwrap();
        fs::write(root.join(".github/workflows/ci.yml"), "name: CI\n").unwrap();

        fs::create_dir_all(root.join(".git")).unwrap();
        fs::write(root.join(".git/config"), "[core]\n").unwrap();

        fs::write(root.join("image.bin"), [0x89, 0x50, 0x4E, 0x47, 0x00, 0x01]).unwrap();
        fs::write(root.join("doc.pdf"), b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n").unwrap();
        fs::write(root.join("big.txt"), "a".repeat(256)).unwrap();

        fs::create_dir_all(root.join("excluded/sub")).unwrap();
        fs::write(root.join("excluded/sub/secret.md"), "skip me\n").unwrap();

        let opts = WalkOptions {
            max_file_size: 128,
            binary_sniff_bytes: 64,
            excludes: vec!["excluded".to_string()],
        };
        let res = walk_repo(root, &opts).expect("walk succeeds");

        let rels: Vec<&str> = res.files.iter().map(|f| f.rel_path.as_str()).collect();
        assert_eq!(
            rels,
            vec![
                ".cursorrules",
                ".github/workflows/ci.yml",
                ".gitignore",
                "README.md",
            ]
        );
        assert_eq!(res.skipped_binary, 2);
        assert_eq!(res.skipped_too_large, 1);
        assert!(res.warnings.is_empty());
    }

    #[test]
    fn walks_single_file_target() {
        let dir = TempDir::new().expect("tempdir");
        let file = dir.path().join("AGENTS.md");
        fs::write(&file, "Follow repo conventions.\n").unwrap();

        let res = walk_repo(&file, &WalkOptions::default()).expect("walk single file");
        assert_eq!(res.files.len(), 1);
        assert_eq!(res.files[0].rel_path, "AGENTS.md");
    }

    #[test]
    fn errors_on_missing_target() {
        let err = walk_repo(
            Path::new("/nonexistent/aegis-ci-path"),
            &WalkOptions::default(),
        )
        .expect_err("should fail");
        assert!(matches!(err, WalkError::TargetNotFound(_)));
    }
}
