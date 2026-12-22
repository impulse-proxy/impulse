use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
};

use crate::bounded_file::{BoundedFileReadError, read_file_with_limit};

pub const MAX_PEM_DIRECTORY_ENTRIES: usize = 256;
pub const MAX_PEM_DIRECTORY_TOTAL_BYTES: u64 = 16 * 1024 * 1024;
pub const MAX_PEM_DIRECTORY_FILE_BYTES: u64 = 1024 * 1024;

#[derive(Debug)]
pub struct PemDirectoryFile {
    pub path: PathBuf,
    pub bytes: Vec<u8>,
}

pub fn read_pem_directory(
    directory: impl AsRef<Path>,
    field_name: &str,
) -> Result<Vec<PemDirectoryFile>, String> {
    read_pem_directory_with_limits(
        directory.as_ref(),
        field_name,
        MAX_PEM_DIRECTORY_ENTRIES,
        MAX_PEM_DIRECTORY_TOTAL_BYTES,
        MAX_PEM_DIRECTORY_FILE_BYTES,
    )
}

pub(crate) fn read_pem_directory_with_limits(
    directory: &Path,
    field_name: &str,
    max_entries: usize,
    max_total_bytes: u64,
    max_file_bytes: u64,
) -> Result<Vec<PemDirectoryFile>, String> {
    let entries = fs::read_dir(directory).map_err(|err| {
        format!(
            "failed to read {field_name} '{}': {err}",
            directory.display()
        )
    })?;

    let mut pem_paths = Vec::new();
    let mut entry_count = 0usize;
    for entry in entries {
        let entry = entry.map_err(|err| {
            format!(
                "failed to read entry in {field_name} '{}': {err}",
                directory.display()
            )
        })?;
        entry_count = entry_count.saturating_add(1);
        if entry_count > max_entries {
            return Err(format!(
                "{field_name} '{}' exceeds the maximum supported entry count ({max_entries})",
                directory.display()
            ));
        }

        let path = entry.path();
        if path.is_file() && is_pem_like_path(&path) {
            pem_paths.push(path);
        }
    }
    pem_paths.sort();

    let mut total_bytes = 0u64;
    let mut files = Vec::with_capacity(pem_paths.len());
    for path in pem_paths {
        let remaining_bytes = max_total_bytes.saturating_sub(total_bytes);
        let file_limit = max_file_bytes.min(remaining_bytes);
        let bytes = read_file_with_limit(&path, file_limit).map_err(|err| match err {
            BoundedFileReadError::Io(err) => {
                format!("failed to read {field_name} entry '{}': {err}", path.display())
            }
            BoundedFileReadError::NotAFile => {
                format!("{field_name} entry '{}' must be a file", path.display())
            }
            BoundedFileReadError::TooLarge if remaining_bytes < max_file_bytes => format!(
                "{field_name} exceeds the maximum combined PEM size ({max_total_bytes} bytes)"
            ),
            BoundedFileReadError::TooLarge => format!(
                "{field_name} entry '{}' exceeds the maximum supported PEM size ({max_file_bytes} bytes)",
                path.display()
            ),
        })?;
        total_bytes = total_bytes.saturating_add(bytes.len() as u64);
        files.push(PemDirectoryFile { path, bytes });
    }

    Ok(files)
}

fn is_pem_like_path(path: &Path) -> bool {
    matches!(
        path.extension().and_then(OsStr::to_str),
        Some("pem" | "crt" | "cer" | "PEM" | "CRT" | "CER")
    )
}

#[cfg(test)]
mod tests {
    use tempfile::tempdir;

    use super::read_pem_directory_with_limits;

    #[test]
    fn bounded_reader_accepts_directory_at_entry_and_byte_limits() {
        let dir = tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.pem"), b"1234").expect("write pem");
        std::fs::write(dir.path().join("notes.txt"), b"ignored").expect("write note");

        let files = read_pem_directory_with_limits(dir.path(), "ca_dir", 2, 4, 4)
            .expect("directory at limits should load");

        assert_eq!(files.len(), 1);
        assert_eq!(files[0].bytes, b"1234");
    }

    #[test]
    fn bounded_reader_rejects_entry_count_before_collecting_directory() {
        let dir = tempdir().expect("tempdir");
        for index in 0..10 {
            std::fs::write(dir.path().join(format!("note-{index}.txt")), b"note")
                .expect("write note");
        }

        let err = read_pem_directory_with_limits(dir.path(), "ca_dir", 3, 100, 100)
            .expect_err("entry count must be limited");

        assert!(err.contains("maximum supported entry count (3)"));
    }

    #[test]
    fn bounded_reader_rejects_aggregate_pem_size_over_limit() {
        let dir = tempdir().expect("tempdir");
        std::fs::write(dir.path().join("a.pem"), b"123").expect("write first pem");
        std::fs::write(dir.path().join("b.pem"), b"456").expect("write second pem");

        let err = read_pem_directory_with_limits(dir.path(), "ca_dir", 2, 5, 3)
            .expect_err("aggregate byte count must be limited");

        assert!(err.contains("maximum combined PEM size (5 bytes)"));
    }

    #[test]
    fn bounded_reader_rejects_single_pem_over_file_limit() {
        let dir = tempdir().expect("tempdir");
        std::fs::write(dir.path().join("root.pem"), b"12345").expect("write pem");

        let err = read_pem_directory_with_limits(dir.path(), "ca_dir", 1, 100, 4)
            .expect_err("individual file size must be limited");

        assert!(err.contains("maximum supported PEM size (4 bytes)"));
    }
}
