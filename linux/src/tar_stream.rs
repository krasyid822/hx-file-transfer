use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};

use crate::protocol::FileEntry;
use crate::transfer::{sanitize_relative_path, TransferError};

pub const TAR_BLOCK_SIZE: usize = 512;
pub const SMALL_FILES_TAR_COUNT_THRESHOLD: usize = 10;
pub const SMALL_FILES_TAR_AVG_BYTES: u64 = 1024 * 1024;

/// Returns `true` when there are more than 10 files and their average size is < 1 MB.
pub fn should_use_tar_stream(file_sizes: &[u64]) -> bool {
    if file_sizes.len() <= SMALL_FILES_TAR_COUNT_THRESHOLD {
        return false;
    }
    let total: u64 = file_sizes.iter().sum();
    (total / file_sizes.len() as u64) < SMALL_FILES_TAR_AVG_BYTES
}

/// Computes the exact byte length of an uncompressed POSIX USTAR stream for `files`,
/// including 512-byte headers, 512-byte padded file bodies, and two 512-byte EOF blocks.
pub fn calculate_tar_stream_size(files: &[FileEntry]) -> u64 {
    let mut total = 0u64;
    for f in files {
        total += TAR_BLOCK_SIZE as u64;
        let rem = f.size % TAR_BLOCK_SIZE as u64;
        let padded = if rem == 0 {
            f.size
        } else {
            f.size + (TAR_BLOCK_SIZE as u64 - rem)
        };
        total += padded;
    }
    total + (2 * TAR_BLOCK_SIZE as u64)
}

/// Encodes a 512-byte POSIX USTAR header for a regular file at `relative_path` with `size` bytes.
pub fn encode_ustar_header(relative_path: &str, size: u64) -> Result<[u8; 512], TransferError> {
    let clean_path = relative_path.replace('\\', "/");
    if clean_path.is_empty() || clean_path.starts_with('/') {
        return Err(TransferError::InvalidPath(relative_path.to_string()));
    }

    let (prefix, name) = split_ustar_path(&clean_path)?;
    let mut header = [0u8; TAR_BLOCK_SIZE];

    header[0..name.len()].copy_from_slice(name.as_bytes());
    write_octal(&mut header[100..108], 0o644, 7);
    write_octal(&mut header[108..116], 0, 7);
    write_octal(&mut header[116..124], 0, 7);
    write_octal(&mut header[124..136], size, 11);
    write_octal(&mut header[136..148], 0, 11);

    // Checksum field (148..156) is treated as 8 ASCII spaces during calculation
    header[148..156].fill(b' ');
    header[156] = b'0'; // regular file
    header[257..263].copy_from_slice(b"ustar\0");
    header[263..265].copy_from_slice(b"00");

    if !prefix.is_empty() {
        header[345..345 + prefix.len()].copy_from_slice(prefix.as_bytes());
    }

    let checksum: u32 = header.iter().map(|&b| b as u32).sum();
    let chk_str = format!("{checksum:06o}\0 ");
    header[148..156].copy_from_slice(chk_str.as_bytes());

    Ok(header)
}

fn split_ustar_path(path: &str) -> Result<(&str, &str), TransferError> {
    if path.len() <= 100 {
        return Ok(("", path));
    }
    // Find a '/' split point where prefix <= 155 and name <= 100
    for (idx, ch) in path.char_indices() {
        if ch == '/' {
            let prefix = &path[..idx];
            let name = &path[idx + 1..];
            if !prefix.is_empty() && prefix.len() <= 155 && !name.is_empty() && name.len() <= 100 {
                return Ok((prefix, name));
            }
        }
    }
    Err(TransferError::InvalidPath(format!(
        "path too long for USTAR header: {path}"
    )))
}

fn write_octal(dest: &mut [u8], val: u64, digits: usize) {
    let formatted = format!("{val:0width$o}\0", width = digits);
    let bytes = formatted.as_bytes();
    let copy_len = bytes.len().min(dest.len());
    dest[..copy_len].copy_from_slice(&bytes[..copy_len]);
}

enum ExtractorState {
    ReadingHeader,
    ReadingFile {
        file: File,
        remaining: u64,
        padding: usize,
    },
    SkippingPadding {
        remaining: usize,
    },
    Done,
}

/// Streaming POSIX USTAR extractor that writes extracted files directly to `output_dir`
/// without creating an intermediate `.tar` file on disk.
pub struct TarStreamExtractor {
    output_dir: PathBuf,
    header_buf: [u8; TAR_BLOCK_SIZE],
    header_filled: usize,
    zero_blocks: u8,
    state: ExtractorState,
    extracted_files: Vec<PathBuf>,
}

impl TarStreamExtractor {
    pub fn new(output_dir: PathBuf) -> Self {
        Self {
            output_dir,
            header_buf: [0u8; TAR_BLOCK_SIZE],
            header_filled: 0,
            zero_blocks: 0,
            state: ExtractorState::ReadingHeader,
            extracted_files: Vec::new(),
        }
    }

    pub fn feed(&mut self, mut data: &[u8]) -> Result<(), TransferError> {
        while !data.is_empty() {
            match &mut self.state {
                ExtractorState::Done => {
                    // Ignore any trailing zero bytes after EOF
                    break;
                }
                ExtractorState::ReadingHeader => {
                    let needed = TAR_BLOCK_SIZE - self.header_filled;
                    let take = needed.min(data.len());
                    self.header_buf[self.header_filled..self.header_filled + take]
                        .copy_from_slice(&data[..take]);
                    self.header_filled += take;
                    data = &data[take..];

                    if self.header_filled == TAR_BLOCK_SIZE {
                        self.header_filled = 0;
                        if self.header_buf.iter().all(|&b| b == 0) {
                            self.zero_blocks += 1;
                            if self.zero_blocks >= 2 {
                                self.state = ExtractorState::Done;
                            }
                            continue;
                        }
                        self.zero_blocks = 0;
                        self.process_header()?;
                    }
                }
                ExtractorState::ReadingFile {
                    file,
                    remaining,
                    padding,
                } => {
                    let take = (*remaining).min(data.len() as u64) as usize;
                    if take > 0 {
                        file.write_all(&data[..take])?;
                        *remaining -= take as u64;
                        data = &data[take..];
                    }
                    if *remaining == 0 {
                        file.flush()?;
                        let pad = *padding;
                        self.state = if pad > 0 {
                            ExtractorState::SkippingPadding { remaining: pad }
                        } else {
                            ExtractorState::ReadingHeader
                        };
                    }
                }
                ExtractorState::SkippingPadding { remaining } => {
                    let take = (*remaining).min(data.len());
                    *remaining -= take;
                    data = &data[take..];
                    if *remaining == 0 {
                        self.state = ExtractorState::ReadingHeader;
                    }
                }
            }
        }
        Ok(())
    }

    fn process_header(&mut self) -> Result<(), TransferError> {
        // Verify USTAR checksum
        let expected_chk = parse_octal(&self.header_buf[148..156])? as u32;
        let actual_chk: u32 = self
            .header_buf
            .iter()
            .enumerate()
            .map(|(i, &b)| if (148..156).contains(&i) { b' ' as u32 } else { b as u32 })
            .sum();
        if expected_chk != actual_chk {
            return Err(TransferError::ProtocolViolation(format!(
                "invalid USTAR header checksum: expected {expected_chk}, got {actual_chk}"
            )));
        }

        let name = extract_cstr(&self.header_buf[0..100]);
        let prefix = extract_cstr(&self.header_buf[345..500]);
        let full_rel = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };

        let size = parse_octal(&self.header_buf[124..136])?;
        let typeflag = self.header_buf[156];

        let safe_rel = sanitize_relative_path(Path::new(&full_rel))?;
        let dest_path = self.output_dir.join(&safe_rel);

        if typeflag == b'5' {
            fs::create_dir_all(&dest_path)?;
            self.state = ExtractorState::ReadingHeader;
            return Ok(());
        }

        if let Some(parent) = dest_path.parent() {
            fs::create_dir_all(parent)?;
        }
        let file = File::create(&dest_path)?;
        self.extracted_files.push(dest_path);

        let rem = (size % TAR_BLOCK_SIZE as u64) as usize;
        let padding = if rem == 0 { 0 } else { TAR_BLOCK_SIZE - rem };

        if size == 0 {
            self.state = ExtractorState::ReadingHeader;
        } else {
            self.state = ExtractorState::ReadingFile {
                file,
                remaining: size,
                padding,
            };
        }
        Ok(())
    }

    pub fn finish(self) -> Result<Vec<PathBuf>, TransferError> {
        match self.state {
            ExtractorState::Done | ExtractorState::ReadingHeader => Ok(self.extracted_files),
            _ => Err(TransferError::ProtocolViolation(
                "incomplete USTAR stream".to_string(),
            )),
        }
    }
}

fn extract_cstr(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).to_string()
}

fn parse_octal(bytes: &[u8]) -> Result<u64, TransferError> {
    let s = std::str::from_utf8(bytes)
        .map_err(|_| TransferError::ProtocolViolation("non-UTF8 octal field".to_string()))?
        .trim_matches(|c: char| c == '\0' || c == ' ');
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8)
        .map_err(|e| TransferError::ProtocolViolation(format!("invalid octal '{s}': {e}")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    #[test]
    fn tar_stream_heuristic_thresholds() {
        assert!(!should_use_tar_stream(&vec![1024; 10])); // exactly 10 -> false
        assert!(should_use_tar_stream(&vec![1024; 11])); // 11 small files -> true
        assert!(!should_use_tar_stream(&vec![2 * 1024 * 1024; 12])); // avg >= 1 MB -> false
    }

    #[test]
    fn ustar_roundtrip_multiple_files_and_subdirs() {
        let out_dir = tempdir().expect("tempdir");
        let files = vec![
            ("alpha.txt", b"hello alpha".to_vec()),
            ("nested/dir/beta.bin", vec![0xAB; 1025]),
            ("empty.txt", Vec::new()),
        ];

        let mut stream = Vec::new();
        for (path, data) in &files {
            let hdr = encode_ustar_header(path, data.len() as u64).expect("encode header");
            stream.extend_from_slice(&hdr);
            stream.extend_from_slice(data);
            let rem = data.len() % TAR_BLOCK_SIZE;
            if rem != 0 {
                stream.resize(stream.len() + (TAR_BLOCK_SIZE - rem), 0);
            }
        }
        stream.resize(stream.len() + 2 * TAR_BLOCK_SIZE, 0);

        let entries: Vec<FileEntry> = files
            .iter()
            .enumerate()
            .map(|(i, (p, d))| FileEntry {
                file_id: i as u32,
                relative_path: (*p).to_string(),
                size: d.len() as u64,
            })
            .collect();
        assert_eq!(stream.len() as u64, calculate_tar_stream_size(&entries));

        let mut extractor = TarStreamExtractor::new(out_dir.path().to_path_buf());
        // Feed in irregular chunks to test state machine boundaries
        for chunk in stream.chunks(137) {
            extractor.feed(chunk).expect("feed");
        }
        let extracted = extractor.finish().expect("finish");
        assert_eq!(extracted.len(), 3);

        for (path, data) in &files {
            let actual = fs::read(out_dir.path().join(path)).expect("read extracted");
            assert_eq!(&actual, data);
        }
    }

    #[test]
    fn ustar_rejects_path_traversal() {
        let out_dir = tempdir().expect("tempdir");
        let hdr = encode_ustar_header("../evil.txt", 4).expect("encode header");
        let mut stream = Vec::new();
        stream.extend_from_slice(&hdr);
        stream.extend_from_slice(b"evil");
        stream.resize(stream.len() + (TAR_BLOCK_SIZE - 4) + 2 * TAR_BLOCK_SIZE, 0);

        let mut extractor = TarStreamExtractor::new(out_dir.path().to_path_buf());
        let err = extractor.feed(&stream).expect_err("must reject traversal");
        assert!(matches!(err, TransferError::InvalidPath(_)));
    }
}
