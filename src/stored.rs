// SPDX-License-Identifier: LGPL-2.1-or-later
//! The stored calibration: a fresh calibration that has produced a match,
//! kept in a file so later sessions need no calibration scans, as the Windows
//! driver keeps its `CalibrationData` blob. All integers are little-endian:
//!
//! | Offset | Size | Field |
//! |---|---|---|
//! | 0 | 8 | magic `SYNA0A2C` |
//! | 8 | 2 | format version, 1 |
//! | 10 | 32 | SHA-256 of the factory calibration values |
//! | 42 | 4 | data length n, 13440 |
//! | 46 | n | calibration data (112 lines of 120 bytes) |
//! | 46 + n | 32 | SHA-256 of everything before it |

use std::{
    fs,
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
};

use anyhow::{ensure, Context, Result};
use sha2::{Digest, Sha256};

use crate::tables::{BYTES_PER_LINE, LINES_PER_CALIBRATION_DATA};

const MAGIC: &[u8; 8] = b"SYNA0A2C";
const VERSION: u16 = 1;
const HEADER_LEN: usize = 46;
const DATA_LEN: usize = LINES_PER_CALIBRATION_DATA * BYTES_PER_LINE;
const FILE_LEN: usize = HEADER_LEN + DATA_LEN + 32;

/// The file for calibration `data`, made with the sensor's factory
/// calibration values `factory`
pub fn encode(factory: &[u8], data: &[u8]) -> Vec<u8> {
    let mut file = MAGIC.to_vec();
    file.extend(VERSION.to_le_bytes());
    file.extend_from_slice(&Sha256::digest(factory));
    file.extend((data.len() as u32).to_le_bytes());
    file.extend(data);
    let checksum = Sha256::digest(&file);
    file.extend_from_slice(&checksum);
    file
}

/// The calibration data in `file`, if it is a valid stored calibration for
/// the sensor with the factory calibration values `factory`
pub fn decode(file: &[u8], factory: &[u8]) -> Result<Vec<u8>> {
    let header = file.get(..HEADER_LEN).context("too short")?;
    ensure!(header[..8] == MAGIC[..], "not a stored calibration");
    let version = u16::from_le_bytes([header[8], header[9]]);
    ensure!(
        version == VERSION,
        "format version {version}, expected {VERSION}"
    );
    let len = u32::from_le_bytes(header[42..46].try_into()?) as usize;
    ensure!(
        len == DATA_LEN && file.len() == FILE_LEN,
        "{len} bytes of data in {} bytes, expected {DATA_LEN} in {FILE_LEN}",
        file.len()
    );
    let (body, checksum) = file.split_at(HEADER_LEN + DATA_LEN);
    ensure!(
        Sha256::digest(body).as_slice() == checksum,
        "checksum mismatch"
    );
    ensure!(
        header[10..42] == Sha256::digest(factory)[..],
        "made with other factory calibration values (another sensor?)"
    );
    Ok(body[HEADER_LEN..].to_vec())
}

/// Replaces `path` with `file` atomically (write, sync, rename), so that a
/// crash leaves the old file or the new one. The file gets mode 0600, and a
/// missing parent directory mode 0700.
pub fn write(path: &Path, file: &[u8]) -> Result<()> {
    if let Some(dir) = path.parent() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
    }
    // This process's own temporary file, always created anew: never one
    // another process has open, and never a link someone put in its place
    let mut temporary = path.as_os_str().to_owned();
    temporary.push(format!(".{}.tmp", std::process::id()));
    let mut out = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)?;
    let written = out
        .write_all(file)
        .and_then(|()| out.sync_all())
        .and_then(|()| fs::rename(&temporary, path));
    if written.is_err() {
        // Otherwise it would block this process's next write
        let _ = fs::remove_file(&temporary);
    }
    written?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::{fs, os::unix::fs::PermissionsExt};

    use sha2::{Digest, Sha256};

    use super::*;

    // Synthetic values, not from a sensor
    fn factory() -> Vec<u8> {
        (0..144).map(|k| (k * 7) as u8).collect()
    }

    fn data() -> Vec<u8> {
        (0..112 * 120).map(|k| (k * 31 % 251) as u8).collect()
    }

    /// Recomputes the trailing checksum of a file a test has changed, so
    /// that only the change itself can make it invalid
    fn reseal(mut file: Vec<u8>) -> Vec<u8> {
        let end = file.len() - 32;
        let checksum = Sha256::digest(&file[..end]);
        file[end..].copy_from_slice(&checksum);
        file
    }

    #[test]
    fn encode_lays_out_the_format() {
        let file = encode(&factory(), &data());
        assert_eq!(file.len(), 46 + 13440 + 32);
        assert_eq!(&file[..8], b"SYNA0A2C");
        assert_eq!(file[8..10], [1, 0]);
        assert_eq!(file[10..42], Sha256::digest(factory())[..]);
        assert_eq!(file[42..46], [0x80, 0x34, 0, 0]);
        assert_eq!(file[46..13486], data());
        assert_eq!(file[13486..], Sha256::digest(&file[..13486])[..]);
    }

    #[test]
    fn written_file_reads_back() {
        let dir = std::env::temp_dir().join(format!("syna-00a2-stored-{}", std::process::id()));
        let path = dir.join("state/calibration.bin");
        write(&path, &encode(&factory(), &[0; 13440])).unwrap();
        write(&path, &encode(&factory(), &data())).unwrap();
        let file = fs::read(&path).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        let (file_mode, dir_mode) = (mode(&path), mode(path.parent().unwrap()));
        fs::remove_dir_all(dir).unwrap();
        assert_eq!(decode(&file, &factory()).unwrap(), data());
        assert_eq!(file_mode, 0o600);
        assert_eq!(dir_mode, 0o700);
    }

    #[test]
    fn invalid_files_are_rejected() {
        let good = encode(&factory(), &data());
        assert!(decode(&good, &factory()).is_ok());
        let changed = |at: usize, value: u8| {
            let mut file = good.clone();
            file[at] = value;
            file
        };
        for (what, file) in [
            ("magic", reseal(changed(0, b'X'))),
            ("version", reseal(changed(8, 2))),
            ("length", reseal(changed(42, 0x81))),
            ("header only", good[..46].to_vec()),
            ("one byte short", good[..good.len() - 1].to_vec()),
            ("checksum", changed(100, good[100] ^ 1)),
        ] {
            assert!(decode(&file, &factory()).is_err(), "{what}");
        }
        let mut other = factory();
        other[0] ^= 1;
        assert!(decode(&good, &other).is_err(), "factory hash");
    }
}
