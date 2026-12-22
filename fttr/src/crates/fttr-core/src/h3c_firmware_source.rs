//! Read-only discovery and bounded extraction of HM2004 factory FPGA images.
use flate2::bufread::GzDecoder;
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{self, Cursor, Read},
    path::{Path, PathBuf},
};

pub const FACTORY_OFFSET: usize = 0x0_fffe0;
pub const FACTORY_SIZE: usize = 1024 * 1024;
pub const MAX_IMAGE_SIZE: usize = 8 * 1024 * 1024;
pub const COMPACT_MAGIC: &[u8; 8] = b"H3C-1MiB";
pub const FPGA_MARKER: &[u8; 8] = b"H3CFPGA1";
const FPGA_MARKER_OFFSET: usize = 0x80;
const MIN_COMPRESSED_OFFSET: usize = 0x3000;
pub const FILE_IMAGE: &str = "/lib/firmware/FTTR_TOP.sbit";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    File,
    Factory,
}

#[derive(Clone, Debug)]
pub struct Selection {
    pub source: Source,
    pub path: PathBuf,
    pub image: Vec<u8>,
}

struct FactoryPayload<'a> {
    compressed: &'a [u8],
    raw_len: usize,
}

/// Extracts an embedded firmware image. `None` means the partition is not a
/// compact H3C factory image or that its firmware marker/footer are erased.
pub fn extract_factory_image(partition: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let Some(payload) = factory_payload(partition)? else {
        return Ok(None);
    };
    let mut image = Vec::with_capacity(payload.raw_len);
    decode_gzip_stream(payload, |chunk| {
        image.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(Some(image))
}

/// Streams a validated embedded firmware image in bounded chunks with no full
/// decompressed image allocation and no filesystem staging.
pub fn stream_factory_image(
    partition: &[u8],
    on_chunk: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<Option<usize>> {
    let Some(payload) = factory_payload(partition)? else {
        return Ok(None);
    };
    decode_gzip_stream(payload, on_chunk).map(Some)
}

pub fn stream_factory_path(
    path: &Path,
    on_chunk: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<usize> {
    let Some(partition) = read_factory_partition(path)? else {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "factory FPGA image is absent",
        ));
    };
    stream_factory_image(&partition, on_chunk)?
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "factory FPGA image is absent"))
}

/// Streams a regular FPGA firmware file in bounded 8 KiB chunks.
pub fn stream_file_path(
    path: &Path,
    mut on_chunk: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<usize> {
    inspect_file(path)?;
    let mut file = fs::File::open(path)?;
    let mut buf = [0u8; 8192];
    let mut total = 0usize;
    loop {
        let read = file.read(&mut buf)?;
        if read == 0 {
            break;
        }
        total = total
            .checked_add(read)
            .ok_or_else(|| invalid("FPGA firmware file length overflow"))?;
        if total > MAX_IMAGE_SIZE {
            return Err(invalid("FPGA firmware file exceeds 8 MiB"));
        }
        on_chunk(&buf[..read])?;
    }
    if total == 0 {
        return Err(invalid("FPGA firmware file is empty"));
    }
    Ok(total)
}

fn factory_payload(partition: &[u8]) -> io::Result<Option<FactoryPayload<'_>>> {
    if partition.len() < COMPACT_MAGIC.len() || !partition.starts_with(COMPACT_MAGIC) {
        return Ok(None);
    }
    if partition.len() < FACTORY_SIZE {
        return Err(invalid(
            "compact H3C factory partition is smaller than 1 MiB",
        ));
    }

    let marker = &partition[FPGA_MARKER_OFFSET..FPGA_MARKER_OFFSET + FPGA_MARKER.len()];
    let footer = &partition[FACTORY_OFFSET..FACTORY_OFFSET + 32];
    let marker_erased = marker.iter().all(|byte| *byte == 0xff);
    let footer_erased = footer.iter().all(|byte| *byte == 0xff);
    if marker_erased && footer_erased {
        return Ok(None);
    }
    if marker_erased || marker != FPGA_MARKER || footer_erased {
        return Err(invalid(
            "compact H3C factory FPGA marker/footer is malformed",
        ));
    }
    if &footer[..8] != FPGA_MARKER {
        return Err(invalid("compact H3C factory FPGA footer magic is invalid"));
    }
    if footer[20..32].iter().any(|byte| *byte != 0) {
        return Err(invalid(
            "compact H3C factory FPGA footer reserved bytes are nonzero",
        ));
    }

    let version = u32::from_le_bytes(footer[8..12].try_into().unwrap());
    let compressed_len = u32::from_le_bytes(footer[12..16].try_into().unwrap()) as usize;
    let raw_len = u32::from_le_bytes(footer[16..20].try_into().unwrap()) as usize;
    if version != 1 {
        return Err(invalid("unsupported compact H3C factory FPGA version"));
    }
    if compressed_len == 0
        || compressed_len > FACTORY_OFFSET - MIN_COMPRESSED_OFFSET
        || raw_len == 0
        || raw_len > MAX_IMAGE_SIZE
    {
        return Err(invalid(
            "compact H3C factory FPGA image lengths are invalid or exceed 8 MiB",
        ));
    }

    let compressed_start = FACTORY_OFFSET - compressed_len;
    Ok(Some(FactoryPayload {
        compressed: &partition[compressed_start..FACTORY_OFFSET],
        raw_len,
    }))
}

fn decode_gzip_stream(
    payload: FactoryPayload<'_>,
    mut on_chunk: impl FnMut(&[u8]) -> io::Result<()>,
) -> io::Result<usize> {
    let mut decoder = GzDecoder::new(Cursor::new(payload.compressed));
    let mut chunk = [0u8; 8192];
    let mut decoded_len = 0usize;
    loop {
        let read = decoder.read(&mut chunk)?;
        if read == 0 {
            break;
        }
        decoded_len = decoded_len
            .checked_add(read)
            .ok_or_else(|| invalid("compact H3C factory FPGA image length overflow"))?;
        if decoded_len > payload.raw_len || decoded_len > MAX_IMAGE_SIZE {
            return Err(invalid(
                "compact H3C factory FPGA gzip output exceeds declared bound",
            ));
        }
        on_chunk(&chunk[..read])?;
    }
    let cursor = decoder.into_inner();
    if decoded_len != payload.raw_len {
        return Err(invalid(
            "compact H3C factory FPGA gzip length does not match footer",
        ));
    }
    if cursor.position() != payload.compressed.len() as u64 {
        return Err(invalid("compact H3C factory FPGA gzip has trailing bytes"));
    }
    Ok(decoded_len)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Candidate {
    pub source: Source,
    pub path: PathBuf,
    pub sha256: String,
}

pub fn format_sha256(digest: [u8; 32]) -> String {
    let mut out = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

pub struct Availability {
    pub factory: io::Result<Option<(PathBuf, String)>>,
    pub file: io::Result<(PathBuf, String)>,
}

impl Availability {
    pub fn factory_available(&self) -> bool {
        matches!(&self.factory, Ok(Some(_)))
    }

    pub fn file_available(&self) -> bool {
        self.file.is_ok()
    }

    pub fn resolve(&self, source: fttr_api::FpgaFirmwareSource) -> io::Result<Candidate> {
        let clone_err = |error: &io::Error| io::Error::new(error.kind(), error.to_string());
        match source {
            fttr_api::FpgaFirmwareSource::File => match &self.file {
                Ok((path, sha256)) => Ok(Candidate {
                    source: Source::File,
                    path: path.clone(),
                    sha256: sha256.clone(),
                }),
                Err(error) => Err(clone_err(error)),
            },
            fttr_api::FpgaFirmwareSource::Factory => match &self.factory {
                Ok(Some((path, sha256))) => Ok(Candidate {
                    source: Source::Factory,
                    path: path.clone(),
                    sha256: sha256.clone(),
                }),
                Ok(None) => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "factory FPGA image is absent",
                )),
                Err(error) => Err(clone_err(error)),
            },
            fttr_api::FpgaFirmwareSource::Auto => match &self.factory {
                Ok(Some((path, sha256))) => Ok(Candidate {
                    source: Source::Factory,
                    path: path.clone(),
                    sha256: sha256.clone(),
                }),
                Ok(None) => match &self.file {
                    Ok((path, sha256)) => Ok(Candidate {
                        source: Source::File,
                        path: path.clone(),
                        sha256: sha256.clone(),
                    }),
                    Err(error) => Err(clone_err(error)),
                },
                Err(error) => Err(clone_err(error)),
            },
        }
    }
}

pub fn inspect_availability() -> Availability {
    let file_path = Path::new(FILE_IMAGE);
    Availability {
        factory: inspect_factory(),
        file: hash_file_path(file_path).map(|sha256| (file_path.to_path_buf(), sha256)),
    }
}

pub fn inspect(source: fttr_api::FpgaFirmwareSource) -> io::Result<Candidate> {
    let file_path = Path::new(FILE_IMAGE);
    match source {
        fttr_api::FpgaFirmwareSource::File => Ok(Candidate {
            source: Source::File,
            path: file_path.into(),
            sha256: hash_file_path(file_path)?,
        }),
        fttr_api::FpgaFirmwareSource::Factory => inspect_factory()?
            .map(|(path, sha256)| Candidate {
                source: Source::Factory,
                path,
                sha256,
            })
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "factory FPGA image is absent")),
        fttr_api::FpgaFirmwareSource::Auto => match inspect_factory()? {
            Some((path, sha256)) => Ok(Candidate {
                source: Source::Factory,
                path,
                sha256,
            }),
            None => Ok(Candidate {
                source: Source::File,
                path: file_path.into(),
                sha256: hash_file_path(file_path)?,
            }),
        },
    }
}

fn hash_file_path(path: &Path) -> io::Result<String> {
    let mut hasher = Sha256::new();
    stream_file_path(path, |chunk| {
        hasher.update(chunk);
        Ok(())
    })?;
    Ok(format_sha256(hasher.finalize().into()))
}

fn inspect_file(path: &Path) -> io::Result<()> {
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() || metadata.len() == 0 || metadata.len() > MAX_IMAGE_SIZE as u64 {
        return Err(invalid("FPGA firmware file is empty or exceeds 8 MiB"));
    }
    Ok(())
}

fn inspect_factory() -> io::Result<Option<(PathBuf, String)>> {
    find_factory_partition(factory_devices(), read_factory_partition, |partition| {
        let mut hasher = Sha256::new();
        let found = stream_factory_image(partition, |chunk| {
            hasher.update(chunk);
            Ok(())
        })?;
        Ok(found.map(|_| format_sha256(hasher.finalize().into())))
    })
}

fn find_factory_partition<T>(
    paths: impl IntoIterator<Item = PathBuf>,
    mut read_partition: impl FnMut(&Path) -> io::Result<Option<Vec<u8>>>,
    mut inspect_partition: impl FnMut(&[u8]) -> io::Result<Option<T>>,
) -> io::Result<Option<(PathBuf, T)>> {
    for path in paths {
        let Some(partition) = read_partition(&path)? else {
            continue;
        };
        if let Some(image) = inspect_partition(&partition)? {
            return Ok(Some((path, image)));
        }
    }
    Ok(None)
}

fn read_factory_partition(path: &Path) -> io::Result<Option<Vec<u8>>> {
    let mut file = match fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let mut prefix = [0u8; COMPACT_MAGIC.len()];
    let mut read = 0usize;
    while read < prefix.len() {
        match file.read(&mut prefix[read..])? {
            0 => return Ok(None),
            n => read += n,
        }
    }
    if &prefix != COMPACT_MAGIC {
        return Ok(None);
    }
    let mut partition = vec![0; FACTORY_SIZE];
    partition[..prefix.len()].copy_from_slice(&prefix);
    file.read_exact(&mut partition[prefix.len()..])
        .map_err(|error| {
            if error.kind() == io::ErrorKind::UnexpectedEof {
                invalid("compact H3C factory partition is smaller than 1 MiB")
            } else {
                error
            }
        })?;
    Ok(Some(partition))
}

pub fn factory_present() -> bool {
    match inspect_factory() {
        Ok(Some(_)) => true,
        Ok(None) => false,
        Err(_) => !factory_devices().is_empty(),
    }
}

pub fn discover_factory_image() -> io::Result<Option<(PathBuf, Vec<u8>)>> {
    find_factory_partition(
        factory_devices(),
        read_factory_partition,
        extract_factory_image,
    )
}

fn factory_devices() -> Vec<PathBuf> {
    let mut paths = Vec::new();
    if let Ok(entries) = fs::read_dir("/sys/class/ubi") {
        for entry in entries.flatten() {
            let name = fs::read_to_string(entry.path().join("name")).unwrap_or_default();
            if matches!(name.trim(), "factory" | "H3C-1MiB") {
                if let Some(device) = entry.file_name().to_str() {
                    paths.push(Path::new("/dev").join(device));
                }
            }
        }
    }
    if let Ok(mtd) = fs::read_to_string("/proc/mtd") {
        for line in mtd.lines() {
            if line.contains("\"factory\"") || line.contains("\"H3C-1MiB\"") {
                if let Some(name) = line.split(':').next() {
                    paths.push(Path::new("/dev").join(format!("{name}ro")));
                    paths.push(Path::new("/dev").join(name));
                    if let Some(number) = name.strip_prefix("mtd") {
                        paths.push(Path::new("/dev").join(format!("mtdblock{number}")));
                    }
                }
            }
        }
    }
    paths.dedup();
    paths
}

pub fn select(source: fttr_api::FpgaFirmwareSource) -> io::Result<Selection> {
    let file_path = Path::new(FILE_IMAGE);
    let factory = || {
        discover_factory_image().map(|image| {
            image.map(|(path, image)| Selection {
                source: Source::Factory,
                path,
                image,
            })
        })
    };
    let file = || {
        read_file(file_path).map(|image| Selection {
            source: Source::File,
            path: file_path.into(),
            image,
        })
    };
    resolve_selection(source, factory, file)
}

fn resolve_selection(
    source: fttr_api::FpgaFirmwareSource,
    factory: impl FnOnce() -> io::Result<Option<Selection>>,
    file: impl FnOnce() -> io::Result<Selection>,
) -> io::Result<Selection> {
    match source {
        fttr_api::FpgaFirmwareSource::Auto => match factory()? {
            Some(selection) => Ok(selection),
            None => file(),
        },
        fttr_api::FpgaFirmwareSource::File => file(),
        fttr_api::FpgaFirmwareSource::Factory => factory()?
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "factory FPGA image is absent")),
    }
}

fn read_file(path: &Path) -> io::Result<Vec<u8>> {
    inspect_file(path)?;
    fs::read(path)
}

fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{write::GzEncoder, Compression};
    use std::io::Write;

    fn fixture(raw: &[u8]) -> Vec<u8> {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(raw).unwrap();
        let compressed = encoder.finish().unwrap();
        let mut partition = vec![0xff; FACTORY_SIZE];
        partition[..8].copy_from_slice(COMPACT_MAGIC);
        partition[FPGA_MARKER_OFFSET..FPGA_MARKER_OFFSET + 8].copy_from_slice(FPGA_MARKER);
        let compressed_start = FACTORY_OFFSET - compressed.len();
        partition[compressed_start..FACTORY_OFFSET].copy_from_slice(&compressed);
        let footer = &mut partition[FACTORY_OFFSET..FACTORY_OFFSET + 32];
        footer.fill(0);
        footer[0..8].copy_from_slice(FPGA_MARKER);
        footer[8..12].copy_from_slice(&1u32.to_le_bytes());
        footer[12..16].copy_from_slice(&(compressed.len() as u32).to_le_bytes());
        footer[16..20].copy_from_slice(&(raw.len() as u32).to_le_bytes());
        partition
    }

    #[test]
    fn extracts_synthetic_factory_image_at_footer_relative_offset() {
        let raw = b"synthetic HM2004 FPGA image";
        let partition = fixture(raw);
        assert_eq!(extract_factory_image(&partition).unwrap().unwrap(), raw);
        let mut streamed = Vec::new();
        let count = stream_factory_image(&partition, |chunk| {
            streamed.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap()
        .unwrap();
        assert_eq!(count, raw.len());
        assert_eq!(streamed, raw);

        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let file_path = std::env::temp_dir().join(format!(
            "fttr-fpga-file-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        fs::write(&file_path, raw).unwrap();
        let mut file_streamed = Vec::new();
        let file_count = stream_file_path(&file_path, |chunk| {
            file_streamed.extend_from_slice(chunk);
            Ok(())
        })
        .unwrap();
        let _ = fs::remove_file(&file_path);
        assert_eq!(file_count, raw.len());
        assert_eq!(file_streamed, raw);
    }

    #[test]
    fn small_non_compact_partition_is_ignored_while_truncated_compact_errors() {
        static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
        let base = std::env::temp_dir().join(format!(
            "fttr-fpga-partition-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let non_compact = base.with_extension("other");
        let truncated = base.with_extension("compact");
        fs::write(&non_compact, b"REALFACT").unwrap();
        fs::write(&truncated, COMPACT_MAGIC).unwrap();

        assert!(read_factory_partition(&non_compact).unwrap().is_none());
        assert_eq!(
            read_factory_partition(&truncated).unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let _ = fs::remove_file(&non_compact);
        let _ = fs::remove_file(&truncated);
    }

    #[test]
    fn absent_compact_or_erased_firmware_is_not_corruption() {
        assert!(extract_factory_image(&[0xff; FACTORY_SIZE])
            .unwrap()
            .is_none());
        let mut compact_without_firmware = vec![0xff; FACTORY_SIZE];
        compact_without_firmware[..8].copy_from_slice(COMPACT_MAGIC);
        assert!(extract_factory_image(&compact_without_firmware)
            .unwrap()
            .is_none());
        let mut footer_only_erased = compact_without_firmware.clone();
        footer_only_erased[FPGA_MARKER_OFFSET..FPGA_MARKER_OFFSET + 8].copy_from_slice(FPGA_MARKER);
        assert!(extract_factory_image(&footer_only_erased).is_err());
    }

    #[test]
    fn factory_discovery_is_lazy_and_skips_absent_nodes() {
        let valid = fixture(b"factory image");
        let first = PathBuf::from("valid");
        let later = PathBuf::from("unreadable-later");
        let found = find_factory_partition(
            [first.clone(), later.clone()],
            |path| {
                if path == first {
                    Ok(Some(valid.clone()))
                } else {
                    Err(io::Error::other("must not read after first valid image"))
                }
            },
            extract_factory_image,
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.0, first);
        assert_eq!(found.1, b"factory image");

        let missing = PathBuf::from("missing");
        let found = find_factory_partition(
            [missing, later.clone()],
            |path| {
                if path == later {
                    Ok(Some(valid.clone()))
                } else {
                    Ok(None)
                }
            },
            extract_factory_image,
        )
        .unwrap()
        .unwrap();
        assert_eq!(found.0, later);
        assert_eq!(found.1, b"factory image");
    }

    #[test]
    fn factory_discovery_fails_closed_at_corrupt_matching_partition() {
        let corrupt = PathBuf::from("corrupt");
        let valid = PathBuf::from("valid-later");
        let mut bad = fixture(b"corrupt");
        bad[FACTORY_OFFSET] ^= 1;
        let result = find_factory_partition(
            [corrupt.clone(), valid],
            |path| {
                Ok(Some(if path == corrupt {
                    bad.clone()
                } else {
                    fixture(b"later")
                }))
            },
            extract_factory_image,
        );
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidData);
    }

    #[test]
    fn availability_snapshot_resolves_all_modes_without_rereading() {
        let factory_path = PathBuf::from("/dev/ubi0_4");
        let file_path = PathBuf::from(FILE_IMAGE);
        let factory_hash = "a".repeat(64);
        let file_hash = "b".repeat(64);
        let both = Availability {
            factory: Ok(Some((factory_path.clone(), factory_hash.clone()))),
            file: Ok((file_path.clone(), file_hash.clone())),
        };
        let auto = both.resolve(fttr_api::FpgaFirmwareSource::Auto).unwrap();
        assert_eq!(auto.source, Source::Factory);
        assert_eq!(auto.sha256, factory_hash);
        let file = both.resolve(fttr_api::FpgaFirmwareSource::File).unwrap();
        assert_eq!(file.source, Source::File);
        assert_eq!(file.sha256, file_hash);
        assert_eq!(
            both.resolve(fttr_api::FpgaFirmwareSource::Factory)
                .unwrap()
                .path,
            factory_path
        );

        let absent_factory = Availability {
            factory: Ok(None),
            file: Ok((file_path.clone(), file_hash.clone())),
        };
        assert_eq!(
            absent_factory
                .resolve(fttr_api::FpgaFirmwareSource::Auto)
                .unwrap()
                .source,
            Source::File
        );
        assert!(absent_factory
            .resolve(fttr_api::FpgaFirmwareSource::Factory)
            .is_err());

        let corrupt_factory = Availability {
            factory: Err(invalid("corrupt factory")),
            file: Ok((file_path, file_hash)),
        };
        assert_eq!(
            corrupt_factory
                .resolve(fttr_api::FpgaFirmwareSource::Auto)
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            corrupt_factory
                .resolve(fttr_api::FpgaFirmwareSource::File)
                .unwrap()
                .source,
            Source::File
        );
    }

    #[test]
    fn rejects_malformed_marker_footer_lengths_and_trailing_gzip() {
        let mut bad_marker = fixture(b"abc");
        bad_marker[FPGA_MARKER_OFFSET] ^= 1;
        assert!(extract_factory_image(&bad_marker).is_err());

        let mut bad_reserved = fixture(b"abc");
        bad_reserved[FACTORY_OFFSET + 20] = 1;
        assert!(extract_factory_image(&bad_reserved).is_err());
        let mut bad_footer_magic = fixture(b"abc");
        bad_footer_magic[FACTORY_OFFSET] ^= 1;
        assert!(extract_factory_image(&bad_footer_magic).is_err());

        let mut bad_length = fixture(b"abc");
        bad_length[FACTORY_OFFSET + 12..FACTORY_OFFSET + 16]
            .copy_from_slice(&((FACTORY_OFFSET - MIN_COMPRESSED_OFFSET + 1) as u32).to_le_bytes());
        assert!(extract_factory_image(&bad_length).is_err());
        let mut oversized_raw = fixture(b"abc");
        oversized_raw[FACTORY_OFFSET + 16..FACTORY_OFFSET + 20]
            .copy_from_slice(&((MAX_IMAGE_SIZE + 1) as u32).to_le_bytes());
        assert!(extract_factory_image(&oversized_raw).is_err());
        let mut invalid_gzip = fixture(b"abc");
        let compressed_len = u32::from_le_bytes(
            invalid_gzip[FACTORY_OFFSET + 12..FACTORY_OFFSET + 16]
                .try_into()
                .unwrap(),
        ) as usize;
        invalid_gzip[FACTORY_OFFSET - compressed_len + compressed_len - 8] ^= 1;
        assert!(extract_factory_image(&invalid_gzip).is_err());

        let mut trailing = fixture(b"abc");
        let gzip_len = u32::from_le_bytes(
            trailing[FACTORY_OFFSET + 12..FACTORY_OFFSET + 16]
                .try_into()
                .unwrap(),
        ) as usize;
        let gzip = trailing[FACTORY_OFFSET - gzip_len..FACTORY_OFFSET].to_vec();
        let start = FACTORY_OFFSET - gzip_len - 1;
        trailing[start..start + gzip_len].copy_from_slice(&gzip);
        trailing[start + gzip_len] = 0x7f;
        trailing[FACTORY_OFFSET + 12..FACTORY_OFFSET + 16]
            .copy_from_slice(&((gzip_len + 1) as u32).to_le_bytes());
        assert!(extract_factory_image(&trailing).is_err());
    }

    #[test]
    fn production_resolver_prefers_factory_falls_back_only_when_absent_and_obeys_modes() {
        let factory = || {
            Ok(Some(Selection {
                source: Source::Factory,
                path: PathBuf::from("factory"),
                image: b"factory".to_vec(),
            }))
        };
        let file = || {
            Ok(Selection {
                source: Source::File,
                path: PathBuf::from("file"),
                image: b"file".to_vec(),
            })
        };
        assert_eq!(
            resolve_selection(fttr_api::FpgaFirmwareSource::Auto, factory, file)
                .unwrap()
                .source,
            Source::Factory
        );
        assert_eq!(
            resolve_selection(fttr_api::FpgaFirmwareSource::Auto, || Ok(None), file)
                .unwrap()
                .source,
            Source::File
        );
        let mut compact_without_firmware = vec![0xff; FACTORY_SIZE];
        compact_without_firmware[..8].copy_from_slice(COMPACT_MAGIC);
        assert!(extract_factory_image(&compact_without_firmware)
            .unwrap()
            .is_none());
        let factory_without_firmware = || {
            Ok(
                extract_factory_image(&compact_without_firmware)?.map(|image| Selection {
                    source: Source::Factory,
                    path: PathBuf::from("factory"),
                    image,
                }),
            )
        };
        assert_eq!(
            resolve_selection(
                fttr_api::FpgaFirmwareSource::Auto,
                factory_without_firmware,
                file
            )
            .unwrap()
            .source,
            Source::File
        );
        assert!(resolve_selection(
            fttr_api::FpgaFirmwareSource::Auto,
            || Err(invalid("corrupt factory")),
            file,
        )
        .is_err());
        assert_eq!(
            resolve_selection(
                fttr_api::FpgaFirmwareSource::File,
                || Err(invalid("ignored")),
                file
            )
            .unwrap()
            .source,
            Source::File
        );
        assert!(
            resolve_selection(fttr_api::FpgaFirmwareSource::Factory, || Ok(None), file).is_err()
        );
    }
}
