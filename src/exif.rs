use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ExifInspection {
    pub is_jpeg: bool,
    pub has_exif: bool,
    pub has_gps: bool,
    pub has_gps_coordinates: bool,
    pub gps_tag_count: usize,
    pub metadata_segments: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StripExifResult {
    pub path: String,
    pub had_exif: bool,
    pub had_gps: bool,
    pub bytes_before: usize,
    pub bytes_after: usize,
    pub bytes_removed: usize,
    pub stripped: bool,
}

fn read_u16(buf: &[u8], off: usize, little_endian: bool) -> Option<u16> {
    let bytes = buf.get(off..off + 2)?;
    Some(if little_endian {
        u16::from_le_bytes([bytes[0], bytes[1]])
    } else {
        u16::from_be_bytes([bytes[0], bytes[1]])
    })
}

fn read_u32(buf: &[u8], off: usize, little_endian: bool) -> Option<u32> {
    let bytes = buf.get(off..off + 4)?;
    Some(if little_endian {
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    } else {
        u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
    })
}

fn parse_exif_tiff(tiff: &[u8], info: &mut ExifInspection) {
    if tiff.len() < 8 {
        return;
    }
    let little_endian = match &tiff[0..2] {
        b"II" => true,
        b"MM" => false,
        _ => return,
    };
    if read_u16(tiff, 2, little_endian) != Some(0x002A) {
        return;
    }
    let Some(ifd0_off) = read_u32(tiff, 4, little_endian).map(|v| v as usize) else {
        return;
    };
    let Some(entry_count) = read_u16(tiff, ifd0_off, little_endian) else {
        return;
    };

    for i in 0..(entry_count as usize) {
        let entry_off = ifd0_off + 2 + i * 12;
        if entry_off + 12 > tiff.len() {
            break;
        }
        let Some(tag) = read_u16(tiff, entry_off, little_endian) else {
            break;
        };
        if tag == 0x8825 {
            // GPS Info IFD Pointer
            info.has_gps = true;
            if let Some(gps_off) = read_u32(tiff, entry_off + 8, little_endian).map(|v| v as usize)
            {
                if let Some(gps_count) = read_u16(tiff, gps_off, little_endian) {
                    info.gps_tag_count = gps_count as usize;
                    for j in 0..(gps_count as usize) {
                        let g_off = gps_off + 2 + j * 12;
                        if g_off + 12 > tiff.len() {
                            break;
                        }
                        if let Some(g_tag) = read_u16(tiff, g_off, little_endian) {
                            // 0x0001 GPSLatitudeRef, 0x0002 GPSLatitude, 0x0003 GPSLongitudeRef, 0x0004 GPSLongitude
                            if matches!(g_tag, 0x0001 | 0x0002 | 0x0003 | 0x0004) {
                                info.has_gps_coordinates = true;
                            }
                        }
                    }
                }
            }
        }
    }
}

/// Pure-Rust zero-dependency JPEG APP1 EXIF & GPS Tag (0x8825) inspector.
pub fn inspect_jpeg_bytes(data: &[u8]) -> ExifInspection {
    let mut info = ExifInspection::default();
    if data.len() < 4 || data[0] != 0xFF || data[1] != 0xD8 {
        return info;
    }
    info.is_jpeg = true;

    let mut pos = 2usize;
    while pos + 1 < data.len() {
        // Advance to next 0xFF marker prefix
        if data[pos] != 0xFF {
            pos += 1;
            continue;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            break;
        }
        let marker = data[pos];
        pos += 1;

        // EOI or SOS (Start of Scan: compressed entropy stream follows)
        if marker == 0xD9 || marker == 0xDA {
            break;
        }
        // Standalone markers without length
        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            continue;
        }

        if pos + 2 > data.len() {
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            break;
        }
        let payload = &data[pos + 2..pos + seg_len];

        match marker {
            0xE1 => {
                if payload.starts_with(b"Exif\0\0") {
                    info.has_exif = true;
                    info.metadata_segments.push("APP1(Exif)".to_string());
                    parse_exif_tiff(&payload[6..], &mut info);
                } else {
                    info.metadata_segments.push("APP1(XMP/Other)".to_string());
                }
            }
            0xED => {
                info.metadata_segments.push("APP13(IPTC)".to_string());
            }
            0xFE => {
                info.metadata_segments.push("COM".to_string());
            }
            _ => {}
        }

        pos += seg_len;
    }

    info
}

/// Losslessly strips APP1 (Exif/XMP), APP13 (IPTC), and COM segments from a JPEG
/// without touching compressed pixel data or ICC color profiles.
pub fn strip_jpeg_exif_bytes(data: &[u8]) -> Result<(Vec<u8>, ExifInspection), String> {
    let inspection = inspect_jpeg_bytes(data);
    if !inspection.is_jpeg {
        return Err("File is not a valid JPEG image (missing FF D8 SOI header)".to_string());
    }

    let mut out = Vec::with_capacity(data.len());
    out.extend_from_slice(&[0xFF, 0xD8]);

    let mut pos = 2usize;
    while pos + 1 < data.len() {
        let seg_start = pos;
        if data[pos] != 0xFF {
            // Unexpected non-marker before SOS; preserve remainder safely
            out.extend_from_slice(&data[pos..]);
            break;
        }
        while pos < data.len() && data[pos] == 0xFF {
            pos += 1;
        }
        if pos >= data.len() {
            out.extend_from_slice(&data[seg_start..]);
            break;
        }
        let marker = data[pos];
        pos += 1;

        if marker == 0xDA || marker == 0xD9 {
            // SOS or EOI: preserve marker + entire remaining bitstream verbatim
            out.extend_from_slice(&data[seg_start..]);
            break;
        }

        if marker == 0x00 || marker == 0x01 || (0xD0..=0xD8).contains(&marker) {
            out.extend_from_slice(&[0xFF, marker]);
            continue;
        }

        if pos + 2 > data.len() {
            out.extend_from_slice(&data[seg_start..]);
            break;
        }
        let seg_len = u16::from_be_bytes([data[pos], data[pos + 1]]) as usize;
        if seg_len < 2 || pos + seg_len > data.len() {
            return Err(format!(
                "Malformed JPEG segment 0xFF{:02X} (invalid length {})",
                marker, seg_len
            ));
        }

        let seg_end = pos + seg_len;
        let should_strip = matches!(marker, 0xE1 | 0xED | 0xFE);
        if !should_strip {
            out.push(0xFF);
            out.push(marker);
            out.extend_from_slice(&data[pos..seg_end]);
        }

        pos = seg_end;
    }

    Ok((out, inspection))
}

pub fn strip_exif_file(path: &Path) -> Result<StripExifResult, String> {
    let raw = fs::read(path)
        .map_err(|e| format!("Failed to read {}: {}", path.display(), e))?;
    let bytes_before = raw.len();
    let (cleaned, inspection) = strip_jpeg_exif_bytes(&raw)
        .map_err(|e| format!("{}: {}", path.display(), e))?;
    let bytes_after = cleaned.len();
    let bytes_removed = bytes_before.saturating_sub(bytes_after);
    let stripped = bytes_removed > 0;

    if stripped {
        let tmp = path.with_extension("safepush.tmp");
        fs::write(&tmp, &cleaned)
            .map_err(|e| format!("Failed to write temp file {}: {}", tmp.display(), e))?;
        fs::rename(&tmp, path)
            .map_err(|e| format!("Failed to replace {}: {}", path.display(), e))?;
    }

    Ok(StripExifResult {
        path: path.display().to_string(),
        had_exif: inspection.has_exif,
        had_gps: inspection.has_gps,
        bytes_before,
        bytes_after,
        bytes_removed,
        stripped,
    })
}
