//! PNG LSB steganography layer (lossless PNG RGB/RGBA, ChaCha20 scatter key).
//!
//! Uses `flate2` + `crc32fast` for native PNG decoding/encoding (color types 0, 2, 3, 4, 6;
//! all 5 PNG scanline filters). Wire format matches Python `nansu/stego.py` byte-for-byte.

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::path::Path;

use flate2::read::ZlibDecoder;
use flate2::write::ZlibEncoder;
use flate2::Compression;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};

use crate::crypto_primitives::ChaCha20Stream;
use crate::modern::MAGIC as SEALED_MAGIC;

pub const FRAME_MAGIC: &[u8; 4] = b"NSG1";
pub const FRAME_HEADER: usize = 8;

const PNG_SIG: [u8; 8] = [137, 80, 78, 71, 13, 10, 26, 10];

#[derive(Debug, Clone)]
pub struct RawImage {
    pub width: usize,
    pub height: usize,
    pub has_alpha: bool,
    /// RGB (3 bpp) or RGBA (4 bpp) pixel bytes in row-major order.
    pub data: Vec<u8>,
}

impl RawImage {
    pub fn bpp(&self) -> usize {
        if self.has_alpha { 4 } else { 3 }
    }

    pub fn channel_slots(&self) -> usize {
        self.width * self.height * 3
    }

    pub fn capacity(&self) -> usize {
        (self.channel_slots() / 8).saturating_sub(FRAME_HEADER)
    }
}

fn paeth(a: u8, b: u8, c: u8) -> u8 {
    let a = a as i32;
    let b = b as i32;
    let c = c as i32;
    let p = a + b - c;
    let pa = (p - a).abs();
    let pb = (p - b).abs();
    let pc = (p - c).abs();
    if pa <= pb && pa <= pc {
        a as u8
    } else if pb <= pc {
        b as u8
    } else {
        c as u8
    }
}

pub fn load_png(path: impl AsRef<Path>) -> Result<RawImage, String> {
    let bytes =
        fs::read(path.as_ref()).map_err(|e| format!("그림 파일을 읽을 수 없습니다: {e}"))?;
    if bytes.len() < 8 || bytes[..8] != PNG_SIG {
        return Err("PNG 형식의 그림 파일이 아닙니다".to_string());
    }
    let mut pos = 8usize;
    let mut width = 0usize;
    let mut height = 0usize;
    let mut color_type = 0u8;
    let mut palette: Vec<[u8; 3]> = Vec::new();
    let mut trns: Vec<u8> = Vec::new();
    let mut idat = Vec::new();

    while pos + 12 <= bytes.len() {
        let len = u32::from_be_bytes(bytes[pos..pos + 4].try_into().unwrap()) as usize;
        let ctype = &bytes[pos + 4..pos + 8];
        if pos + 12 + len > bytes.len() {
            return Err("PNG 청크가 손상되었습니다".to_string());
        }
        let chunk = &bytes[pos + 8..pos + 8 + len];
        match ctype {
            b"IHDR" => {
                if len < 13 {
                    return Err("PNG IHDR가 잘못되었습니다".to_string());
                }
                width = u32::from_be_bytes(chunk[0..4].try_into().unwrap()) as usize;
                height = u32::from_be_bytes(chunk[4..8].try_into().unwrap()) as usize;
                let bit_depth = chunk[8];
                color_type = chunk[9];
                if bit_depth != 8 {
                    return Err(format!("8비트 PNG만 지원합니다 (현재 {bit_depth}비트)"));
                }
                if chunk[12] != 0 {
                    return Err("인터레이스 PNG는 지원하지 않습니다".to_string());
                }
            }
            b"PLTE" => {
                for rgb in chunk.chunks_exact(3) {
                    palette.push([rgb[0], rgb[1], rgb[2]]);
                }
            }
            b"tRNS" => {
                trns.extend_from_slice(chunk);
            }
            b"IDAT" => {
                idat.extend_from_slice(chunk);
            }
            b"IEND" => break,
            _ => {}
        }
        pos += 12 + len;
    }

    let raw_bpp = match color_type {
        0 => 1usize,
        2 => 3,
        3 => 1,
        4 => 2,
        6 => 4,
        _ => return Err(format!("지원하지 않는 PNG 색상 형식: {color_type}")),
    };
    let stride = width * raw_bpp;
    let mut decoder = ZlibDecoder::new(&idat[..]);
    let mut inflated = Vec::with_capacity(height * (stride + 1));
    decoder
        .read_to_end(&mut inflated)
        .map_err(|e| format!("PNG 압축 해제 실패: {e}"))?;
    if inflated.len() < height * (stride + 1) {
        return Err("PNG 이미지 데이터가 부족합니다".to_string());
    }

    let mut scanlines = vec![0u8; height * stride];
    for y in 0..height {
        let filter = inflated[y * (stride + 1)];
        let src = &inflated[y * (stride + 1) + 1..y * (stride + 1) + 1 + stride];
        let row_start = y * stride;
        for x in 0..stride {
            let raw = src[x];
            let a = if x >= raw_bpp {
                scanlines[row_start + x - raw_bpp]
            } else {
                0
            };
            let b = if y > 0 {
                scanlines[(y - 1) * stride + x]
            } else {
                0
            };
            let c = if x >= raw_bpp && y > 0 {
                scanlines[(y - 1) * stride + x - raw_bpp]
            } else {
                0
            };
            scanlines[row_start + x] = match filter {
                0 => raw,
                1 => raw.wrapping_add(a),
                2 => raw.wrapping_add(b),
                3 => raw.wrapping_add((((a as u16) + (b as u16)) / 2) as u8),
                4 => raw.wrapping_add(paeth(a, b, c)),
                _ => return Err(format!("알 수 없는 PNG 필터: {filter}")),
            };
        }
    }

    let has_alpha = color_type == 4 || color_type == 6 || (color_type == 3 && !trns.is_empty());
    let out_bpp = if has_alpha { 4 } else { 3 };
    let mut data = Vec::with_capacity(width * height * out_bpp);

    match color_type {
        2 => data = scanlines,
        6 => data = scanlines,
        0 => {
            for &g in &scanlines {
                data.extend_from_slice(&[g, g, g]);
            }
        }
        4 => {
            for ga in scanlines.chunks_exact(2) {
                data.extend_from_slice(&[ga[0], ga[0], ga[0], ga[1]]);
            }
        }
        3 => {
            for &idx in &scanlines {
                let rgb = palette
                    .get(idx as usize)
                    .copied()
                    .ok_or_else(|| "PNG 팔레트 인덱스 오류".to_string())?;
                data.extend_from_slice(&rgb);
                if has_alpha {
                    let a = trns.get(idx as usize).copied().unwrap_or(255);
                    data.push(a);
                }
            }
        }
        _ => unreachable!(),
    }

    Ok(RawImage {
        width,
        height,
        has_alpha,
        data,
    })
}

fn write_chunk(out: &mut Vec<u8>, ctype: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(ctype);
    out.extend_from_slice(data);
    let mut hasher = crc32fast::Hasher::new();
    hasher.update(ctype);
    hasher.update(data);
    out.extend_from_slice(&hasher.finalize().to_be_bytes());
}

pub fn save_png(path: impl AsRef<Path>, img: &RawImage) -> Result<(), String> {
    let bpp = img.bpp();
    let stride = img.width * bpp;
    let mut raw = Vec::with_capacity(img.height * (stride + 1));
    for y in 0..img.height {
        raw.push(0u8); // Filter None
        raw.extend_from_slice(&img.data[y * stride..(y + 1) * stride]);
    }
    let mut encoder = ZlibEncoder::new(Vec::new(), Compression::default());
    encoder
        .write_all(&raw)
        .map_err(|e| format!("PNG 압축 실패: {e}"))?;
    let idat = encoder
        .finish()
        .map_err(|e| format!("PNG 압축 마무리 실패: {e}"))?;

    let mut png = Vec::with_capacity(idat.len() + 64);
    png.extend_from_slice(&PNG_SIG);

    let mut ihdr = Vec::with_capacity(13);
    ihdr.extend_from_slice(&(img.width as u32).to_be_bytes());
    ihdr.extend_from_slice(&(img.height as u32).to_be_bytes());
    ihdr.push(8); // bit depth
    ihdr.push(if img.has_alpha { 6 } else { 2 });
    ihdr.push(0); // compression
    ihdr.push(0); // filter
    ihdr.push(0); // interlace
    write_chunk(&mut png, b"IHDR", &ihdr);
    write_chunk(&mut png, b"IDAT", &idat);
    write_chunk(&mut png, b"IEND", &[]);

    let path = path.as_ref();
    let mut rnd = [0u8; 4];
    OsRng.fill_bytes(&mut rnd);
    let suffix = format!(
        ".tmp-{:02x}{:02x}{:02x}{:02x}.png",
        rnd[0], rnd[1], rnd[2], rnd[3]
    );
    let tmp = Path::new(&format!("{}{suffix}", path.display())).to_path_buf();
    fs::write(&tmp, &png).map_err(|e| format!("PNG 저장 실패: {e}"))?;
    fs::rename(&tmp, path).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("PNG 파일 이동 실패: {e}")
    })?;
    Ok(())
}

pub fn capacity(path: impl AsRef<Path>) -> Result<usize, String> {
    let img = load_png(path)?;
    Ok(img.capacity())
}

#[inline]
fn slot_to_index(slot: usize, bpp: usize) -> usize {
    let pixel = slot / 3;
    let ch = slot % 3;
    pixel * bpp + ch
}

struct Positions {
    total: usize,
    next_seq: usize,
    used: HashSet<usize>,
    stream: Option<ChaCha20Stream>,
}

impl Positions {
    fn new(total: usize, scatter_key: Option<&str>) -> Self {
        let stream = scatter_key.filter(|k| !k.is_empty()).map(|k| {
            let mut h = Sha256::new();
            h.update(b"nansu-stego-scatter-v1");
            h.update(k.as_bytes());
            let seed: [u8; 32] = h.finalize().into();
            ChaCha20Stream::new(&seed, &[0u8; 12], 0)
        });
        Self {
            total,
            next_seq: 0,
            used: HashSet::new(),
            stream,
        }
    }

    fn take(&mut self, n: usize) -> Result<Vec<usize>, String> {
        let Some(stream) = self.stream.as_mut() else {
            if self.next_seq + n > self.total {
                return Err("자리가 모자랍니다".to_string());
            }
            let start = self.next_seq;
            self.next_seq += n;
            return Ok((start..start + n).collect());
        };
        if self.used.len() + n > self.total {
            return Err("자리가 모자랍니다".to_string());
        }
        let mut out = Vec::with_capacity(n);
        while out.len() < n {
            let r = stream.next_u64_be();
            let s = (r % (self.total as u64)) as usize;
            if self.used.insert(s) {
                out.push(s);
            }
        }
        Ok(out)
    }
}

pub fn embed(
    cover_path: impl AsRef<Path>,
    payload: &[u8],
    out_path: impl AsRef<Path>,
    scatter_key: Option<&str>,
    allow_plain: bool,
) -> Result<usize, String> {
    let out_str = out_path.as_ref().to_string_lossy().to_lowercase();
    if !out_str.ends_with(".png") {
        return Err(
            "결과 그림은 .png로 저장해야 합니다 (JPEG 등은 숨긴 비트를 지웁니다)".to_string(),
        );
    }
    if !allow_plain && !payload.starts_with(SEALED_MAGIC) {
        return Err(
            "암호화하지 않은 내용입니다. 먼저 암호화하거나 allow_plain=true를 주세요".to_string(),
        );
    }
    let mut img = load_png(cover_path)?;
    let cap = img.capacity();
    if payload.len() > cap {
        return Err(format!(
            "그림이 작습니다: {}바이트를 숨기려면 더 큰 그림이 필요합니다 (이 그림은 최대 {cap}바이트)",
            payload.len()
        ));
    }

    let mut frame = Vec::with_capacity(FRAME_HEADER + payload.len());
    frame.extend_from_slice(FRAME_MAGIC);
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);

    let total_bits = frame.len() * 8;
    let bpp = img.bpp();
    let mut pos = Positions::new(img.channel_slots(), scatter_key);
    let slots = pos.take(total_bits)?;

    for (idx, &slot) in slots.iter().enumerate() {
        let byte = frame[idx / 8];
        let bit = (byte >> (7 - (idx % 8))) & 1;
        let p_idx = slot_to_index(slot, bpp);
        img.data[p_idx] = (img.data[p_idx] & 0xFE) | bit;
    }

    save_png(out_path, &img)?;
    Ok(total_bits)
}

pub fn extract(stego_path: impl AsRef<Path>, scatter_key: Option<&str>) -> Result<Vec<u8>, String> {
    let img = load_png(stego_path)?;
    let bpp = img.bpp();
    let total = img.channel_slots();
    let mut pos = Positions::new(total, scatter_key);

    let read_bytes = |pos: &mut Positions, n: usize| -> Result<Vec<u8>, String> {
        if n * 8 > total {
            return Err("숨긴 내용을 찾지 못했습니다".to_string());
        }
        let slots = pos
            .take(n * 8)
            .map_err(|_| "숨긴 내용을 찾지 못했습니다".to_string())?;
        let mut out = Vec::with_capacity(n);
        for b in 0..n {
            let mut v = 0u8;
            for k in 0..8 {
                let bit = img.data[slot_to_index(slots[b * 8 + k], bpp)] & 1;
                v = (v << 1) | bit;
            }
            out.push(v);
        }
        Ok(out)
    };

    let head = read_bytes(&mut pos, FRAME_HEADER)?;
    if &head[..4] != FRAME_MAGIC {
        return Err(
            "숨긴 내용을 찾지 못했습니다 (흩뿌리기 열쇠가 다르거나, 그림이 다시 압축되었을 수 있어요)"
                .to_string(),
        );
    }
    let length = u32::from_be_bytes(head[4..8].try_into().unwrap()) as usize;
    if length > total / 8 - FRAME_HEADER {
        return Err("숨긴 내용의 길이가 그림보다 큽니다. 그림이 손상되었습니다".to_string());
    }
    read_bytes(&mut pos, length)
}
