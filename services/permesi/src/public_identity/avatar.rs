//! Universal avatar image processing, decompression-bomb protection, EXIF stripping,
//! bounded variant sizing, and deterministic fallback SVG rendering.
//!
//! Uploaded PNG images are validated by magic bytes and strict dimension/memory limits
//! before pixel decoding, center-cropped to a square, resized into four fixed variants
//! (`64`, `128`, `256`, `512` px), and encoded as fresh lossy `WebP` files, which are several
//! times smaller than PNG and keep transparency. Only pixels are passed on, so EXIF, XMP, ICC
//! and text chunks are all dropped. The server encodes because not every browser can.
//!
//! Avatars stored by earlier versions are PNG and stay that way until their owner replaces
//! them; [`AvatarFormat`] says which one a stored avatar is.

use image::{
    DynamicImage, ImageFormat, ImageReader, Limits,
    imageops::{FilterType, crop_imm, resize},
};
use sha2::{Digest as _, Sha256};
use std::io::Cursor;

/// Bounded predefined pixel widths for avatar variants (prevents cache fragmentation).
pub const AVATAR_SIZES: [u16; 4] = [64, 128, 256, 512];
/// Default avatar size when `?s=` is omitted.
pub const DEFAULT_AVATAR_SIZE: u16 = 128;
/// Maximum accepted input width or height before decoding (guards against decompression bombs).
const MAX_INPUT_DIMENSION: u32 = 2048;
/// Maximum memory allocation allowed during image decode (20 MiB; covers 2048×2048 RGBA).
const MAX_DECODE_ALLOC_BYTES: u64 = 20 * 1024 * 1024;
/// Maximum stored size per pre-rendered variant (1.5 MiB).
pub(crate) const MAX_VARIANT_BYTES: usize = 1_572_864;
/// Standard 8-byte PNG file signature.
const PNG_SIGNATURE: [u8; 8] = [0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];

/// Quality of the stored variants, chosen by comparing a face and a logo with sharp text.
const WEBP_QUALITY: f32 = 80.0;

/// File format of a stored avatar.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarFormat {
    /// What versions before `WebP` stored; still served and deleted, never written.
    Png,
    WebP,
}

impl AvatarFormat {
    /// Reads `user_avatars.content_type`, which only holds the two known values.
    #[must_use]
    pub fn from_content_type(content_type: &str) -> Self {
        if content_type == Self::Png.content_type() {
            Self::Png
        } else {
            Self::WebP
        }
    }

    #[must_use]
    pub const fn content_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::WebP => "image/webp",
        }
    }

    /// Ending of the object keys.
    #[must_use]
    pub const fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::WebP => "webp",
        }
    }

    /// Whether `bytes` start like a file of this format.
    #[must_use]
    pub fn matches(self, bytes: &[u8]) -> bool {
        match self {
            Self::Png => bytes.starts_with(&PNG_SIGNATURE),
            Self::WebP => bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"WEBP"),
        }
    }
}

/// Fallback behavior requested via `?d=initials|identicon|404` when no public avatar exists.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AvatarFallbackMode {
    Initials,
    Identicon,
    NotFound,
}

impl AvatarFallbackMode {
    /// Parses the optional `d` query parameter, defaulting to `Initials`.
    #[must_use]
    pub fn parse(raw: Option<&str>) -> Self {
        match raw.map(str::trim).map(str::to_ascii_lowercase).as_deref() {
            Some("404") => Self::NotFound,
            Some("identicon") => Self::Identicon,
            _ => Self::Initials,
        }
    }
}

/// Quantizes an arbitrary requested pixel size to one of the four bounded variants.
#[must_use]
pub const fn quantize_size(requested: Option<u16>) -> u16 {
    match requested {
        None => DEFAULT_AVATAR_SIZE,
        Some(0..=64) => 64,
        Some(65..=128) => 128,
        Some(129..=256) => 256,
        Some(257..) => 512,
    }
}

/// Errors returned while validating or processing an uploaded avatar image.
#[derive(Debug, PartialEq, Eq)]
pub enum AvatarProcessError {
    Empty,
    TooLarge(usize),
    UnsupportedFormat,
    InvalidOrOversizedImage,
    EncodeFailed,
}

impl AvatarProcessError {
    /// Safe user-facing error message without internal decoder details.
    #[must_use]
    pub fn message(&self) -> String {
        match self {
            Self::Empty => "Avatar image body is empty.".to_owned(),
            Self::TooLarge(limit) => {
                format!("Avatar image exceeds maximum allowed size of {limit} bytes.")
            }
            Self::UnsupportedFormat => {
                "Avatar must be a valid PNG image (browser uploads convert automatically)."
                    .to_owned()
            }
            Self::InvalidOrOversizedImage => {
                "Avatar image is malformed or exceeds 2048×2048 pixel safety limits.".to_owned()
            }
            Self::EncodeFailed => "Failed to process avatar image.".to_owned(),
        }
    }
}

/// Pre-rendered, metadata-stripped `WebP` variants ready for atomic storage.
pub struct ProcessedAvatar {
    pub webp_64: Vec<u8>,
    pub webp_128: Vec<u8>,
    pub webp_256: Vec<u8>,
    pub webp_512: Vec<u8>,
    /// Fingerprint of the picture: the SHA-256 hex digest of the 512px variant encoded as PNG,
    /// which was the stored file before `WebP`. Operators block images by it, so it stays the
    /// same for the same picture and a block from before still works.
    pub sha256_etag: String,
}

impl ProcessedAvatar {
    /// Returns all four `(size, bytes)` pairs in ascending order.
    #[must_use]
    pub fn variants(&self) -> [(u16, &[u8]); 4] {
        [
            (64, &self.webp_64),
            (128, &self.webp_128),
            (256, &self.webp_256),
            (512, &self.webp_512),
        ]
    }
}

/// Validates, center-crops, resizes, and encodes a PNG upload as four clean `WebP` variants.
///
/// Must be called on a blocking thread pool (`tokio::task::spawn_blocking`).
///
/// # Errors
/// Returns [`AvatarProcessError`] for empty, oversized, non-PNG, or bomb inputs.
pub fn process_uploaded_png(
    raw: &[u8],
    max_upload_bytes: usize,
) -> Result<ProcessedAvatar, AvatarProcessError> {
    if raw.is_empty() {
        return Err(AvatarProcessError::Empty);
    }
    if raw.len() > max_upload_bytes {
        return Err(AvatarProcessError::TooLarge(max_upload_bytes));
    }
    if raw.len() < PNG_SIGNATURE.len() || raw.get(..8) != Some(PNG_SIGNATURE.as_slice()) {
        return Err(AvatarProcessError::UnsupportedFormat);
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_INPUT_DIMENSION);
    limits.max_image_height = Some(MAX_INPUT_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);

    let mut reader = ImageReader::with_format(Cursor::new(raw), ImageFormat::Png);
    reader.limits(limits);
    let (width, height) = reader
        .into_dimensions()
        .map_err(|_| AvatarProcessError::InvalidOrOversizedImage)?;
    if width == 0 || height == 0 || width > MAX_INPUT_DIMENSION || height > MAX_INPUT_DIMENSION {
        return Err(AvatarProcessError::InvalidOrOversizedImage);
    }

    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_INPUT_DIMENSION);
    limits.max_image_height = Some(MAX_INPUT_DIMENSION);
    limits.max_alloc = Some(MAX_DECODE_ALLOC_BYTES);

    let mut reader = ImageReader::with_format(Cursor::new(raw), ImageFormat::Png);
    reader.limits(limits);
    let decoded = reader
        .decode()
        .map_err(|_| AvatarProcessError::InvalidOrOversizedImage)?;

    let square = center_crop_square(&decoded);
    let rgba_512 = resize(&square, 512, 512, FilterType::Lanczos3);
    let rgba_256 = resize(&rgba_512, 256, 256, FilterType::Lanczos3);
    let rgba_128 = resize(&rgba_256, 128, 128, FilterType::Lanczos3);
    let rgba_64 = resize(&rgba_128, 64, 64, FilterType::Lanczos3);

    let sha256_etag = hex::encode(Sha256::digest(fingerprint_png(&rgba_512)?));
    Ok(ProcessedAvatar {
        webp_64: encode_webp(&rgba_64)?,
        webp_128: encode_webp(&rgba_128)?,
        webp_256: encode_webp(&rgba_256)?,
        webp_512: encode_webp(&rgba_512)?,
        sha256_etag,
    })
}

fn center_crop_square(image: &DynamicImage) -> image::RgbaImage {
    let rgba = image.to_rgba8();
    let (width, height) = rgba.dimensions();
    if width == height {
        return rgba;
    }
    let side = width.min(height);
    let x = (width - side) / 2;
    let y = (height - side) / 2;
    crop_imm(&rgba, x, y, side, side).to_image()
}

/// Encodes raw pixels as lossy `WebP` with lossless transparency and no metadata.
fn encode_webp(img: &image::RgbaImage) -> Result<Vec<u8>, AvatarProcessError> {
    let encoded = webp::Encoder::from_rgba(img.as_raw(), img.width(), img.height())
        .encode_simple(false, WEBP_QUALITY)
        .map_err(|_| AvatarProcessError::EncodeFailed)?;
    if encoded.len() > MAX_VARIANT_BYTES {
        return Err(AvatarProcessError::EncodeFailed);
    }
    Ok(encoded.to_vec())
}

/// Encodes raw pixels as the PNG whose hash is the fingerprint of a picture. Any change here or to
/// the resizing before it that alters the output lets blocked images back in; the fingerprint
/// test catches that.
///
/// The `png` crate compresses with whatever library the whole dependency graph selects, so an
/// unrelated crate can change its output. Compressing its pixel data again with one fixed library
/// keeps the fingerprint independent of that.
fn fingerprint_png(img: &image::RgbaImage) -> Result<Vec<u8>, AvatarProcessError> {
    const LEVEL: u8 = 6;
    let original = encode_clean_rgba_png(img)?;
    let compressed = image_data(&original).ok_or(AvatarProcessError::EncodeFailed)?;
    let pixels = miniz_oxide::inflate::decompress_to_vec_zlib(compressed)
        .map_err(|_| AvatarProcessError::EncodeFailed)?;
    let compressed = miniz_oxide::deflate::compress_to_vec_zlib(&pixels, LEVEL);

    let mut output = Vec::new();
    let mut encoder = png::Encoder::new(&mut output, img.width(), img.height());
    encoder.set_depth(png::BitDepth::Eight);
    encoder.set_color(clean_color(img));
    let mut writer = encoder
        .write_header()
        .map_err(|_| AvatarProcessError::EncodeFailed)?;
    writer
        .write_chunk(png::chunk::IDAT, &compressed)
        .map_err(|_| AvatarProcessError::EncodeFailed)?;
    drop(writer);
    Ok(output)
}

/// The compressed pixels of a PNG written by [`encode_clean_rgba_png`], which has one such chunk.
fn image_data(png: &[u8]) -> Option<&[u8]> {
    const SIGNATURE: usize = 8;
    let mut rest = png.get(SIGNATURE..)?;
    loop {
        let (length, after) = rest.split_first_chunk::<4>()?;
        let length = usize::try_from(u32::from_be_bytes(*length)).ok()?;
        let (kind, after) = after.split_first_chunk::<4>()?;
        let (data, after) = after.split_at_checked(length)?;
        if kind == b"IDAT" {
            return Some(data);
        }
        // Skips the checksum.
        rest = after.get(4..)?;
    }
}

/// Leaves out transparency that a picture does not use.
fn clean_color(img: &image::RgbaImage) -> png::ColorType {
    if img.pixels().all(|px| px.0[3] == 255) {
        png::ColorType::Rgb
    } else {
        png::ColorType::Rgba
    }
}

fn encode_clean_rgba_png(img: &image::RgbaImage) -> Result<Vec<u8>, AvatarProcessError> {
    let opaque = clean_color(img) == png::ColorType::Rgb;
    let mut output = Vec::new();
    {
        let mut encoder = png::Encoder::new(&mut output, img.width(), img.height());
        encoder.set_depth(png::BitDepth::Eight);
        encoder.set_compression(png::Compression::Balanced);
        if opaque {
            encoder.set_color(png::ColorType::Rgb);
            let mut rgb = Vec::with_capacity(
                usize::try_from(img.width())
                    .unwrap_or(0)
                    .saturating_mul(usize::try_from(img.height()).unwrap_or(0))
                    .saturating_mul(3),
            );
            for px in img.pixels() {
                rgb.extend_from_slice(&[px.0[0], px.0[1], px.0[2]]);
            }
            let mut writer = encoder
                .write_header()
                .map_err(|_| AvatarProcessError::EncodeFailed)?;
            writer
                .write_image_data(&rgb)
                .map_err(|_| AvatarProcessError::EncodeFailed)?;
        } else {
            encoder.set_color(png::ColorType::Rgba);
            let mut writer = encoder
                .write_header()
                .map_err(|_| AvatarProcessError::EncodeFailed)?;
            writer
                .write_image_data(img.as_raw())
                .map_err(|_| AvatarProcessError::EncodeFailed)?;
        }
    }
    Ok(output)
}

/// Renders a deterministic fallback SVG computed strictly from the public path `seed`
/// so nonexistent and private accounts remain indistinguishable.
#[must_use]
pub fn render_fallback_svg(seed: &str, mode: AvatarFallbackMode, size: u16) -> String {
    let hash = Sha256::digest(seed.as_bytes());
    let palette = [
        ("#0f172a", "#f8fafc"),
        ("#1e293b", "#f1f5f9"),
        ("#1e3a5f", "#eff6ff"),
        ("#14532d", "#f0fdf4"),
        ("#4c1d95", "#f5f3ff"),
        ("#7c2d12", "#fff7ed"),
        ("#134e4a", "#f0fdfa"),
        ("#312e81", "#eef2ff"),
    ];
    let idx = usize::from(hash.first().copied().unwrap_or(0)) % palette.len();
    let (bg, fg) = palette.get(idx).copied().unwrap_or(("#0f172a", "#f8fafc"));

    match mode {
        AvatarFallbackMode::Identicon => render_identicon_svg(&hash, size, bg, fg),
        AvatarFallbackMode::Initials | AvatarFallbackMode::NotFound => {
            let initial = seed
                .chars()
                .find(char::is_ascii_alphanumeric)
                .map_or('P', |ch| ch.to_ascii_uppercase());
            format!(
                r#"<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 128 128" role="img" aria-label="Avatar"><rect width="128" height="128" rx="16" fill="{bg}"/><text x="64" y="64" dy="0.35em" text-anchor="middle" fill="{fg}" font-family="ui-sans-serif,system-ui,-apple-system,sans-serif" font-size="56" font-weight="600">{initial}</text></svg>"#
            )
        }
    }
}

/// Renders a symmetric 5×5 geometric identicon SVG from the SHA-256 digest of `seed`.
fn render_identicon_svg(hash: &[u8], size: u16, bg: &str, fg: &str) -> String {
    use std::fmt::Write as _;
    let mut rects = String::new();
    let cell = 18;
    let margin = 19;
    for row in 0..5usize {
        for col in 0..3usize {
            let bit_index = row * 3 + col;
            let byte = hash.get(1 + (bit_index / 8)).copied().unwrap_or(0);
            let on = (byte >> (bit_index % 8)) & 1 == 1;
            if on {
                let y = margin + row * cell;
                let x_left = margin + col * cell;
                let _ = write!(
                    rects,
                    r#"<rect x="{x_left}" y="{y}" width="{cell}" height="{cell}" rx="3" fill="{fg}"/>"#
                );
                let mirror_col = 4 - col;
                if mirror_col != col {
                    let x_right = margin + mirror_col * cell;
                    let _ = write!(
                        rects,
                        r#"<rect x="{x_right}" y="{y}" width="{cell}" height="{cell}" rx="3" fill="{fg}"/>"#
                    );
                }
            }
        }
    }
    format!(
        r#"<svg xmlns="http://www.w3.org/2000/svg" width="{size}" height="{size}" viewBox="0 0 128 128" role="img" aria-label="Avatar"><rect width="128" height="128" rx="16" fill="{bg}"/>{rects}</svg>"#
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_png(width: u32, height: u32, with_text_chunk: bool) -> Result<Vec<u8>, String> {
        let mut buf = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut buf, width, height);
            encoder.set_color(png::ColorType::Rgba);
            encoder.set_depth(png::BitDepth::Eight);
            if with_text_chunk {
                encoder
                    .add_text_chunk("Comment".to_owned(), "SECRET-EXIF-MARKER".to_owned())
                    .map_err(|e| e.to_string())?;
            }
            let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
            let pixels = vec![128u8; (width as usize) * (height as usize) * 4];
            writer
                .write_image_data(&pixels)
                .map_err(|e| e.to_string())?;
        }
        Ok(buf)
    }

    #[test]
    fn quantize_size_bounds_variants_to_fixed_set() {
        assert_eq!(quantize_size(None), 128);
        assert_eq!(quantize_size(Some(0)), 64);
        assert_eq!(quantize_size(Some(32)), 64);
        assert_eq!(quantize_size(Some(64)), 64);
        assert_eq!(quantize_size(Some(65)), 128);
        assert_eq!(quantize_size(Some(128)), 128);
        assert_eq!(quantize_size(Some(200)), 256);
        assert_eq!(quantize_size(Some(400)), 512);
        assert_eq!(quantize_size(Some(4096)), 512);
    }

    #[test]
    fn process_uploaded_png_crops_resizes_and_strips_metadata() -> Result<(), String> {
        let raw = sample_png(200, 100, true)?;
        assert!(
            raw.windows(b"SECRET-EXIF-MARKER".len())
                .any(|w| w == b"SECRET-EXIF-MARKER")
        );

        let processed = process_uploaded_png(&raw, 2 * 1024 * 1024).map_err(|err| err.message())?;
        assert_eq!(processed.sha256_etag.len(), 64);

        for (expected_size, bytes) in processed.variants() {
            assert!(
                !bytes
                    .windows(b"SECRET-EXIF-MARKER".len())
                    .any(|w| w == b"SECRET-EXIF-MARKER"),
                "metadata must be stripped from variant {expected_size}"
            );
            let decoded = decode(bytes)?;
            let size = u32::from(expected_size);
            assert_eq!((decoded.width(), decoded.height()), (size, size));
        }
        Ok(())
    }

    fn decode(bytes: &[u8]) -> Result<webp::WebPImage, String> {
        assert!(AvatarFormat::WebP.matches(bytes) && !AvatarFormat::Png.matches(bytes));
        // Lossy pixels, optionally with transparency: no other chunk may be present.
        for chunk in [&b"EXIF"[..], b"XMP ", b"ICCP", b"VP8L"] {
            assert!(!bytes.windows(4).any(|part| part == chunk));
        }
        let image = webp::Decoder::new(bytes).decode();
        image.ok_or_else(|| "not a WebP file".to_owned())
    }

    #[test]
    fn webp_variants_keep_transparency_and_colors() -> Result<(), String> {
        for transparent in [false, true] {
            let avatar = process_uploaded_png(&picture(transparent)?, 2 * 1024 * 1024)
                .map_err(|err| err.message())?;
            for (size, bytes) in avatar.variants() {
                let image = decode(bytes)?;
                assert_eq!(image.is_alpha(), transparent, "{size}");
                let channels = if transparent { 4 } else { 3 };
                let side = usize::from(size);
                let pixel = |x: usize, y: usize| {
                    let start = (y * side + x) * channels;
                    image.get(start..start + channels).map(<[u8]>::to_vec)
                };
                let (middle, corner) = (pixel(side / 2, side / 2), pixel(1, 1));
                if transparent {
                    assert_eq!(middle.and_then(|p| p.last().copied()), Some(0));
                    assert_eq!(corner.clone().and_then(|p| p.last().copied()), Some(255));
                }
                // The first square is (60, 0, 0) at its corner.
                let corner = corner.ok_or("no corner")?;
                for (value, expected) in corner.iter().zip([60_u8, 0, 0]) {
                    assert!(value.abs_diff(expected) <= 16, "{size}: {corner:?}");
                }
            }
        }
        Ok(())
    }

    #[test]
    fn webp_encode_failure_is_an_error() {
        let empty = image::RgbaImage::new(0, 0);
        assert_eq!(encode_webp(&empty), Err(AvatarProcessError::EncodeFailed));
    }

    /// A picture with smooth colors and hard edges; `transparent` cuts a hole into it.
    fn picture(transparent: bool) -> Result<Vec<u8>, String> {
        let channel = |value: u32| u8::try_from(value % 256).unwrap_or(0);
        let pixels: Vec<u8> = (0..300_u32)
            .flat_map(|y| (0..300_u32).map(move |x| (x, y)))
            .flat_map(|(x, y)| {
                let hole = transparent && (100..200).contains(&x) && (100..200).contains(&y);
                let edge = if (x / 30 + y / 30) % 2 == 0 { 60 } else { 0 };
                [
                    channel(x * 2 / 3 + edge),
                    channel(y * 2 / 3),
                    channel((x + y) / 3),
                    if hole { 0 } else { 255 },
                ]
            })
            .collect();
        let mut buf = Vec::new();
        let mut encoder = png::Encoder::new(&mut buf, 300, 300);
        encoder.set_color(png::ColorType::Rgba);
        encoder.set_depth(png::BitDepth::Eight);
        let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
        writer
            .write_image_data(&pixels)
            .map_err(|e| e.to_string())?;
        drop(writer);
        Ok(buf)
    }

    /// Operators block images by this value, so it must never change for the same picture:
    /// these were computed when avatars were still stored as PNG.
    #[test]
    fn fingerprint_of_a_picture_never_changes() -> Result<(), String> {
        for (transparent, expected) in [
            (
                false,
                "536acd0650903c245bd87799d8db30408ff9bf3bf3adf7d332e3a015fcdccf16",
            ),
            (
                true,
                "d07e2fc5633c5b83e3dae5fbe7535c855a2a59be89f9553c41bec62886cba93c",
            ),
        ] {
            let avatar = process_uploaded_png(&picture(transparent)?, 2 * 1024 * 1024)
                .map_err(|err| err.message())?;
            assert_eq!(avatar.sha256_etag, expected, "changed for {transparent}");
        }
        Ok(())
    }

    #[test]
    fn process_uploaded_png_rejects_non_png_empty_and_oversized() {
        assert_eq!(
            process_uploaded_png(&[], 1024).err(),
            Some(AvatarProcessError::Empty)
        );
        assert_eq!(
            process_uploaded_png(b"<svg><script>alert(1)</script></svg>", 1024).err(),
            Some(AvatarProcessError::UnsupportedFormat)
        );
        assert_eq!(
            process_uploaded_png(&[0u8; 2048], 1024).err(),
            Some(AvatarProcessError::TooLarge(1024))
        );
    }

    #[test]
    fn process_uploaded_png_accepts_high_entropy_512_photo_and_rejects_oversized_dimensions()
    -> Result<(), String> {
        let mut raw = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut raw, 512, 512);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
            let mut pixels = Vec::with_capacity(512 * 512 * 3);
            let mut state: u32 = 0x1234_5678;
            for _ in 0..(512 * 512) {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                pixels.push(u8::try_from((state >> 24) & 0xFF).unwrap_or(0));
                pixels.push(u8::try_from((state >> 16) & 0xFF).unwrap_or(0));
                pixels.push(u8::try_from((state >> 8) & 0xFF).unwrap_or(0));
            }
            writer
                .write_image_data(&pixels)
                .map_err(|e| e.to_string())?;
        }
        let processed = process_uploaded_png(&raw, 2 * 1024 * 1024).map_err(|err| err.message())?;
        assert!(processed.webp_512.len() <= MAX_VARIANT_BYTES);

        // A 2049×1 PNG exceeds MAX_INPUT_DIMENSION (2048) and must be rejected before decoding.
        let mut wide = Vec::new();
        {
            let mut encoder = png::Encoder::new(&mut wide, 2049, 1);
            encoder.set_color(png::ColorType::Rgb);
            encoder.set_depth(png::BitDepth::Eight);
            let mut writer = encoder.write_header().map_err(|e| e.to_string())?;
            writer
                .write_image_data(&vec![0u8; 2049 * 3])
                .map_err(|e| e.to_string())?;
        }
        assert_eq!(
            process_uploaded_png(&wide, 2 * 1024 * 1024).err(),
            Some(AvatarProcessError::InvalidOrOversizedImage)
        );
        Ok(())
    }

    #[test]
    fn fallback_svg_is_deterministic_and_script_free() {
        let a = render_fallback_svg("alice", AvatarFallbackMode::Initials, 128);
        let b = render_fallback_svg("alice", AvatarFallbackMode::Initials, 128);
        assert_eq!(a, b);
        assert!(a.contains(">A</text>"));
        assert!(!a.contains("<script"));

        let ident = render_fallback_svg("alice", AvatarFallbackMode::Identicon, 256);
        assert!(ident.contains(r#"width="256""#));
        assert!(ident.contains("<rect"));
        assert!(!ident.contains("<script"));
    }
}
