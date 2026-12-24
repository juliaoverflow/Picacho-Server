//! Pictures for CONVERT (transcode.rs): JPEG, PNG, GIF, WebP, TIFF, BMP, AVIF
//! and SVG as JPEG or PNG, and animations as GIF or APNG, made smaller if
//! asked.
//! Where a photo was taken and what else its metadata tells is left out; its
//! colors and which way up it goes aren't.
use super::{apart, apng};
use image::codecs::gif::{GifDecoder, GifEncoder, Repeat};
use image::codecs::webp::WebPDecoder;
use image::codecs::{jpeg::JpegEncoder, png::PngEncoder};
use image::metadata::LoopCount;
use image::{AnimationDecoder, DynamicImage, Frame, Frames, ImageDecoder, ImageEncoder, ImageFormat, ImageReader, Limits};
use std::io::{Cursor, Write};
use std::time::{Duration, Instant};

/// Largest picture read, a side and in all, and the memory reading it takes.
const MAX_SIDE: u32 = 20_000;
pub const MAX_PIXELS: u64 = 64_000_000;
const MAX_MEMORY: u64 = 384 << 20;
const QUALITY: u8 = 85;
/// How many times smaller, a side, one step makes a picture.
const MAX_STEP: u32 = 128;
/// Largest animation written, and how long that may take.
const MAX_ANIMATION: usize = 32 << 20;
const TIME: Duration = Duration::from_secs(12);
/// From 1 to 30: how few of a picture's colors are looked at to choose 256.
const GIF_SPEED: i32 = 10;

pub const PARAMS: &[&str] = &["pix-x", "pix-y"];
const BAD_SIZE: &str = "The size isn't a number of pixels.";
pub const TOO_LARGE: &str = "This picture is too large to convert.";
pub const DAMAGED: &str = "This picture is damaged.";
pub const UNWRITABLE: &str = "This picture can't be written.";
const TOO_LONG: &str = "This animation is too long to convert.";

fn format(from: &str) -> Option<ImageFormat> {
    Some(match from {
        "image/jpeg" => ImageFormat::Jpeg,
        "image/png" => ImageFormat::Png,
        "image/gif" => ImageFormat::Gif,
        "image/webp" => ImageFormat::WebP,
        "image/tiff" => ImageFormat::Tiff,
        "image/bmp" => ImageFormat::Bmp,
        _ => return None,
    })
}

fn decoder<'a>(body: &'a [u8], from: &str) -> Result<impl ImageDecoder + 'a, &'static str> {
    let unreadable = "This picture can't be read.";
    let mut r = ImageReader::with_format(Cursor::new(body), format(from).ok_or(unreadable)?);
    let mut limits = Limits::default();
    limits.max_image_width = Some(MAX_SIDE);
    limits.max_image_height = Some(MAX_SIDE);
    limits.max_alloc = Some(MAX_MEMORY);
    r.limits(limits);
    let d = r.into_decoder().map_err(|_| unreadable)?;
    let (w, h) = d.dimensions();
    if w == 0 || h == 0 {
        return Err(unreadable);
    }
    if w as u64 * h as u64 > MAX_PIXELS || d.total_bytes() > MAX_MEMORY {
        return Err(TOO_LARGE);
    }
    Ok(d)
}

/// Whether `body` starts as a picture of its type that isn't too large.
pub fn readable(body: &[u8], from: &str) -> bool {
    if apart::reads(from) { apart::check(body, from).is_ok() } else { decoder(body, from).is_ok() }
}

/// The most pixels asked for in a direction.
fn side(params: &[(String, String)], name: &str) -> Result<Option<u32>, &'static str> {
    let Some((_, v)) = params.iter().find(|(n, _)| n == name) else { return Ok(None) };
    v.parse().ok().filter(|n| (1..=MAX_SIDE).contains(n)).map(Some).ok_or(BAD_SIZE)
}

/// `body` as `to`, as large as fits in `pix-x` by `pix-y`: never stretched or
/// cropped, and only drawings (SVG) are enlarged. Of an animation, the first
/// picture, unless `to` is GIF or APNG.
pub fn convert(body: &[u8], from: &str, to: &str, params: &[(String, String)]) -> Result<Vec<u8>, &'static str> {
    let (x, y) = (side(params, "pix-x")?, side(params, "pix-y")?);
    if apart::reads(from) {
        return apart::convert(body, from, to, x.unwrap_or(0), y.unwrap_or(0));
    }
    if matches!(to, "image/gif" | "image/apng") {
        return animation(body, from, to, x, y);
    }
    let mut d = decoder(body, from)?;
    let profile = d.icc_profile().ok().flatten();
    let orientation = d.orientation().ok();
    let mut picture = DynamicImage::from_decoder(d).map_err(|_| DAMAGED)?;
    if let Some(o) = orientation {
        picture.apply_orientation(o);
    }
    write(fit(picture, x, y), profile, to)
}

/// Made smaller if it's larger than asked for.
pub fn fit(mut picture: DynamicImage, x: Option<u32>, y: Option<u32>) -> DynamicImage {
    let (w, h) = (x.unwrap_or(MAX_SIDE), y.unwrap_or(MAX_SIDE));
    while picture.width() > w || picture.height() > h {
        // `thumbnail` adds up all that becomes one pixel in 32 bits, which
        // 65,538 white ones of 16 bits don't fit in.
        picture = picture.thumbnail(picture.width().div_ceil(MAX_STEP).max(w), picture.height().div_ceil(MAX_STEP).max(h));
    }
    picture
}

pub fn write(picture: DynamicImage, profile: Option<Vec<u8>>, to: &str) -> Result<Vec<u8>, &'static str> {
    let mut out = vec![];
    // A profile is for the kind of colors the picture came with: gray ones
    // stay gray, and others (CMYK) are read as RGB, which theirs isn't for.
    let gray = !picture.color().has_color();
    let profile = profile.filter(|p| p.get(16..20) == Some(if gray { b"GRAY" } else { b"RGB " }));
    let written = if to == "image/jpeg" {
        let picture = on_white(picture);
        let mut e = JpegEncoder::new_with_quality(&mut out, QUALITY);
        if let Some(p) = profile {
            let _ = e.set_icc_profile(p);
        }
        picture.write_with_encoder(e)
    } else {
        let mut e = PngEncoder::new(&mut out);
        if let Some(p) = profile {
            let _ = e.set_icc_profile(p);
        }
        picture.write_with_encoder(e)
    };
    written.map_err(|_| UNWRITABLE)?;
    Ok(out)
}

/// A GIF or WebP as a GIF or APNG, moving if it does.
fn animation(body: &[u8], from: &str, to: &str, x: Option<u32>, y: Option<u32>) -> Result<Vec<u8>, &'static str> {
    let deadline = Instant::now() + TIME;
    // Checks its size, which the decoders below don't.
    let mut still = decoder(body, from)?;
    let orientation = still.orientation().ok();
    let profile = still.icc_profile().ok().flatten();
    let mut limits = Limits::default();
    limits.max_alloc = Some(MAX_MEMORY);
    let (repeat, frames) = if from == "image/gif" {
        let mut d = GifDecoder::new(Cursor::new(body)).map_err(|_| DAMAGED)?;
        d.set_limits(limits).map_err(|_| TOO_LARGE)?;
        // The decoder says "forever" for a GIF that doesn't say, which plays
        // once.
        let says = [b"NETSCAPE2.0", b"ANIMEXTS1.0"].iter().any(|name| body.windows(11).any(|w| w == *name));
        let repeat = match d.loop_count() {
            _ if !says => None,
            LoopCount::Infinite => Some(Repeat::Infinite),
            LoopCount::Finite(n) => Some(Repeat::Finite(n.get().try_into().unwrap_or(u16::MAX))),
        };
        (repeat, d.into_frames())
    } else {
        let mut d = WebPDecoder::new(Cursor::new(body)).map_err(|_| DAMAGED)?;
        d.set_limits(limits).map_err(|_| TOO_LARGE)?;
        if d.has_animation() {
            // WebP counts how often it plays, GIF how often again.
            let repeat = match d.loop_count() {
                LoopCount::Infinite => Some(Repeat::Infinite),
                LoopCount::Finite(n) if n.get() == 1 => None,
                LoopCount::Finite(n) => Some(Repeat::Finite((n.get() - 1).try_into().unwrap_or(u16::MAX))),
            };
            (repeat, d.into_frames())
        } else {
            let picture = DynamicImage::from_decoder(still).map_err(|_| DAMAGED)?;
            (None, Frames::new(Box::new(std::iter::once(Ok(Frame::new(picture.into_rgba8()))))))
        }
    };
    // Turned and made smaller, with how long it stays.
    let pictures = frames.map(|frame| {
        if Instant::now() > deadline {
            return Err(TOO_LONG);
        }
        let frame = frame.map_err(|_| DAMAGED)?;
        let delay = frame.delay();
        let mut picture = DynamicImage::from(frame.into_buffer());
        if let Some(o) = orientation {
            picture.apply_orientation(o);
        }
        Ok((fit(picture, x, y).into_rgba8(), delay))
    });
    if to == "image/apng" {
        return apng::write(pictures, repeat, profile);
    }
    let mut out = Bounded(vec![]);
    let mut e = GifEncoder::new_with_speed(&mut out, GIF_SPEED);
    let mut empty = true;
    if let Some(r) = repeat {
        e.set_repeat(r).map_err(|_| UNWRITABLE)?;
    }
    for picture in pictures {
        let (mut rgba, delay) = picture?;
        // GIF pixels are there or not, nothing between.
        for p in rgba.pixels_mut() {
            p.0 = if p[3] < 128 { [0; 4] } else { [p[0], p[1], p[2], 255] };
        }
        e.encode_frame(Frame::from_parts(rgba, 0, 0, delay)).map_err(|_| UNWRITABLE)?;
        empty = false;
    }
    drop(e);
    if empty { Err(DAMAGED) } else { Ok(out.0) }
}

/// Output that stops at `MAX_ANIMATION`.
pub struct Bounded(pub Vec<u8>);

impl Write for Bounded {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        if self.0.len() + b.len() > MAX_ANIMATION {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.0.extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// JPEG has no transparency: what shows through is white, as on paper.
fn on_white(picture: DynamicImage) -> DynamicImage {
    let gray = !picture.color().has_color();
    if picture.color().has_alpha() {
        let mut rgba = picture.into_rgba8();
        for p in rgba.pixels_mut() {
            let a = p[3] as u32;
            for c in &mut p.0[..3] {
                *c = ((*c as u32 * a + 255 * (255 - a) + 127) / 255) as u8;
            }
            p[3] = 255;
        }
        let flat = DynamicImage::ImageRgba8(rgba);
        return if gray { flat.into_luma8().into() } else { flat.into_rgb8().into() };
    }
    if gray { picture.into_luma8().into() } else { picture.into_rgb8().into() }
}

#[cfg(test)]
#[path = "picture_tests.rs"]
mod tests;
