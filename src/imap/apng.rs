//! Animated PNG (PNG third edition, W3C) for CONVERT, which keeps the colors
//! and half see-through edges GIF has no room for.
use super::picture::{Bounded, UNWRITABLE};
use image::codecs::gif::Repeat;
use image::{Delay, RgbaImage};
use png::{BlendOp, BitDepth, ColorType, DisposeOp, Encoder, Info};

type Frame = Result<(RgbaImage, Delay), &'static str>;

/// `pictures`, all of one size, as an animation. `repeat` is how often it
/// plays again, as in GIF. Each picture is written where it differs from the
/// one before.
pub fn write(mut pictures: impl Iterator<Item = Frame>, repeat: Option<Repeat>, profile: Option<Vec<u8>>) -> Result<Vec<u8>, &'static str> {
    let bad = |_| UNWRITABLE;
    let mut out = Bounded(vec![]);
    let (mut last, mut delay) = pictures.next().ok_or(super::picture::DAMAGED)??;
    let mut info = Info::with_size(last.width(), last.height());
    (info.color_type, info.bit_depth) = (ColorType::Rgba, BitDepth::Eight);
    info.icc_profile = profile.filter(|p| p.get(16..20) == Some(b"RGB ")).map(Into::into);
    let mut e = Encoder::with_info(&mut out, info).map_err(bad)?;
    let plays = match repeat {
        None => 1,
        Some(Repeat::Infinite) => 0,
        Some(Repeat::Finite(n)) => n as u32 + 1,
    };
    // How many there are is only known at the end (`count`).
    e.set_animated(MANY, plays).map_err(bad)?;
    e.set_blend_op(BlendOp::Source).map_err(bad)?;
    e.set_dispose_op(DisposeOp::None).map_err(bad)?;
    let mut w = e.write_header().map_err(bad)?;
    let mut frames = 1;
    let mut part = (0, 0, last.width(), last.height());
    let mut next = Some(last.clone());
    while let Some(picture) = next.take() {
        let (x, y, width, height) = part;
        // Back to a corner first, where any size fits.
        w.set_frame_position(0, 0).map_err(bad)?;
        w.set_frame_dimension(width, height).map_err(bad)?;
        w.set_frame_position(x, y).map_err(bad)?;
        let (n, d) = seconds(delay);
        w.set_frame_delay(n, d).map_err(bad)?;
        let cut = image::imageops::crop_imm(&picture, x, y, width, height).to_image();
        w.write_image_data(&cut).map_err(bad)?;
        last = picture;
        if let Some(p) = pictures.next() {
            let (picture, d) = p?;
            if picture.dimensions() != last.dimensions() {
                return Err(super::picture::DAMAGED);
            }
            part = changed(&last, &picture);
            delay = d;
            frames += 1;
            next = Some(picture);
        }
    }
    w.finish().map_err(bad)?;
    count(&mut out.0, frames).ok_or(UNWRITABLE)?;
    Ok(out.0)
}

/// More frames than fit in a result.
const MANY: u32 = 1 << 30;

/// Writes the number of frames into the `acTL` chunk.
fn count(png: &mut [u8], frames: u32) -> Option<()> {
    let at = png.windows(8).position(|w| w[..4] == *b"acTL" && w[4..] == MANY.to_be_bytes())?;
    png[at + 4..at + 8].copy_from_slice(&frames.to_be_bytes());
    let mut crc = flate2::Crc::new();
    crc.update(&png[at..at + 12]);
    png.get_mut(at + 12..at + 16)?.copy_from_slice(&crc.sum().to_be_bytes());
    Some(())
}

/// A delay as two 16-bit numbers: in milliseconds, or as fine as fits.
fn seconds(delay: Delay) -> (u16, u16) {
    let (n, d) = delay.numer_denom_ms();
    let ms = n / d.max(1);
    let least = |n: u32| n.min(u16::MAX as u32) as u16;
    match ms {
        0..=0xffff => (ms as u16, 1000),
        _ if ms / 10 <= 0xffff => (least(ms / 10), 100),
        _ => (least(ms / 1000), 1),
    }
}

/// The smallest rectangle (x, y, width, height) that holds all changes, at
/// least one pixel.
fn changed(a: &RgbaImage, b: &RgbaImage) -> (u32, u32, u32, u32) {
    let (mut left, mut top, mut right, mut bottom) = (u32::MAX, u32::MAX, 0, 0);
    for ((x, y, p), q) in a.enumerate_pixels().zip(b.pixels()) {
        if p != q {
            (left, top, right, bottom) = (left.min(x), top.min(y), right.max(x), bottom.max(y));
        }
    }
    if left == u32::MAX { (0, 0, 1, 1) } else { (left, top, right - left + 1, bottom - top + 1) }
}
