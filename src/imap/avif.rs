//! AVIF for CONVERT: the file read by mp4parse, its AV1 pictures by rav1d,
//! as 8-bit RGB or gray. Only runs apart (apart.rs): rav1d aborts its
//! process on damaged pictures.
use super::picture;
use image::{DynamicImage, GrayAlphaImage, GrayImage, RgbImage, RgbaImage};
use moxcms::{CicpColorPrimaries, CicpProfile, ColorProfile, MatrixCoefficients, TransferCharacteristics};
use mp4parse::{AvifContext, Feature, ImageMirror, ImageRotation, ParseStrictness};
use rav1d::include::dav1d::data::Dav1dData;
use rav1d::include::dav1d::dav1d::{Dav1dContext, Dav1dSettings};
use rav1d::include::dav1d::headers::{Dav1dSequenceHeader, DAV1D_PIXEL_LAYOUT_I400, DAV1D_PIXEL_LAYOUT_I420, DAV1D_PIXEL_LAYOUT_I444};
use rav1d::include::dav1d::picture::Dav1dPicture;
use rav1d::src::lib as av1;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

const DAMAGED: &str = "This picture can't be read.";
pub const GRID: &str = "This picture is made of tiles, which the server can't join.";
pub const HDR: &str = "HDR pictures can't be converted.";
pub const COLORS: &str = "The picture's colors aren't known.";

/// How samples stand for colors, as numbered in ITU-T H.273.
#[derive(Clone, Copy)]
struct Colors {
    primaries: u8,
    transfer: u8,
    matrix: u8,
    full: bool,
}

/// The file's colors, else those the picture itself names (AVIF §2.2.1,
/// MIAF §7.3.6.4).
fn colors(file: &AvifContext, header: &Dav1dSequenceHeader) -> Colors {
    if let Some(Ok(nclx)) = file.nclx_colour_information_ptr() {
        // SAFETY: a `repr(C)` struct of three bytes and a bool, for callers
        // in C to read; the file outlives this.
        let [primaries, transfer, matrix, full] = unsafe { *nclx.cast::<[u8; 4]>() };
        return Colors { primaries, transfer, matrix, full: full != 0 };
    }
    Colors { primaries: header.pri as u8, transfer: header.trc as u8, matrix: header.mtrx as u8, full: header.color_range != 0 }
}

/// What can be told without decoding.
pub fn check(body: &[u8]) -> Result<AvifContext, &'static str> {
    let file = mp4parse::read_avif(&mut &body[..], ParseStrictness::Permissive).map_err(|_| DAMAGED)?;
    if file.unsupported_features.contains(Feature::Grid) {
        return Err(GRID);
    }
    let data = file.primary_item_coded_data().filter(|d| !d.is_empty()).ok_or(DAMAGED)?;
    let mut header = MaybeUninit::<Dav1dSequenceHeader>::uninit();
    // SAFETY: `data` is as long as it says, and `header` is written if the
    // result is 0.
    let header = unsafe {
        if av1::dav1d_parse_sequence_header(NonNull::new(header.as_mut_ptr()), NonNull::new(data.as_ptr().cast_mut()), data.len()).0 != 0 {
            return Err(DAMAGED);
        }
        header.assume_init()
    };
    if header.max_width as u64 * header.max_height as u64 > picture::MAX_PIXELS {
        return Err(picture::TOO_LARGE);
    }
    let c = colors(&file, &header);
    // PQ and HLG say how bright a screen should be, and need fitting to an
    // ordinary picture's range.
    if matches!(c.transfer, 16 | 18) {
        return Err(HDR);
    }
    if Matrix::of(c.matrix).is_none() {
        return Err(COLORS);
    }
    Ok(file)
}

/// The picture, the right way up, and its color profile unless it's sRGB.
pub fn decode(body: &[u8]) -> Result<(DynamicImage, Option<Vec<u8>>), &'static str> {
    let file = check(body)?;
    let mut decoder = Decoder::new()?;
    let main = decoder.decode(file.primary_item_coded_data().ok_or(DAMAGED)?)?;
    let c = colors(&file, main.header()?);
    let alpha = match file.alpha_item_coded_data() {
        Some(data) => Some(Decoder::new()?.decode(data)?),
        None if file.alpha_item_is_present() => return Err(DAMAGED),
        None => None,
    };
    let mut picture = to_picture(&main, c, alpha.as_ref(), file.premultiplied_alpha)?;
    // MIAF §7.3.6.7: turned first, counterclockwise, and then mirrored.
    picture = match file.image_rotation().map_err(|_| DAMAGED)? {
        ImageRotation::D0 => picture,
        ImageRotation::D90 => picture.rotate270(),
        ImageRotation::D180 => picture.rotate180(),
        ImageRotation::D270 => picture.rotate90(),
    };
    // SAFETY: null, or a property of the file, which is still here.
    picture = match unsafe { file.image_mirror_ptr().map_err(|_| DAMAGED)?.as_ref() } {
        None => picture,
        Some(ImageMirror::TopBottom) => picture.flipv(),
        Some(ImageMirror::LeftRight) => picture.fliph(),
    };
    let profile = match file.icc_colour_information() {
        Some(Ok(p)) => Some(p.to_vec()),
        _ => profile(c)?,
    };
    Ok((picture, profile))
}

/// A profile for colors other than sRGB's. BT.709 has the same ones, and a
/// picture that doesn't say is taken for sRGB.
fn profile(c: Colors) -> Result<Option<Vec<u8>>, &'static str> {
    if matches!(c.primaries, 1 | 2) {
        return Ok(None);
    }
    let named = CicpProfile {
        color_primaries: CicpColorPrimaries::try_from(c.primaries).map_err(|_| COLORS)?,
        transfer_characteristics: match c.transfer {
            2 => TransferCharacteristics::Srgb,
            t => TransferCharacteristics::try_from(t).map_err(|_| COLORS)?,
        },
        matrix_coefficients: MatrixCoefficients::Identity,
        full_range: true,
    };
    let mut p = ColorProfile::new_srgb();
    p.cicp = None;
    p.update_rgb_colorimetry_from_cicp(named);
    // It returns false either way, but only sets this if it knew the colors.
    if p.cicp.is_none() {
        return Err(COLORS);
    }
    p.encode().map(Some).map_err(|_| COLORS)
}

enum Matrix {
    Identity,
    YCgCo,
    /// The weights of red and blue in luma.
    Weights(f32, f32),
}

impl Matrix {
    fn of(number: u8) -> Option<Matrix> {
        Some(match number {
            0 => Matrix::Identity,
            1 => Matrix::Weights(0.2126, 0.0722),
            4 => Matrix::Weights(0.30, 0.11),
            // Unspecified is read as BT.601, as in libavif.
            2 | 5 | 6 => Matrix::Weights(0.299, 0.114),
            7 => Matrix::Weights(0.212, 0.087),
            8 => Matrix::YCgCo,
            9 => Matrix::Weights(0.2627, 0.0593),
            _ => return None,
        })
    }
}

struct Decoder(Option<Dav1dContext>);

impl Decoder {
    fn new() -> Result<Decoder, &'static str> {
        let mut settings = MaybeUninit::<Dav1dSettings>::uninit();
        let mut context = None;
        // SAFETY: the settings are written before they're read.
        let opened = unsafe {
            av1::dav1d_default_settings(NonNull::from(&mut settings).cast());
            let settings = settings.assume_init_mut();
            settings.n_threads = 1;
            settings.max_frame_delay = 1;
            settings.frame_size_limit = picture::MAX_PIXELS as u32;
            // Only the best layer of a picture that has several.
            settings.all_layers = 0;
            av1::dav1d_open(Some(NonNull::from(&mut context)), Some(NonNull::from(settings)))
        };
        if opened.0 == 0 { Ok(Decoder(context)) } else { Err(DAMAGED) }
    }

    /// The last picture in `data`: those before it are rougher versions.
    fn decode(&mut self, data: &[u8]) -> Result<Picture, &'static str> {
        let mut unread = Dav1dData::default();
        // SAFETY: the buffer has room for `data`, and is the decoder's or
        // `dav1d_data_unref`'s to free.
        unsafe {
            let buffer = av1::dav1d_data_create(Some(NonNull::from(&mut unread)), data.len());
            if buffer.is_null() {
                return Err(DAMAGED);
            }
            buffer.copy_from_nonoverlapping(data.as_ptr(), data.len());
        }
        let mut last = None;
        loop {
            // SAFETY: an open context, and data it wrote itself.
            let sent = unread.sz == 0 || unsafe { av1::dav1d_send_data(self.0, Some(NonNull::from(&mut unread))) }.0 == 0;
            let mut found = false;
            while let Some(p) = self.next() {
                last = Some(p);
                found = true;
            }
            if unread.sz == 0 || !(sent || found) {
                break;
            }
        }
        // SAFETY: as above; frees nothing if it was all read.
        unsafe { av1::dav1d_data_unref(Some(NonNull::from(&mut unread))) };
        last.ok_or(DAMAGED)
    }

    fn next(&mut self) -> Option<Picture> {
        let mut p = Picture(Dav1dPicture::default());
        // SAFETY: an open context and an empty picture to fill.
        (unsafe { av1::dav1d_get_picture(self.0, Some(NonNull::from(&mut p.0))) }.0 == 0).then_some(p)
    }
}

impl Drop for Decoder {
    fn drop(&mut self) {
        // SAFETY: opened in `new`; pictures keep what they need.
        unsafe { av1::dav1d_close(Some(NonNull::from(&mut self.0))) };
    }
}

struct Picture(Dav1dPicture);

impl Drop for Picture {
    fn drop(&mut self) {
        // SAFETY: filled by the decoder, or empty.
        unsafe { av1::dav1d_picture_unref(Some(NonNull::from(&mut self.0))) };
    }
}

impl Picture {
    fn header(&self) -> Result<&Dav1dSequenceHeader, &'static str> {
        // SAFETY: the picture holds on to its header.
        unsafe { self.0.seq_hdr.map(|h| h.as_ref()) }.ok_or(DAMAGED)
    }

    fn size(&self) -> (usize, usize) {
        (self.0.p.w as usize, self.0.p.h as usize)
    }

    /// Whether color has half the samples, across and down.
    fn halved(&self) -> (bool, bool) {
        (self.0.p.layout != DAV1D_PIXEL_LAYOUT_I444, self.0.p.layout == DAV1D_PIXEL_LAYOUT_I420)
    }

    fn gray(&self) -> bool {
        self.0.p.layout == DAV1D_PIXEL_LAYOUT_I400
    }

    /// Reads row `y` of a plane into `out`.
    fn row(&self, plane: usize, y: usize, out: &mut Vec<u16>) -> Result<(), &'static str> {
        let (mut w, mut h) = self.size();
        if plane > 0 {
            let (across, down) = self.halved();
            (w, h) = (w.div_ceil(1 + across as usize), h.div_ceil(1 + down as usize));
        }
        let start = self.0.data[plane].ok_or(DAMAGED)?;
        let stride = self.0.stride[plane.min(1)];
        let bytes = if self.0.p.bpc > 8 { 2 } else { 1 };
        if y >= h || stride < (w * bytes) as isize {
            return Err(DAMAGED);
        }
        out.clear();
        // SAFETY: planes hold `h` rows of `stride` bytes, and samples over 8
        // bits are aligned u16s.
        unsafe {
            let row = start.as_ptr().cast::<u8>().offset(y as isize * stride);
            if bytes == 2 {
                out.extend_from_slice(std::slice::from_raw_parts(row.cast::<u16>(), w));
            } else {
                out.extend(std::slice::from_raw_parts(row, w).iter().map(|s| *s as u16));
            }
        }
        Ok(())
    }

    /// Row `y` of a color plane, at the picture's own size: samples in
    /// between are blended. 16 times the samples' value.
    fn color_row(&self, plane: usize, y: usize, rows: &mut [Vec<u16>; 2], out: &mut Vec<f32>) -> Result<(), &'static str> {
        let (w, h) = self.size();
        let (across, down) = self.halved();
        // The nearer sample, and the one on the other side.
        let pair = |at: usize, half: bool, len: usize| {
            let near = at >> half as u32;
            let far = if !half { near } else if at % 2 == 1 { (near + 1).min(len.div_ceil(2) - 1) } else { near.saturating_sub(1) };
            (near, far)
        };
        let (near, far) = pair(y, down, h);
        let [a, b] = rows;
        self.row(plane, near, a)?;
        self.row(plane, far, b)?;
        let mix = |i: usize| 3 * a[i] as u32 + b[i] as u32;
        out.clear();
        out.extend((0..w).map(|x| {
            let (near, far) = pair(x, across, w);
            (3 * mix(near) + mix(far)) as f32
        }));
        Ok(())
    }
}

/// How far samples of so many bits go: what's added to and what one is worth.
fn spread(bits: i32, full: bool, luma: bool) -> (f32, f32) {
    let one = (1 << (bits - 8)) as f32;
    match (full, luma) {
        (true, true) => (0.0, 1.0 / (256.0 * one - 1.0)),
        (true, false) => (128.0 * one, 1.0 / (256.0 * one - 1.0)),
        (false, true) => (16.0 * one, 1.0 / (219.0 * one)),
        (false, false) => (128.0 * one, 1.0 / (224.0 * one)),
    }
}

fn byte(v: f32) -> u8 {
    (v * 255.0).round().clamp(0.0, 255.0) as u8
}

fn to_picture(main: &Picture, c: Colors, alpha: Option<&Picture>, premultiplied: bool) -> Result<DynamicImage, &'static str> {
    let (w, h) = main.size();
    let gray = main.gray();
    let matrix = Matrix::of(c.matrix).ok_or(COLORS)?;
    let identity = matches!(matrix, Matrix::Identity);
    if w == 0 || h == 0 || alpha.is_some_and(|a| a.size() != (w, h)) || (identity && !gray && main.halved().0) {
        return Err(DAMAGED);
    }
    let bits = main.0.p.bpc;
    let ((black, luma), (middle, chroma)) = (spread(bits, c.full, true), spread(bits, c.full, false));
    let (clear, opacity) = match alpha {
        Some(a) => spread(a.0.p.bpc, a.header()?.color_range != 0, true),
        None => (0.0, 1.0),
    };
    let samples = if gray { 1 } else { 3 } + alpha.is_some() as usize;
    let mut out = Vec::with_capacity(w * h * samples);
    let (mut ys, mut us, mut vs, mut alphas, mut rows) = (vec![], vec![], vec![], vec![], [vec![], vec![]]);
    for y in 0..h {
        main.row(0, y, &mut ys)?;
        if !gray {
            main.color_row(1, y, &mut rows, &mut us)?;
            main.color_row(2, y, &mut rows, &mut vs)?;
        }
        if let Some(a) = alpha {
            a.row(0, y, &mut alphas)?;
        }
        for x in 0..w {
            let l = (ys[x] as f32 - black) * luma;
            let a = alpha.map(|_| ((alphas[x] as f32 - clear) * opacity).clamp(0.0, 1.0));
            // Premultiplied colors were made darker by their opacity.
            let whole = |v: f32| byte(match a {
                Some(a) if premultiplied && a > 0.0 => v / a,
                _ => v,
            });
            if gray {
                out.push(whole(l));
            } else {
                let (u, v) = ((us[x] / 16.0 - middle) * chroma, (vs[x] / 16.0 - middle) * chroma);
                let rgb = match matrix {
                    Matrix::Identity => [(vs[x] / 16.0 - black) * luma, l, (us[x] / 16.0 - black) * luma],
                    Matrix::YCgCo => [l - u + v, l + u, l - u - v],
                    Matrix::Weights(r, b) => {
                        let (red, blue) = (l + 2.0 * (1.0 - r) * v, l + 2.0 * (1.0 - b) * u);
                        [red, (l - r * red - b * blue) / (1.0 - r - b), blue]
                    }
                };
                out.extend(rgb.map(whole));
            }
            out.extend(a.map(byte));
        }
    }
    let (w, h) = (w as u32, h as u32);
    match (gray, alpha.is_some()) {
        (true, false) => GrayImage::from_raw(w, h, out).map(Into::into),
        (true, true) => GrayAlphaImage::from_raw(w, h, out).map(Into::into),
        (false, false) => RgbImage::from_raw(w, h, out).map(Into::into),
        (false, true) => RgbaImage::from_raw(w, h, out).map(Into::into),
    }
    .ok_or(DAMAGED)
}

#[cfg(test)]
#[path = "avif_tests.rs"]
mod tests;
