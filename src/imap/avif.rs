//! AVIF for CONVERT: the file read by heif.rs, its AV1 pictures by rav1d,
//! as 8-bit RGB or gray, HDR through tone.rs. Only runs apart (apart.rs):
//! rav1d aborts its process on damaged pictures.
use super::heif::{self, File, Image, Mirror};
use super::picture;
use super::tone::Tone;
use image::{DynamicImage, GrayAlphaImage, GrayImage, RgbImage, RgbaImage};
use moxcms::{CicpColorPrimaries, CicpProfile, ColorProfile, MatrixCoefficients, TransferCharacteristics};
use rav1d::include::dav1d::data::Dav1dData;
use rav1d::include::dav1d::dav1d::{Dav1dContext, Dav1dSettings};
use rav1d::include::dav1d::headers::{Dav1dSequenceHeader, DAV1D_PIXEL_LAYOUT_I400, DAV1D_PIXEL_LAYOUT_I420, DAV1D_PIXEL_LAYOUT_I422, DAV1D_PIXEL_LAYOUT_I444};
use rav1d::include::dav1d::picture::Dav1dPicture;
use rav1d::src::lib as av1;
use std::mem::MaybeUninit;
use std::ptr::NonNull;

const DAMAGED: &str = "This picture can't be read.";
pub const GRID: &str = "This picture's tiles don't fit together.";
pub const COLORS: &str = "The picture's colors aren't known.";

/// Transfer characteristics of HDR (ITU-T H.273).
const PQ: u8 = 16;
const HLG: u8 = 18;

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
fn colors(file: &File, header: &Dav1dSequenceHeader) -> Colors {
    if let Some(([primaries, transfer, matrix], full)) = file.nclx {
        return Colors { primaries, transfer, matrix, full };
    }
    Colors { primaries: header.pri as u8, transfer: header.trc as u8, matrix: header.mtrx as u8, full: header.color_range != 0 }
}

fn sequence_header(data: &[u8]) -> Result<Dav1dSequenceHeader, &'static str> {
    let mut header = MaybeUninit::<Dav1dSequenceHeader>::uninit();
    // SAFETY: `data` is as long as it says, and `header` is written if the
    // result is 0.
    unsafe {
        if av1::dav1d_parse_sequence_header(NonNull::new(header.as_mut_ptr()), NonNull::new(data.as_ptr().cast_mut()), data.len()).0 != 0 {
            return Err(DAMAGED);
        }
        Ok(header.assume_init())
    }
}

/// What tiles of a picture have in common (MIAF §7.3.11.4.1).
fn kind(h: &Dav1dSequenceHeader) -> impl PartialEq {
    ((h.max_width, h.max_height, h.layout, h.hbd), (h.pri as u8, h.trc as u8, h.mtrx as u8, h.color_range))
}

/// The header of an image's first tile, if all of them fit together and
/// aren't too large.
fn check_image(image: &Image) -> Result<Dav1dSequenceHeader, &'static str> {
    let first = sequence_header(image.tiles.first().ok_or(DAMAGED)?)?;
    let (w, h) = (first.max_width as u64, first.max_height as u64);
    if w * h * image.tiles.len() as u64 > picture::MAX_PIXELS {
        return Err(picture::TOO_LARGE);
    }
    let Some((width, height)) = image.size else { return Ok(first) };
    // HEIF §6.6.2.3.1: tiles cover all of the picture. One that's wholly
    // outside it was never meant.
    let covers = |tile: u64, tiles: usize, whole: u32| {
        let last = tile * (tiles as u64 - 1);
        last < whole as u64 && whole as u64 <= last + tile
    };
    // Halved color has no sample to split at an odd edge.
    let across = first.layout == DAV1D_PIXEL_LAYOUT_I420 || first.layout == DAV1D_PIXEL_LAYOUT_I422;
    let even = !(across && image.columns > 1 && w % 2 == 1) && !(first.layout == DAV1D_PIXEL_LAYOUT_I420 && image.rows > 1 && h % 2 == 1);
    if !even || !covers(w, image.columns, width) || !covers(h, image.rows, height) {
        return Err(GRID);
    }
    for tile in &image.tiles[1..] {
        if kind(&sequence_header(tile)?) != kind(&first) {
            return Err(GRID);
        }
    }
    Ok(first)
}

/// What can be told without decoding.
pub fn check(body: &[u8]) -> Result<File<'_>, &'static str> {
    let file = heif::read(body).ok_or(DAMAGED)?;
    let header = check_image(&file.main)?;
    if let Some(alpha) = &file.alpha {
        check_image(alpha)?;
    }
    if Matrix::of(colors(&file, &header).matrix).is_none() {
        return Err(COLORS);
    }
    Ok(file)
}

/// The picture, the right way up, and its color profile unless it's sRGB.
pub fn decode(body: &[u8]) -> Result<(DynamicImage, Option<Vec<u8>>), &'static str> {
    let file = check(body)?;
    let main = Picture::decode(&file.main)?;
    let c = colors(&file, main.tiles[0].header()?);
    let alpha = file.alpha.as_ref().map(Picture::decode).transpose()?;
    let mut picture = to_picture(&main, c, alpha.as_ref(), file.premultiplied)?;
    picture = match file.turns {
        0 => picture,
        1 => picture.rotate270(),
        2 => picture.rotate180(),
        _ => picture.rotate90(),
    };
    picture = match file.mirror {
        None => picture,
        Some(Mirror::TopBottom) => picture.flipv(),
        Some(Mirror::LeftRight) => picture.fliph(),
    };
    let profile = match file.icc {
        // HDR comes out as sRGB, which the file's own profile isn't for.
        _ if matches!(c.transfer, PQ | HLG) => None,
        Some(p) => Some(p.to_vec()),
        None => profile(c)?.map(|p| p.encode().map_err(|_| COLORS)).transpose()?,
    };
    Ok((picture, profile))
}

/// A profile for colors other than sRGB's. BT.709 has the same ones, and a
/// picture that doesn't say is taken for sRGB.
fn profile(c: Colors) -> Result<Option<ColorProfile>, &'static str> {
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
    Ok(Some(p))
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
    /// For pictures of up to so many pixels.
    fn new(most: u64) -> Result<Decoder, &'static str> {
        let mut settings = MaybeUninit::<Dav1dSettings>::uninit();
        let mut context = None;
        // SAFETY: the settings are written before they're read.
        let opened = unsafe {
            av1::dav1d_default_settings(NonNull::from(&mut settings).cast());
            let settings = settings.assume_init_mut();
            settings.n_threads = 1;
            settings.max_frame_delay = 1;
            settings.frame_size_limit = most as u32;
            // Only the best layer of a picture that has several.
            settings.all_layers = 0;
            av1::dav1d_open(Some(NonNull::from(&mut context)), Some(NonNull::from(settings)))
        };
        if opened.0 == 0 { Ok(Decoder(context)) } else { Err(DAMAGED) }
    }

    /// The last picture in `data`: those before it are rougher versions.
    fn decode(&mut self, data: &[u8]) -> Result<Tile, &'static str> {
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

    fn next(&mut self) -> Option<Tile> {
        let mut p = Tile(Dav1dPicture::default());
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

/// One AV1 picture.
struct Tile(Dav1dPicture);

impl Drop for Tile {
    fn drop(&mut self) {
        // SAFETY: filled by the decoder, or empty.
        unsafe { av1::dav1d_picture_unref(Some(NonNull::from(&mut self.0))) };
    }
}

impl Tile {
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

    /// Adds row `y` of a plane to `out`.
    fn row(&self, plane: usize, y: usize, out: &mut Vec<u16>) -> Result<(), &'static str> {
        let (w, h) = plane_size(self.size(), self.halved(), plane);
        let start = self.0.data[plane].ok_or(DAMAGED)?;
        let stride = self.0.stride[plane.min(1)];
        let bytes = if self.0.p.bpc > 8 { 2 } else { 1 };
        if y >= h || stride < (w * bytes) as isize {
            return Err(DAMAGED);
        }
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
}

/// The size of a plane: luma's is 0, color's may be halved.
fn plane_size((w, h): (usize, usize), (across, down): (bool, bool), plane: usize) -> (usize, usize) {
    if plane == 0 { (w, h) } else { (w.div_ceil(1 + across as usize), h.div_ceil(1 + down as usize)) }
}

/// A whole picture: tiles of one size and kind, row by row.
struct Picture {
    tiles: Vec<Tile>,
    columns: usize,
    size: (usize, usize),
}

impl Picture {
    fn decode(image: &Image) -> Result<Picture, &'static str> {
        // A tile can hold more than its first header tells.
        let most = match image.size {
            Some(_) => sequence_header(&image.tiles[0]).map(|h| h.max_width as u64 * h.max_height as u64)?,
            None => picture::MAX_PIXELS,
        };
        let tiles = image.tiles.iter().map(|t| Decoder::new(most)?.decode(t)).collect::<Result<Vec<_>, _>>()?;
        let first = tiles.first().ok_or(DAMAGED)?;
        let mut size = first.size();
        if let Some((w, h)) = image.size {
            // What the headers promised (`check_image`) is what came out.
            let h1 = first.header()?;
            if size != (h1.max_width as usize, h1.max_height as usize) {
                return Err(GRID);
            }
            for t in &tiles {
                if t.size() != size || kind(t.header()?) != kind(h1) || (t.0.p.layout, t.0.p.bpc) != (first.0.p.layout, first.0.p.bpc) {
                    return Err(GRID);
                }
            }
            size = (w as usize, h as usize);
        }
        Ok(Picture { columns: image.columns, size, tiles })
    }

    fn halved(&self) -> (bool, bool) {
        self.tiles[0].halved()
    }

    fn gray(&self) -> bool {
        self.tiles[0].0.p.layout == DAV1D_PIXEL_LAYOUT_I400
    }

    fn bits(&self) -> i32 {
        self.tiles[0].0.p.bpc
    }

    /// Reads row `y` of a plane into `out`, across the tiles.
    fn row(&self, plane: usize, y: usize, out: &mut Vec<u16>) -> Result<(), &'static str> {
        out.clear();
        let halved = self.halved();
        let (_, tile) = plane_size(self.tiles[0].size(), halved, plane);
        let first = y / tile.max(1) * self.columns;
        for t in self.tiles.get(first..first + self.columns).ok_or(DAMAGED)? {
            t.row(plane, y % tile, out)?;
        }
        out.truncate(plane_size(self.size, halved, plane).0);
        Ok(())
    }

    /// Row `y` of a color plane, at the picture's own size: samples in
    /// between are blended. 16 times the samples' value.
    fn color_row(&self, plane: usize, y: usize, rows: &mut [Vec<u16>; 2], out: &mut Vec<f32>) -> Result<(), &'static str> {
        let (w, h) = self.size;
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

/// A picture's colors, a row at a time: from 0 to 1, but not yet cut there.
struct Rows<'a> {
    main: &'a Picture,
    alpha: Option<&'a Picture>,
    matrix: Matrix,
    premultiplied: bool,
    /// What to take off a sample, and what one is worth.
    luma: (f32, f32),
    chroma: (f32, f32),
    opacity: (f32, f32),
    samples: [Vec<u16>; 4],
    halves: [Vec<f32>; 2],
    colors: Vec<[f32; 3]>,
    alphas: Vec<f32>,
}

impl Rows<'_> {
    /// Reads row `y` into `colors` and `alphas`. Gray is the same thrice.
    fn read(&mut self, y: usize) -> Result<(), &'static str> {
        let gray = self.main.gray();
        let [ys, alphas, blend @ ..] = &mut self.samples;
        let [us, vs] = &mut self.halves;
        self.main.row(0, y, ys)?;
        if !gray {
            self.main.color_row(1, y, blend, us)?;
            self.main.color_row(2, y, blend, vs)?;
        }
        self.alphas.clear();
        if let Some(a) = self.alpha {
            a.row(0, y, alphas)?;
            self.alphas.extend(alphas.iter().map(|a| ((*a as f32 - self.opacity.0) * self.opacity.1).clamp(0.0, 1.0)));
        }
        let ((black, luma), (middle, chroma)) = (self.luma, self.chroma);
        self.colors.clear();
        for (x, l) in ys.iter().enumerate() {
            let l = (*l as f32 - black) * luma;
            let mut rgb = [l; 3];
            if !gray {
                let (u, v) = ((us[x] / 16.0 - middle) * chroma, (vs[x] / 16.0 - middle) * chroma);
                rgb = match self.matrix {
                    Matrix::Identity => [(vs[x] / 16.0 - black) * luma, l, (us[x] / 16.0 - black) * luma],
                    Matrix::YCgCo => [l - u + v, l + u, l - u - v],
                    Matrix::Weights(r, b) => {
                        let (red, blue) = (l + 2.0 * (1.0 - r) * v, l + 2.0 * (1.0 - b) * u);
                        [red, (l - r * red - b * blue) / (1.0 - r - b), blue]
                    }
                };
            }
            // Premultiplied colors were made darker by their opacity.
            if self.premultiplied && self.alphas.get(x).is_some_and(|a| *a > 0.0) {
                rgb = rgb.map(|v| v / self.alphas[x]);
            }
            self.colors.push(rgb);
        }
        Ok(())
    }
}

fn to_picture(main: &Picture, c: Colors, alpha: Option<&Picture>, premultiplied: bool) -> Result<DynamicImage, &'static str> {
    let (w, h) = main.size;
    let gray = main.gray();
    let matrix = Matrix::of(c.matrix).ok_or(COLORS)?;
    let identity = matches!(matrix, Matrix::Identity);
    if w == 0 || h == 0 || alpha.is_some_and(|a| a.size != (w, h)) || (identity && !gray && main.halved().0) {
        return Err(DAMAGED);
    }
    let opacity = match alpha {
        Some(a) => spread(a.bits(), a.tiles[0].header()?.color_range != 0, true),
        None => (0.0, 1.0),
    };
    let (luma, chroma) = (spread(main.bits(), c.full, true), spread(main.bits(), c.full, false));
    let mut rows = Rows { main, alpha, matrix, premultiplied, luma, chroma, opacity, samples: Default::default(), halves: Default::default(), colors: vec![], alphas: vec![] };
    let mut tone = None;
    if matches!(c.transfer, PQ | HLG) {
        // HDR that doesn't name its primaries has BT.2020's (BT.2100).
        let named = Colors { primaries: if c.primaries == 2 { 9 } else { c.primaries }, ..c };
        let mut t = Tone::new(c.transfer == HLG, &profile(named)?.unwrap_or_else(ColorProfile::new_srgb));
        let mut peak = 0.0f32;
        for y in 0..h {
            rows.read(y)?;
            let seen = |x: usize| rows.alphas.get(x).is_none_or(|a| *a > 0.0);
            peak = rows.colors.iter().enumerate().filter(|(x, _)| seen(*x)).fold(peak, |p, (_, c)| p.max(t.brightness(*c)));
        }
        t.set_peak(peak);
        tone = Some(t);
    }
    let samples = if gray { 1 } else { 3 } + alpha.is_some() as usize;
    let mut out = Vec::with_capacity(w * h * samples);
    for y in 0..h {
        rows.read(y)?;
        for (x, color) in rows.colors.iter().enumerate() {
            let rgb = tone.as_ref().map_or_else(|| color.map(byte), |t| t.map(*color));
            out.extend_from_slice(if gray { &rgb[..1] } else { &rgb });
            out.extend(rows.alphas.get(x).copied().map(byte));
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
