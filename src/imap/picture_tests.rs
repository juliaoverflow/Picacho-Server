use super::*;
use image::{Delay, GrayImage, Rgb, RgbImage, Rgba, RgbaImage};

fn encoded(p: &DynamicImage, f: ImageFormat) -> Vec<u8> {
    let mut out = Cursor::new(vec![]);
    p.write_to(&mut out, f).unwrap();
    out.into_inner()
}

fn params(p: &[(&str, &str)]) -> Vec<(String, String)> {
    p.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
}

fn red() -> DynamicImage {
    RgbImage::from_pixel(64, 32, Rgb([200, 10, 10])).into()
}

const TYPES: [(&str, ImageFormat); 6] =
    [("image/jpeg", ImageFormat::Jpeg), ("image/png", ImageFormat::Png), ("image/gif", ImageFormat::Gif), ("image/webp", ImageFormat::WebP), ("image/tiff", ImageFormat::Tiff), ("image/bmp", ImageFormat::Bmp)];

#[test]
fn each_type_becomes_a_jpeg_or_png() {
    for (from, f) in TYPES {
        let body = encoded(&red(), f);
        assert!(readable(&body, from), "{from}");
        for (to, want) in &TYPES[..2] {
            let out = convert(&body, from, to, &[]).unwrap();
            assert_eq!(image::guess_format(&out).unwrap(), *want, "{from}");
            let back = image::load_from_memory(&out).unwrap().into_rgb8();
            assert_eq!(back.dimensions(), (64, 32));
            assert!(back.get_pixel(5, 5).0.iter().zip([200, 10, 10]).all(|(a, b)| a.abs_diff(b) < 8), "{from}: {:?}", back.get_pixel(5, 5));
        }
    }
}

#[test]
fn sizes_fit_without_stretching_or_growing() {
    let body = encoded(&red(), ImageFormat::Tiff);
    let size = |p: &[(&str, &str)]| image::load_from_memory(&convert(&body, "image/tiff", "image/jpeg", &params(p)).unwrap()).map(|i| (i.width(), i.height())).unwrap();
    assert_eq!(size(&[("pix-x", "16")]), (16, 8));
    assert_eq!(size(&[("pix-y", "8")]), (16, 8));
    assert_eq!(size(&[("pix-x", "32"), ("pix-y", "4")]), (8, 4));
    assert_eq!(size(&[("pix-x", "640"), ("pix-y", "480")]), (64, 32));
    for bad in ["0", "-3", "a", "", "20001", "99999999999"] {
        assert_eq!(convert(&body, "image/tiff", "image/jpeg", &params(&[("pix-x", bad)])), Err(BAD_SIZE), "{bad}");
    }
}

#[test]
fn large_pictures_keep_their_colors_when_tiny() {
    let white: DynamicImage = image::ImageBuffer::from_pixel(1500, 700, image::Luma([u16::MAX])).into();
    let out = convert(&encoded(&white, ImageFormat::Png), "image/png", "image/png", &params(&[("pix-x", "2")])).unwrap();
    let back = image::load_from_memory(&out).unwrap();
    assert_eq!((back.width(), back.height()), (2, 1));
    assert!(back.into_luma8().pixels().all(|p| p[0] == 255));
}

#[test]
fn transparency_turns_white_and_gray_stays_gray() {
    let clear: DynamicImage = RgbaImage::from_pixel(8, 8, Rgba([0, 0, 0, 0])).into();
    let out = convert(&encoded(&clear, ImageFormat::Png), "image/png", "image/jpeg", &[]).unwrap();
    assert!(image::load_from_memory(&out).unwrap().into_rgb8().pixels().all(|p| p.0.iter().all(|c| *c > 250)));
    let out = convert(&encoded(&clear, ImageFormat::Png), "image/png", "image/png", &[]).unwrap();
    assert!(image::load_from_memory(&out).unwrap().into_rgba8().pixels().all(|p| p[3] == 0));
    let gray: DynamicImage = GrayImage::new(8, 8).into();
    let out = convert(&encoded(&gray, ImageFormat::Png), "image/png", "image/jpeg", &[]).unwrap();
    assert!(!image::load_from_memory(&out).unwrap().color().has_color());
}

/// A JPEG with this Exif orientation, and a place in its metadata.
fn turned(o: u8) -> Vec<u8> {
    let jpeg = encoded(&red(), ImageFormat::Jpeg);
    let mut exif = b"Exif\0\0MM\0\x2a\0\0\0\x08\0\x01\x01\x12\0\x03\0\0\0\x01\0".to_vec();
    exif.extend_from_slice(&[o, 0, 0, 0, 0, 0, 0]);
    exif.extend_from_slice(b"33.4N 111.9W");
    let mut out = jpeg[..2].to_vec();
    out.extend_from_slice(&[0xff, 0xe1]);
    out.extend_from_slice(&(exif.len() as u16 + 2).to_be_bytes());
    out.extend_from_slice(&exif);
    out.extend_from_slice(&jpeg[2..]);
    out
}

#[test]
fn photos_are_turned_upright_and_dont_tell_where() {
    let body = turned(6);
    let out = convert(&body, "image/jpeg", "image/jpeg", &params(&[("pix-x", "16")])).unwrap();
    let back = image::load_from_memory(&out).unwrap();
    assert_eq!((back.width(), back.height()), (16, 32));
    let has = |b: &[u8]| b.windows(5).any(|w| w == b"111.9");
    assert!(has(&body) && !has(&out));
}

#[test]
fn hostile_pictures_are_refused() {
    // A PNG that says it's enormous, one cut short, and other files.
    let mut huge = encoded(&red(), ImageFormat::Png);
    huge[16..24].copy_from_slice(&[0, 0, 0x40, 0, 0, 0, 0x40, 0]);
    let mut wide = huge.clone();
    wide[16..20].copy_from_slice(&[0x7f, 0xff, 0xff, 0xff]);
    let mut bmp = encoded(&red(), ImageFormat::Bmp);
    bmp[18..26].copy_from_slice(&[0, 0x40, 0, 0, 0, 0x40, 0, 0]);
    for (body, from) in [(&huge[..], "image/png"), (&wide, "image/png"), (&bmp, "image/bmp"), (b"<svg/>", "image/png"), (b"", "image/gif"), (b"x", "image/heic")] {
        assert!(!readable(body, from) && convert(body, from, "image/jpeg", &[]).is_err(), "{from}");
    }
    for (from, f) in TYPES {
        let body = encoded(&red(), f);
        for cut in [1, body.len() / 3, body.len() / 2] {
            let _ = convert(&body[..cut], from, "image/png", &[]);
        }
    }
}

/// Three pictures, red to blue, `times` over (0 is forever).
fn moving(times: Option<u16>) -> Vec<u8> {
    let mut out = vec![];
    let mut e = GifEncoder::new(&mut out);
    match times {
        Some(0) => e.set_repeat(Repeat::Infinite).unwrap(),
        Some(n) => e.set_repeat(Repeat::Finite(n)).unwrap(),
        None => {}
    }
    for (i, c) in [[200, 10, 10, 255], [10, 180, 10, 255], [10, 10, 200, 0]].into_iter().enumerate() {
        e.encode_frame(Frame::from_parts(RgbaImage::from_pixel(64, 32, Rgba(c)), 0, 0, Delay::from_numer_denom_ms(100 * (i as u32 + 1), 1))).unwrap();
    }
    drop(e);
    out
}

fn frames(gif: &[u8]) -> Vec<(u32, u32, [u8; 4], u32)> {
    let d = GifDecoder::new(Cursor::new(gif)).unwrap();
    d.into_frames().map(|f| f.unwrap()).map(|f| (f.buffer().width(), f.buffer().height(), f.buffer().get_pixel(5, 5).0, f.delay().numer_denom_ms().0)).collect()
}

#[test]
fn animations_stay_animations_as_gif() {
    for times in [None, Some(0), Some(3)] {
        let out = convert(&moving(times), "image/gif", "image/gif", &params(&[("pix-x", "16")])).unwrap();
        assert_eq!(frames(&out), [(16, 8, [200, 10, 10, 255], 100), (16, 8, [10, 180, 10, 255], 200), (16, 8, [0; 4], 300)]);
        let says = out.windows(11).position(|w| w == b"NETSCAPE2.0").map(|i| u16::from_le_bytes([out[i + 13], out[i + 14]]));
        assert_eq!(says, times);
    }
    // As anything else, the first picture.
    let out = convert(&moving(None), "image/gif", "image/png", &[]).unwrap();
    assert_eq!(image::load_from_memory(&out).unwrap().into_rgb8().get_pixel(5, 5).0, [200, 10, 10]);
}

/// A WebP animation of these pictures, played `times` over: the encoder only
/// makes single ones, which go in as they are.
fn moving_webp(pictures: &[DynamicImage], times: u16) -> Vec<u8> {
    let chunk = |name: &[u8], data: &[u8]| {
        let mut c = [name, &(data.len() as u32).to_le_bytes(), data].concat();
        c.resize(c.len().next_multiple_of(2), 0);
        c
    };
    let size = |p: &DynamicImage| [&(p.width() - 1).to_le_bytes()[..3], &(p.height() - 1).to_le_bytes()[..3]].concat();
    let mut body = chunk(b"VP8X", &[&[0x12, 0, 0, 0][..], &size(&pictures[0])].concat());
    body.extend(chunk(b"ANIM", &[&[0; 4][..], &times.to_le_bytes()].concat()));
    for p in pictures {
        // RIFF, its size and WEBP come before the picture's chunk.
        let one = encoded(p, ImageFormat::WebP);
        body.extend(chunk(b"ANMF", &[&[0; 6][..], &size(p), &[80, 0, 0, 2], &one[12..]].concat()));
    }
    [b"RIFF", &(body.len() as u32 + 4).to_le_bytes()[..], b"WEBP", &body].concat()
}

#[test]
fn webp_becomes_gif_moving_or_not() {
    let blue: DynamicImage = RgbaImage::from_pixel(64, 32, Rgba([10, 10, 200, 255])).into();
    let red = DynamicImage::from(red().into_rgba8());
    for (times, wanted) in [(0, Some(0)), (1, None), (4, Some(3))] {
        let out = convert(&moving_webp(&[red.clone(), blue.clone()], times), "image/webp", "image/gif", &[]).unwrap();
        assert_eq!(frames(&out), [(64, 32, [200, 10, 10, 255], 80), (64, 32, [10, 10, 200, 255], 80)]);
        let says = out.windows(11).position(|w| w == b"NETSCAPE2.0").map(|i| u16::from_le_bytes([out[i + 13], out[i + 14]]));
        assert_eq!(says, wanted, "{times}");
    }
    let out = convert(&encoded(&red, ImageFormat::WebP), "image/webp", "image/gif", &[]).unwrap();
    assert_eq!(frames(&out).len(), 1);
}

/// The pictures of an APNG: a place, how long, and how often it plays.
fn moving_png(png: &[u8], x: u32, y: u32) -> (Vec<([u8; 4], u32)>, u32) {
    let mut r = png::Decoder::new(Cursor::new(png)).read_info().unwrap();
    let plays = *r.info().animation_control().unwrap();
    let frames = image::codecs::png::PngDecoder::new(Cursor::new(png)).unwrap().apng().unwrap().into_frames();
    let all: Vec<_> = frames.map(|f| f.unwrap()).map(|f| (f.buffer().get_pixel(x, y).0, f.delay().numer_denom_ms())).map(|(p, (n, d))| (p, n / d)).collect();
    assert_eq!(all.len(), plays.num_frames as usize);
    // And as a reader that checks every part of it.
    let mut buffer = vec![0; r.output_buffer_size().unwrap()];
    for _ in &all {
        r.next_frame(&mut buffer).unwrap();
    }
    r.finish().unwrap();
    (all, plays.num_plays)
}

#[test]
fn animations_stay_animations_as_apng() {
    for (times, plays) in [(None, 1), (Some(0), 0), (Some(3), 4)] {
        let out = convert(&moving(times), "image/gif", "image/apng", &params(&[("pix-x", "16")])).unwrap();
        assert_eq!(image::load_from_memory(&out).unwrap().into_rgba8().dimensions(), (16, 8));
        assert_eq!(moving_png(&out, 5, 5), (vec![([200, 10, 10, 255], 100), ([10, 180, 10, 255], 200), ([0; 4], 300)], plays));
    }
    // Half see-through, which GIF can't be, and only part of it changes.
    let first = RgbaImage::from_fn(64, 32, |x, _| Rgba([x as u8 * 3, 7, 9, 128]));
    let mut second = first.clone();
    second.put_pixel(40, 20, Rgba([1, 2, 3, 77]));
    let still = moving_webp(&[first.clone().into(), first.clone().into(), second.into()], 1);
    let out = convert(&still, "image/webp", "image/apng", &[]).unwrap();
    let at = |x, y| moving_png(&out, x, y).0.iter().map(|(p, _)| *p).collect::<Vec<_>>();
    assert_eq!(at(40, 20), [[120, 7, 9, 128], [120, 7, 9, 128], [1, 2, 3, 77]]);
    assert_eq!(at(41, 20), [[123, 7, 9, 128]; 3]);
    let once = convert(&moving_webp(&[first.clone().into()], 1), "image/webp", "image/apng", &[]).unwrap();
    assert!(out.len() < once.len() + 300, "{} {}", out.len(), once.len());
    // A picture that doesn't move is an animation of one.
    let out = convert(&encoded(&first.into(), ImageFormat::WebP), "image/webp", "image/apng", &[]).unwrap();
    assert_eq!(moving_png(&out, 1, 1), (vec![([3, 7, 9, 128], 0)], 1));
    // Only what's asked for moves.
    assert!(convert(&moving(None), "image/gif", "image/png", &[]).unwrap().windows(4).all(|w| w != b"acTL"));
}

#[test]
fn endless_animations_are_refused() {
    // One pixel changes, on a large picture, thousands of times: small to
    // send, and long to do.
    let mut gif = vec![];
    let mut e = GifEncoder::new(&mut gif);
    e.encode_frame(Frame::new(RgbaImage::new(4000, 4000))).unwrap();
    for _ in 0..5000 {
        e.encode_frame(Frame::new(RgbaImage::new(1, 1))).unwrap();
    }
    drop(e);
    assert!(gif.len() < 1 << 20);
    let start = Instant::now();
    assert!(matches!(convert(&gif, "image/gif", "image/gif", &[]), Err(TOO_LONG | UNWRITABLE)));
    assert!(start.elapsed() < 2 * TIME);
    let start = Instant::now();
    assert!(matches!(convert(&gif, "image/gif", "image/apng", &[]), Err(TOO_LONG | UNWRITABLE)));
    assert!(start.elapsed() < 2 * TIME);
    let cut = moving(None);
    for n in [1, cut.len() / 3, cut.len() / 2, cut.len() - 20] {
        let _ = convert(&cut[..n], "image/gif", "image/gif", &[]);
        let _ = convert(&cut[..n], "image/gif", "image/apng", &[]);
    }
}

#[test]
fn animations_of_nothing_are_refused() {
    let gif = moving(None);
    // Its first extension swallows the pictures: it starts well, with none.
    let mut none = moving(Some(0));
    let at = none.windows(6).position(|w| w == b"APE2.0").unwrap();
    let end = at + none[at..].iter().position(|b| *b == 0x2c).unwrap();
    none.drain(at..=end);
    assert!(readable(&none, "image/gif"));
    assert_eq!(convert(&none, "image/gif", "image/gif", &[]), Err(DAMAGED));
    let mut flat = gif;
    flat[6..8].copy_from_slice(&[0, 0]);
    assert!(!readable(&flat, "image/gif") && convert(&flat, "image/gif", "image/gif", &[]).is_err());
}

/// A PNG's checksums as they should be, so that what's changed is read.
fn checked(png: &mut [u8]) {
    let mut at = 8;
    while let Some(n) = png.get(at..at + 4).map(|n| u32::from_be_bytes([n[0], n[1], n[2], n[3]]) as usize) {
        let Some(end) = at.checked_add(8 + n).filter(|e| e + 4 <= png.len()) else { return };
        let mut sum = flate2::Crc::new();
        sum.update(&png[at + 4..end]);
        png[end..end + 4].copy_from_slice(&sum.sum().to_be_bytes());
        at = end + 4;
    }
}

#[test]
fn fuzzed() {
    use crate::fuzz;
    let mut some: Vec<(&str, Vec<u8>)> = vec![];
    let shades: DynamicImage = RgbaImage::from_fn(37, 21, |x, y| Rgba([x as u8 * 6, y as u8 * 12, 90, if x > 30 { 0 } else { 255 }])).into();
    for (from, f) in TYPES {
        some.push((from, encoded(&red(), f)));
        let p = if from == "image/jpeg" { shades.to_rgb8().into() } else { shades.clone() };
        some.push((from, encoded(&p, f)));
        if from != "image/gif" && from != "image/webp" {
            some.push((from, encoded(&shades.to_luma8().into(), f)));
        }
    }
    some.push(("image/jpeg", turned(6)));
    some.push(("image/gif", moving(Some(0))));
    some.push(("image/webp", moving_webp(&[DynamicImage::from(red().into_rgba8()), shades.clone()], 2)));
    let bodies: Vec<&[u8]> = some.iter().map(|(_, b)| &b[..]).collect();
    const WORDS: &[&[u8]] = &[b"\xff\xd8", b"\xff\xda", b"\xff\xc0", b"\xff\xe1", b"\xff\xe2", b"\xff\xff\xff\xff", b"\x7f\xff", b"\0\0", b"IDAT", b"iCCP", b"tRNS", b"acTL", b"ANMF", b"VP8X", b"ALPH", b"NETSCAPE2.0", b"\x21\xf9\x04", b"\x2c", b"II*\0", b"MM\0*", b"\0\0\x4e\x20"];
    fuzz::run("picture", 250, |r| {
        let (mut from, body) = &some[r.below(some.len())];
        let mut body = body.clone();
        if !r.one_in(20) {
            fuzz::mutate(r, &mut body, WORDS, &bodies);
        }
        if from == "image/png" {
            checked(&mut body);
        }
        if r.one_in(20) {
            from = r.pick(&TYPES.map(|(t, _)| t));
        }
        let to = r.pick(&["image/jpeg", "image/png", "image/gif"]);
        if to == "image/gif" && !matches!(from, "image/gif" | "image/webp") {
            return;
        }
        let (x, y) = ([1, 2, 16, 64, 500, MAX_SIDE][r.below(6)], [1, 3, 20, 32, 500, MAX_SIDE][r.below(6)]);
        let asked = params(&[("pix-x", &x.to_string()), ("pix-y", &y.to_string())]);
        let size = decoder(&body, from).map(|d| d.dimensions());
        let start = Instant::now();
        let (made, held) = fuzz::memory(|| convert(&body, from, to, &asked));
        assert!(start.elapsed() < 2 * TIME, "{:?}", start.elapsed());
        assert!(held < 3 * MAX_MEMORY as usize, "{held} bytes for {} of {from}", body.len());
        assert!(made.is_err() || readable(&body, from));
        let Ok(made) = made else { return };
        let (w, h) = size.unwrap();
        let most = w.max(h);
        if to == "image/gif" {
            for f in GifDecoder::new(Cursor::new(&made)).unwrap().into_frames() {
                let (a, b) = f.unwrap_or_else(|e| panic!("{e}: {w}x{h} in {x}x{y}, {from} {body:x?} {made:x?}")).into_buffer().dimensions();
                assert!(a <= x && b <= y && a.max(b) <= most, "{w}x{h} in {x}x{y}: {a}x{b}");
            }
            return;
        }
        let d = decoder(&made, to).unwrap();
        let (a, b) = d.dimensions();
        assert!(a <= x && b <= y && a.max(b) <= most, "{w}x{h} in {x}x{y}: {a}x{b}");
        DynamicImage::from_decoder(d).unwrap();
    });
}
