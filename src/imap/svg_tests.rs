use super::*;
use base64::Engine;

fn svg(attributes: &str, inside: &str) -> Vec<u8> {
    format!("<svg xmlns='http://www.w3.org/2000/svg' xmlns:xlink='http://www.w3.org/1999/xlink' {attributes}>{inside}</svg>").into_bytes()
}

fn drawn(body: &[u8], x: Option<u32>, y: Option<u32>) -> RgbaImage {
    draw(&read(body).unwrap(), x, y).unwrap().into_rgba8()
}

const LEFT: &str = "<rect width='20' height='20' fill='#c80a0a'/>";

#[test]
fn drawings_come_out_at_the_size_asked_for() {
    let body = svg("width='40' height='20'", LEFT);
    let p = drawn(&body, None, None);
    assert_eq!(p.dimensions(), (40, 20));
    assert_eq!((p.get_pixel(5, 5).0, p.get_pixel(30, 5).0), ([200, 10, 10, 255], [0; 4]));
    // Larger as well, never stretched.
    assert_eq!(drawn(&body, Some(400), None).dimensions(), (400, 200));
    assert_eq!(drawn(&body, Some(400), Some(20)).dimensions(), (40, 20));
    assert_eq!(drawn(&body, Some(10), None).dimensions(), (10, 5));
    assert_eq!(drawn(&svg("viewBox='0 0 30 10'", LEFT), None, None).dimensions(), (30, 10));
    // Huge ones are drawn smaller.
    let p = drawn(&svg("width='1e6' height='1e6' viewBox='0 0 40 40'", LEFT), None, None);
    assert!(p.width() == p.height() && p.width() >= 3900 && p.width() as f32 * p.height() as f32 <= MAX_PIXELS * 1.001, "{}", p.width());
    assert_eq!(drawn(&svg("width='1e6' height='1'", LEFT), None, None).dimensions(), (8192, 1));
    // Half see-through is half see-through, not darker.
    let p = drawn(&svg("width='9' height='9'", "<rect width='9' height='9' fill='#c80a0a' opacity='.5'/>"), None, None);
    assert!(p.get_pixel(4, 4).0.iter().zip([200, 10, 10, 128]).all(|(a, b)| a.abs_diff(b) < 3), "{:?}", p.get_pixel(4, 4));
}

#[test]
fn drawing_programs_files_are_read() {
    let body = "\u{feff}<?xml version='1.0' encoding='utf-8'?><!DOCTYPE svg [<!ENTITY ns 'http://www.w3.org/2000/svg'><!ENTITY c '#c80a0a'>]><svg xmlns='&ns;' width='20' height='20'><style>.a{fill:&c;}</style><text> </text><defs><rect id='r' class='a' width='20' height='20'/></defs><use href='#r'/></svg>";
    assert_eq!(drawn(body.as_bytes(), None, None).get_pixel(5, 5).0, [200, 10, 10, 255]);
}

#[test]
fn incomplete_drawings_are_refused() {
    let png = picture::write(RgbaImage::from_pixel(4, 4, image::Rgba([200, 10, 10, 255])).into(), None, "image/png").unwrap();
    let data = |t: &str, b: &[u8]| format!("<image width='20' height='20' xlink:href='data:{t};base64,{}'/>", base64::engine::general_purpose::STANDARD.encode(b));
    let p = drawn(&svg("width='20' height='20'", &data("image/png", &png)), None, None);
    assert_eq!(p.get_pixel(9, 9).0, [200, 10, 10, 255]);
    let huge = {
        let mut p = png.clone();
        p[16..24].copy_from_slice(&[0, 0, 0x40, 0, 0, 0, 0x40, 0]);
        p
    };
    for (inside, why) in [
        ("<text y='10'>Total</text>", TEXT),
        ("<g><text><tspan>Total</tspan></text></g>", TEXT),
        ("<switch><foreignObject width='9' height='9'><p xmlns='http://www.w3.org/1999/xhtml'>x</p></foreignObject></switch>", TEXT),
        ("<image width='9' height='9' href='https://x.test/a.png'/>", OUTSIDE),
        ("<image width='9' height='9' href='/etc/passwd'/>", OUTSIDE),
        ("<image width='9' height='9' href='file:///etc/passwd'/>", OUTSIDE),
        ("<filter id='f'><feImage href='https://x.test/a.png'/></filter><rect width='9' height='9' filter='url(#f)'/>", OUTSIDE),
        ("<use href='https://x.test/a.svg#b'/>", OUTSIDE),
        ("<linearGradient id='g' xlink:href='a.svg#b'/>", OUTSIDE),
        ("<style>@import url(https://x.test/a.css);</style>", OUTSIDE),
        (&data("image/svg+xml", &svg("width='9' height='9'", "<text>x</text>")), OUTSIDE),
        (&data("image/png", &huge), OUTSIDE),
        (&data("image/png", b"not one"), OUTSIDE),
    ] {
        let body = svg("width='20' height='20'", &format!("{LEFT}{inside}"));
        assert_eq!(read(&body).map(|_| ()), Err(why), "{inside}");
    }
    let styled = [b"<?xml-stylesheet href='https://x.test/a.css'?>".to_vec(), svg("width='9' height='9'", LEFT)].concat();
    assert_eq!(read(&styled).map(|_| ()), Err(OUTSIDE));
    for bad in [&b""[..], b"<svg", b"<html/>", b"\xff\xfe<\0s\0", b"\x1f\x8b\x08"] {
        assert_eq!(read(bad).map(|_| ()), Err(DAMAGED), "{bad:?}");
    }
    let deep = svg("width='9' height='9'", &format!("{}{LEFT}{}", "<g>".repeat(300), "</g>".repeat(300)));
    assert_eq!(read(&deep).map(|_| ()), Err(DAMAGED));
}
