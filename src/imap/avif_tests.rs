use super::heif::tests::{file, plain};
use super::*;

macro_rules! avif {
    ($name:literal) => {
        include_bytes!(concat!("../../tests/fixtures/avif/", $name, ".avif"))
    };
}

const RED: [u8; 4] = [200, 10, 10, 255];
const BLUE: [u8; 4] = [10, 10, 200, 255];
const GREEN: [u8; 4] = [10, 180, 10, 255];
const HALF_GREEN: [u8; 4] = [10, 180, 10, 128];

/// The corners: top left and right, bottom left and right.
fn corners(p: &DynamicImage) -> [[u8; 4]; 4] {
    let p = p.to_rgba8();
    let (w, h) = p.dimensions();
    [(3, 3), (w - 4, 3), (3, h - 4), (w - 4, h - 4)].map(|(x, y)| p.get_pixel(x, y).0)
}

#[track_caller]
fn assert_corners(body: &[u8], size: (u32, u32), want: [[u8; 4]; 4]) {
    let (p, profile) = decode(body).unwrap();
    assert_eq!((p.width(), p.height()), size);
    assert_eq!(profile, None);
    let got = corners(&p);
    assert!(got.iter().flatten().zip(want.iter().flatten()).all(|(a, b)| a.abs_diff(*b) <= 4), "{got:?}");
}

#[test]
fn colors_come_out_as_they_went_in() {
    let opaque = [RED, BLUE, GREEN, GREEN];
    assert_corners(avif!("photo"), (64, 48), opaque);
    assert_corners(avif!("half"), (64, 48), opaque);
    assert_corners(avif!("odd"), (63, 47), opaque);
    assert_corners(avif!("identity"), (64, 48), opaque);
    assert_corners(avif!("ycgco"), (64, 48), opaque);
    let clear = [RED, BLUE, HALF_GREEN, HALF_GREEN];
    assert_corners(avif!("clear10"), (64, 48), clear);
    assert_corners(avif!("premultiplied"), (64, 48), clear);
    assert!(!decode(avif!("gray")).unwrap().0.color().has_color());
}

#[test]
fn turned_pictures_come_out_upright() {
    // Counterclockwise first, then left and right swapped; ImageMagick and
    // ffmpeg agree. Limited range, too.
    assert_corners(avif!("turned"), (48, 64), [GREEN, BLUE, GREEN, RED]);
}

#[test]
fn other_colors_keep_their_profile() {
    let (_, profile) = decode(avif!("p3")).unwrap();
    let p = ColorProfile::new_from_slice(&profile.unwrap()).unwrap();
    let p3 = ColorProfile::new_display_p3();
    assert!((p.red_colorant.x - p3.red_colorant.x).abs() < 0.01 && (p.green_colorant.y - p3.green_colorant.y).abs() < 0.01, "{:?}", p.red_colorant);
}

#[test]
fn what_cant_come_out_right_is_refused() {
    for (body, why) in [(&b""[..], DAMAGED), (b"\0\0\0\x0cftypavif", DAMAGED), (b"<svg/>", DAMAGED)] {
        assert_eq!(check(body).map(|_| ()), Err(why));
        assert_eq!(decode(body).map(|_| ()), Err(why));
    }
    assert!(check(avif!("photo")).is_ok());
    // Its size is in the AV1 sequence header: 16 bits of ones is 65536.
    assert!(check(&avif!("photo")[..200]).is_err());
}

/// `tiles.avif` with other numbers in its grid: rows, columns and size.
fn regrid(rows: u8, columns: u8, width: u16, height: u16) -> Vec<u8> {
    let mut body = avif!("tiles").to_vec();
    let at = body.windows(8).position(|w| w == [0, 0, 1, 2, 0, 192, 0, 128]).unwrap();
    let ([a, b], [c, d]) = (width.to_be_bytes(), height.to_be_bytes());
    body[at..at + 8].copy_from_slice(&[0, 0, rows - 1, columns - 1, a, b, c, d]);
    body
}

#[test]
fn tiles_are_joined() {
    assert_corners(avif!("grid"), (128, 64), [[254, 0, 0, 255]; 4]);
    assert_corners(avif!("tiles"), (192, 128), [RED, BLUE, GREEN, GREEN]);
    // Alpha has tiles too, and the whole is turned.
    assert_corners(avif!("tiles-alpha"), (128, 192), [BLUE, HALF_GREEN, RED, HALF_GREEN]);
    // The last tiles reach past the picture. Every row and column is right.
    let whole = decode(avif!("tiles")).unwrap().0;
    let part = decode(&regrid(2, 3, 189, 101)).unwrap().0;
    assert_eq!((part.width(), part.height()), (189, 101));
    assert!(part.to_rgb8().enumerate_pixels().all(|(x, y, p)| p.0.iter().zip(whole.to_rgb8().get_pixel(x, y).0).all(|(a, b)| a.abs_diff(b) <= 8)));
}

#[test]
fn tiles_that_dont_fit_are_refused() {
    for (rows, columns, w, h, why) in [
        (2, 3, 193, 128, GRID),
        (2, 3, 192, 129, GRID),
        (2, 3, 128, 128, GRID),
        (2, 3, 192, 64, GRID),
        (2, 3, 0, 0, GRID),
        (3, 2, 192, 128, GRID),
        (2, 2, 128, 128, DAMAGED),
        (255, 255, 192, 128, DAMAGED),
    ] {
        assert_eq!(check(&regrid(rows, columns, w, h)).map(|_| ()), Err(why), "{rows} {columns} {w} {h}");
    }
    let tile = |b| heif::read(b).unwrap().main.tiles.remove(0).into_owned();
    let (photo, half, gray, odd) = (tile(avif!("photo")), tile(avif!("half")), tile(avif!("gray")), tile(avif!("odd")));
    let grid = |tiles: &[&[u8]], w: u8, h: u8| {
        let mut items = vec![plain(1, b"grid", &[0, 0, 0, tiles.len() as u8 - 1, 0, w, 0, h])];
        items.extend(tiles.iter().enumerate().map(|(i, t)| plain(i as u32 + 2, b"av01", t)));
        file(&items, &[(b"dimg", 1, (2..tiles.len() as u32 + 2).collect())])
    };
    assert_corners(&grid(&[&photo, &photo], 128, 48), (128, 48), [RED, BLUE, GREEN, GREEN]);
    for other in [&half, &gray, &odd] {
        assert_eq!(check(&grid(&[&photo, other], 127, 47)).map(|_| ()), Err(GRID));
    }
    // Halved color doesn't meet at an odd edge.
    assert_eq!(check(&grid(&[&odd, &odd], 126, 47)).map(|_| ()), Err(GRID));
    // The same tile a thousand times is as large as a thousand tiles.
    let mut big = photo.clone();
    let many = |t: &[u8]| file(&[plain(1, b"grid", &[0, 1, 31, 31, 0, 0, 8, 0, 0, 0, 6, 0]), plain(2, b"av01", t)], &[(b"dimg", 1, vec![2; 1024])]);
    assert!(check(&many(&photo)).is_ok());
    // Its size is in the sequence header: four bits each for how long the
    // numbers are, and then the numbers.
    let at = big.windows(3).position(|w| w[0] == 0x0a).unwrap();
    big[at + 3..at + 6].fill(0xff);
    assert!(check(&many(&big)).is_err());
}

#[test]
fn hdr_fits_an_ordinary_picture() {
    let near = |body, want: [[u8; 3]; 3]| {
        let (p, profile) = decode(body).unwrap();
        assert_eq!(profile, None);
        let p = p.to_rgb8();
        let got = [(3, 3), (60, 3), (3, 44)].map(|(x, y)| p.get_pixel(x, y).0);
        assert!(got.iter().flatten().zip(want.iter().flatten()).all(|(a, b)| a.abs_diff(*b) <= 3), "{got:?}");
    };
    // Computed apart from this code, from the formulas in BT.2100, BT.2390
    // and BT.2087.
    near(avif!("pq"), [[187; 3], [255; 3], [255, 30, 0]]);
    near(avif!("hlg"), [[140; 3], [254; 3], [169, 87, 57]]);
}
