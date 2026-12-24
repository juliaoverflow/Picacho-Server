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
    for (body, why) in [(&avif!("hdr")[..], HDR), (&avif!("grid")[..], GRID), (b"", DAMAGED), (b"\0\0\0\x0cftypavif", DAMAGED), (b"<svg/>", DAMAGED)] {
        assert_eq!(check(body).map(|_| ()), Err(why));
        assert_eq!(decode(body).map(|_| ()), Err(why));
    }
    assert!(check(avif!("photo")).is_ok());
    // Its size is in the AV1 sequence header: 16 bits of ones is 65536.
    assert!(check(&avif!("photo")[..200]).is_err());
}
