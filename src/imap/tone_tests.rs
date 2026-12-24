use super::*;

fn tone(hlg: bool, peak: f32) -> Tone {
    let mut t = Tone::new(hlg, &ColorProfile::new_bt2020());
    t.set_peak(peak);
    t
}

#[test]
fn code_values_are_those_of_the_standards() {
    // BT.2408 table 1: white is 58% in PQ and 75% in HLG.
    assert!((pq(203.0) - 0.5807).abs() < 1e-4 && (pq_light(0.5807) - 203.0).abs() < 0.2);
    assert!((pq(1000.0) - 0.7518).abs() < 1e-4 && (pq_light(1.0) - 10_000.0).abs() < 1.0);
    let t = tone(true, 1000.0);
    assert!((t.brightness([0.75; 3]) - 203.0).abs() < 1.0 && (t.brightness([1.0; 3]) - 1000.0).abs() < 1.0);
}

#[test]
fn white_is_white_and_only_brighter_pictures_are_pressed() {
    let gray = |peak, nits| tone(false, peak).map([pq(nits); 3]);
    assert_eq!((gray(203.0, 203.0), gray(100.0, 0.0)), ([255; 3], [0; 3]));
    // 100 cd/m² of 203, as sRGB; the same up to a peak of 1000.
    for peak in [100.0, 203.0] {
        assert!(gray(peak, 100.0)[0].abs_diff(186) <= 1);
    }
    for (nits, want) in [(50.0, 136), (100.0, 186), (203.0, 229), (500.0, 253), (1000.0, 255)] {
        assert!(gray(1000.0, nits)[0].abs_diff(want) <= 1, "{nits}");
    }
    let t = tone(false, 10_000.0);
    let steps: Vec<u8> = (0..=100).map(|i| t.map([i as f32 / 100.0; 3])[1]).collect();
    assert!(steps.is_sorted() && steps[100] == 255 && steps[80] < 255, "{steps:?}");
}

#[test]
fn hues_stay_and_odd_numbers_do_no_harm() {
    let t = tone(false, 4000.0);
    let [r, g, b] = t.map([pq(2000.0), pq(1900.0), pq(1900.0)]);
    assert!(r > g && g.abs_diff(b) <= 1);
    assert_eq!(t.map([f32::NAN; 3]), [0; 3]);
    t.map([f32::INFINITY, -1.0, 7.0]);
}
