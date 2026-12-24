//! HDR colors (ITU-R BT.2100, PQ and HLG) as those of an ordinary sRGB
//! picture. White is 203 cd/m² (ITU-R BT.2408 §2.1). Brighter pictures are
//! fitted under it by the curve of ITU-R BT.2390 §5.4.1, which leaves dark
//! colors as they are and presses together what's between there and the
//! picture's own brightest point. It goes by a color's largest part, so hues
//! stay. Colors sRGB doesn't have are cut to its edge.
use moxcms::{ColorProfile, Matrix3f, Vector3f};

const WHITE: f32 = 203.0;
/// The brightest PQ knows, and the screen HLG is shown on (BT.2100 table 5).
const MOST: f32 = 10_000.0;
const HLG_SCREEN: f32 = 1000.0;
const STEPS: usize = 1 << 14;

pub struct Tone {
    hlg: bool,
    /// Light by code value: cd/m² for PQ, a share of the scene's for HLG.
    light: Vec<f32>,
    /// What a color is multiplied by, by its largest part. sRGB's white is 1.
    curve: Vec<f32>,
    /// HLG's gain, by the scene's luminance.
    gain: Vec<f32>,
    /// sRGB's code value, by light.
    code: Vec<u8>,
    to_srgb: Matrix3f,
}

/// `f` at every step from 0 to 1.
fn table<T>(f: impl Fn(f32) -> T) -> Vec<T> {
    (0..STEPS).map(|i| f(i as f32 / (STEPS - 1) as f32)).collect()
}

/// A table's entry for `v`. Not a number is 0.
fn at<T: Copy>(table: &[T], v: f32) -> T {
    table[(v.clamp(0.0, 1.0) * (STEPS - 1) as f32 + 0.5) as usize]
}

/// Dark light needs finer steps than bright light.
fn step(light: f32) -> f32 {
    light.max(0.0).sqrt().sqrt()
}

const M1: f32 = 2610.0 / 16384.0;
const M2: f32 = 2523.0 / 32.0;
const C1: f32 = 3424.0 / 4096.0;
const C2: f32 = 2413.0 / 128.0;
const C3: f32 = 2392.0 / 128.0;

/// PQ's code value for a brightness (BT.2100 table 4).
fn pq(nits: f32) -> f32 {
    let y = (nits / MOST).clamp(0.0, 1.0).powf(M1);
    ((C1 + C2 * y) / (1.0 + C3 * y)).powf(M2)
}

fn pq_light(code: f32) -> f32 {
    let e = code.powf(1.0 / M2);
    MOST * ((e - C1).max(0.0) / (C2 - C3 * e)).powf(1.0 / M1)
}

/// HLG's inverse OETF (BT.2100 table 5).
fn hlg_light(code: f32) -> f32 {
    if code <= 0.5 { code * code / 3.0 } else { (((code - 0.559_910_7) / 0.178_832_77).exp() + 0.284_668_92) / 12.0 }
}

/// The brightness shown for `nits` (BT.2390 §5.4.1, black at 0).
fn shown(nits: f32, peak: f32) -> f32 {
    if peak <= WHITE {
        return nits;
    }
    let source = pq(peak);
    let most = pq(WHITE) / source;
    let knee = 1.5 * most - 0.5;
    let e = pq(nits) / source;
    if e < knee {
        return nits;
    }
    let t = ((e - knee) / (1.0 - knee)).min(1.0);
    let (t2, t3) = (t * t, t * t * t);
    let p = (2.0 * t3 - 3.0 * t2 + 1.0) * knee + (t3 - 2.0 * t2 + t) * (1.0 - knee) + (3.0 * t2 - 2.0 * t3) * most;
    pq_light(p * source)
}

fn srgb(light: f32) -> f32 {
    if light <= 0.003_130_8 { 12.92 * light } else { 1.055 * light.powf(1.0 / 2.4) - 0.055 }
}

impl Tone {
    /// For colors with the primaries of `profile`.
    pub fn new(hlg: bool, profile: &ColorProfile) -> Tone {
        let to_srgb = ColorProfile::new_srgb().colorant_matrix().inverse().mat_mul(profile.colorant_matrix()).to_f32();
        Tone {
            hlg,
            light: table(if hlg { hlg_light } else { pq_light }),
            curve: vec![],
            // Gamma 1.2, and `step` is a fourth root.
            gain: table(|v| HLG_SCREEN * v.powf(0.8)),
            code: table(|v| (srgb(v.powi(4)) * 255.0).round() as u8),
            to_srgb,
        }
    }

    /// What a screen shows, in cd/m².
    fn light(&self, color: [f32; 3]) -> [f32; 3] {
        let [r, g, b] = color.map(|c| at(&self.light, c));
        if !self.hlg {
            return [r, g, b];
        }
        // The OOTF, which goes by luminance.
        let gain = at(&self.gain, step(0.2627 * r + 0.6780 * g + 0.0593 * b));
        [r * gain, g * gain, b * gain]
    }

    pub fn brightness(&self, color: [f32; 3]) -> f32 {
        if !self.hlg {
            return at(&self.light, color.into_iter().fold(0.0, f32::max));
        }
        self.light(color).into_iter().fold(0.0, f32::max)
    }

    /// The picture's brightest point, to be set before `map`.
    pub fn set_peak(&mut self, peak: f32) {
        self.curve = table(|v| {
            let nits = MOST * v.powi(4);
            if nits > 0.0 { shown(nits, peak) / nits / WHITE } else { 1.0 / WHITE }
        });
    }

    pub fn map(&self, color: [f32; 3]) -> [u8; 3] {
        let light = self.light(color);
        let most = light.into_iter().fold(0.0, f32::max);
        let factor = at(&self.curve, step(most / MOST));
        let v = self.to_srgb.mul_vector(Vector3f { v: light.map(|l| l * factor) });
        v.v.map(|l| at(&self.code, step(l)))
    }
}

#[cfg(test)]
#[path = "tone_tests.rs"]
mod tests;
