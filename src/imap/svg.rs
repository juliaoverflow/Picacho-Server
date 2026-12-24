//! SVG for CONVERT, drawn as in an `<img>` (SVG 2 §2.9.7, "secure static
//! mode"): no scripts, no animation, nothing fetched. Text is drawn in the
//! server's own fonts (assets/fonts), so a drawing comes out the same on
//! every host. What would come out incomplete is refused: text no font here
//! has, or in a font of its own, and drawings that need other files. Only
//! runs apart (apart.rs), which bounds its time and memory.
use super::picture;
use image::{DynamicImage, ImageFormat, RgbaImage};
use resvg::usvg::{self, roxmltree, Font, FontData, FontFamily, FontKey, FontResolver, FontStyle, Group, ImageHrefResolver, ImageKind, Node, Options, Resolvers, Tree};
use resvg::{render, tiny_skia};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_NODES: u32 = 500_000;
const MAX_DEPTH: u32 = 256;
/// Largest picture drawn. A drawing larger than this is drawn smaller.
const MAX_SIDE: f32 = 8192.0;
const MAX_PIXELS: f32 = 16_000_000.0;

const DAMAGED: &str = "This picture can't be read.";
pub const TEXT: &str = "This drawing has text the server can't draw.";
pub const OUTSIDE: &str = "This drawing needs files that aren't in it.";

/// Elements whose `href` stands for more of the drawing. `image` and
/// `feImage` go through the resolver.
const LINKING: &[&str] = &["use", "linearGradient", "radialGradient", "pattern", "filter"];

macro_rules! font {
    ($file:literal) => {
        include_bytes!(concat!("../../assets/fonts/", $file, ".ttf"))
    };
}

/// Sans, serif and monospaced, as wide as Arial, Times New Roman and Courier
/// New: each regular, bold, italic and both. Then one for what they lack.
const FONTS: [&[u8]; 13] = [
    font!("liberation/LiberationSans-Regular"),
    font!("liberation/LiberationSans-Bold"),
    font!("liberation/LiberationSans-Italic"),
    font!("liberation/LiberationSans-BoldItalic"),
    font!("liberation/LiberationSerif-Regular"),
    font!("liberation/LiberationSerif-Bold"),
    font!("liberation/LiberationSerif-Italic"),
    font!("liberation/LiberationSerif-BoldItalic"),
    font!("liberation/LiberationMono-Regular"),
    font!("liberation/LiberationMono-Bold"),
    font!("liberation/LiberationMono-Italic"),
    font!("liberation/LiberationMono-BoldItalic"),
    font!("dejavu/DejaVuSans"),
];
const LAST: FontKey = FontKey(FONTS.len() as u64 - 1);
const MONO: &[&str] = &["mono", "courier", "consol", "menlo", "code"];
const SERIF: &[&str] = &["times", "georgia", "garamond", "palatino", "cambria", "roman", "serif"];

/// Picks from `FONTS`, and remembers if a character was in none of them.
#[derive(Default)]
struct Fonts(AtomicBool);

impl FontResolver for Fonts {
    fn select_font(&self, font: &Font) -> Option<FontKey> {
        let family = |f: &FontFamily| match f {
            FontFamily::Monospace => Some(2),
            FontFamily::Serif => Some(1),
            FontFamily::Named(name) => {
                let name = name.to_lowercase();
                let like = |names: &[&str]| names.iter().any(|n| name.contains(n));
                if like(MONO) {
                    Some(2)
                } else if like(SERIF) && !name.contains("sans") {
                    Some(1)
                } else {
                    None
                }
            }
            _ => Some(0),
        };
        let family = font.families().iter().find_map(family).unwrap_or(0);
        let (bold, slanted) = (font.weight() >= 600, font.style() != FontStyle::Normal);
        Some(FontKey(family * 4 + slanted as u64 * 2 + bold as u64))
    }

    fn select_fallback(&self, _: char, _: &Font, used: &[FontKey]) -> Option<FontKey> {
        if used.contains(&LAST) {
            self.0.store(true, Ordering::Relaxed);
            return None;
        }
        Some(LAST)
    }

    fn load(&self, key: FontKey) -> Option<FontData> {
        Some(FontData::new(*FONTS.get(key.0 as usize)?, 0))
    }
}

/// Whether a glyph is drawn as the box that stands for a missing one: usvg
/// gives up on other fonts when they'd take a different number of glyphs.
fn has_gaps(group: &Group) -> bool {
    group.children().iter().any(|n| {
        let mut gaps = match n {
            Node::Text(t) => t.layouted().iter().any(|s| s.positioned_glyphs.iter().any(|g| g.id.0 == 0)),
            Node::Group(g) => has_gaps(g),
            _ => false,
        };
        n.subroots(|g| gaps |= has_gaps(g));
        gaps
    })
}

pub fn read(body: &[u8]) -> Result<Tree, &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| DAMAGED)?;
    // Drawing programs write a DTD, with entities for namespaces.
    let xml = roxmltree::ParsingOptions { allow_dtd: true, nodes_limit: MAX_NODES, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(text.trim_start_matches('\u{feff}'), xml).map_err(|_| DAMAGED)?;
    let (mut text, mut own_fonts) = (false, false);
    for n in doc.descendants() {
        if n.pi().is_some_and(|p| p.target == "xml-stylesheet") {
            return Err(OUTSIDE);
        }
        if !n.is_element() {
            continue;
        }
        let texts = |is: &dyn Fn(&str) -> bool| n.descendants().any(|d| d.is_text() && d.text().is_some_and(is));
        let holds = |what: &str| texts(&|t| t.contains(what));
        match n.tag_name().name() {
            // HTML, and SVG 1.2's wrapped text, which resvg leaves out.
            "foreignObject" => return Err(TEXT),
            "flowRoot" if texts(&|t| !t.trim().is_empty()) => return Err(TEXT),
            "text" => text = true,
            // Which letters a font has under which codes is up to it.
            "font" | "font-face" => own_fonts = true,
            "style" if holds("@import") => return Err(OUTSIDE),
            "style" => own_fonts |= holds("@font-face"),
            name if LINKING.contains(&name) && n.attributes().any(|a| a.name() == "href" && !a.value().trim_start().starts_with('#')) => return Err(OUTSIDE),
            _ => {}
        }
    }
    if text && own_fonts {
        return Err(TEXT);
    }
    let missing = AtomicBool::new(false);
    let fonts = Fonts::default();
    let resolvers = Resolvers {
        image_href: ImageHrefResolver {
            resolve_data: Box::new(|_, data, _, _| {
                let kind = match image::guess_format(&data) {
                    Ok(ImageFormat::Jpeg) if picture::readable(&data, "image/jpeg") => ImageKind::JPEG(data),
                    Ok(ImageFormat::Png) if picture::readable(&data, "image/png") => ImageKind::PNG(data),
                    Ok(ImageFormat::Gif) if picture::readable(&data, "image/gif") => ImageKind::GIF(data),
                    Ok(ImageFormat::WebP) if picture::readable(&data, "image/webp") => ImageKind::WEBP(data),
                    _ => {
                        missing.store(true, Ordering::Relaxed);
                        return None;
                    }
                };
                Some(kind)
            }),
            // The default opens files.
            resolve_string: Box::new(|_, _, _| {
                missing.store(true, Ordering::Relaxed);
                None
            }),
        },
        font: &fonts,
    };
    let options = Options { max_depth: MAX_DEPTH, ..Default::default() };
    let tree = Tree::from_xmltree(&doc, &options, &resolvers).map_err(|_| DAMAGED)?;
    drop(resolvers);
    if missing.into_inner() {
        Err(OUTSIDE)
    } else if fonts.0.into_inner() || has_gaps(tree.root()) {
        Err(TEXT)
    } else {
        Ok(tree)
    }
}

/// The drawing at its own size, or as large as fits in what was asked for:
/// larger too, as that costs a drawing nothing.
pub fn draw(tree: &Tree, x: Option<u32>, y: Option<u32>) -> Result<DynamicImage, &'static str> {
    let (w, h) = (tree.size().width(), tree.size().height());
    let asked = [x.map(|x| x as f32 / w), y.map(|y| y as f32 / h)].into_iter().flatten().reduce(f32::min).unwrap_or(1.0);
    let scale = asked.min(MAX_SIDE / w).min(MAX_SIDE / h).min((MAX_PIXELS / w / h).sqrt());
    let side = |n: f32| (n * scale).round().max(1.0) as u32;
    let (width, height) = (side(w), side(h));
    let mut pixels = tiny_skia::Pixmap::new(width, height).ok_or(picture::TOO_LARGE)?;
    render(tree, usvg::Transform::from_scale(width as f32 / w, height as f32 / h), &mut pixels.as_mut());
    let plain = pixels.pixels().iter().flat_map(|p| {
        let c = p.demultiply();
        [c.red(), c.green(), c.blue(), c.alpha()]
    });
    Ok(RgbaImage::from_raw(width, height, plain.collect()).ok_or(DAMAGED)?.into())
}

#[cfg(test)]
#[path = "svg_tests.rs"]
mod tests;
