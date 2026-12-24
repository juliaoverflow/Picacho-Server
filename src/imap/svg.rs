//! SVG for CONVERT, drawn as in an `<img>` (SVG 2 §2.9.7, "secure static
//! mode"): no scripts, no animation, nothing fetched. What would come out
//! incomplete is refused: text, as the server has no fonts, and drawings
//! that need other files. Only runs apart (apart.rs), which bounds its time
//! and memory.
use super::picture;
use image::{DynamicImage, ImageFormat, RgbaImage};
use resvg::usvg::{self, roxmltree, ImageHrefResolver, ImageKind, Options, Resolvers, Tree};
use resvg::{render, tiny_skia};
use std::sync::atomic::{AtomicBool, Ordering};

const MAX_NODES: u32 = 500_000;
const MAX_DEPTH: u32 = 256;
/// Largest picture drawn. A drawing larger than this is drawn smaller.
const MAX_SIDE: f32 = 8192.0;
const MAX_PIXELS: f32 = 16_000_000.0;

const DAMAGED: &str = "This picture can't be read.";
pub const TEXT: &str = "This drawing has text, which the server can't draw.";
pub const OUTSIDE: &str = "This drawing needs files that aren't in it.";

/// Elements whose `href` stands for more of the drawing. `image` and
/// `feImage` go through the resolver.
const LINKING: &[&str] = &["use", "linearGradient", "radialGradient", "pattern", "filter"];

pub fn read(body: &[u8]) -> Result<Tree, &'static str> {
    let text = std::str::from_utf8(body).map_err(|_| DAMAGED)?;
    // Drawing programs write a DTD, with entities for namespaces.
    let xml = roxmltree::ParsingOptions { allow_dtd: true, nodes_limit: MAX_NODES, ..Default::default() };
    let doc = roxmltree::Document::parse_with_options(text.trim_start_matches('\u{feff}'), xml).map_err(|_| DAMAGED)?;
    for n in doc.descendants() {
        if n.pi().is_some_and(|p| p.target == "xml-stylesheet") {
            return Err(OUTSIDE);
        }
        if !n.is_element() {
            continue;
        }
        let holds = |what: &str| n.descendants().any(|d| d.is_text() && d.text().is_some_and(|t| t.contains(what)));
        match n.tag_name().name() {
            "foreignObject" => return Err(TEXT),
            "text" if n.descendants().any(|d| d.is_text() && d.text().is_some_and(|t| !t.trim().is_empty())) => return Err(TEXT),
            "style" if holds("@import") => return Err(OUTSIDE),
            name if LINKING.contains(&name) && n.attributes().any(|a| a.name() == "href" && !a.value().trim_start().starts_with('#')) => return Err(OUTSIDE),
            _ => {}
        }
    }
    let missing = AtomicBool::new(false);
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
    };
    let options = Options { max_depth: MAX_DEPTH, ..Default::default() };
    let tree = Tree::from_xmltree(&doc, &options, &resolvers).map_err(|_| DAMAGED)?;
    drop(resolvers);
    if missing.into_inner() { Err(OUTSIDE) } else { Ok(tree) }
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
