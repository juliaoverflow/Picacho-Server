//! Which AV1 pictures an AVIF file is made of (HEIF, ISO/IEC 23008-12, in
//! the boxes of ISO/IEC 14496-12): one, or a grid of tiles, with alpha, colors
//! and which way up. What a file says isn't trusted: nothing is read outside
//! it, and no more is copied than the file is long.
use std::borrow::Cow;
use std::cell::Cell;
use std::collections::HashMap;

/// Items in a file, and tiles in a grid: 64 megapixels in tiles of 256x256
/// are 977.
const MAX_ITEMS: usize = 10_000;
const MAX_TILES: usize = 1024;

/// A picture: its tiles row by row, or just the one.
pub struct Image<'a> {
    pub tiles: Vec<Cow<'a, [u8]>>,
    pub columns: usize,
    pub rows: usize,
    /// How much of a grid shows; the last tiles may reach past it.
    pub size: Option<(u32, u32)>,
}

pub struct File<'a> {
    pub main: Image<'a>,
    pub alpha: Option<Image<'a>>,
    pub premultiplied: bool,
    /// Primaries, transfer and matrix (ITU-T H.273), and full range.
    pub nclx: Option<([u8; 3], bool)>,
    pub icc: Option<&'a [u8]>,
    /// Quarter turns counterclockwise, before mirroring (MIAF, ISO/IEC
    /// 23000-22, §7.3.6.7).
    pub turns: u8,
    /// Whether top and bottom are swapped, or left and right.
    pub mirror: Option<Mirror>,
}

#[derive(Clone, Copy, PartialEq, Debug)]
pub enum Mirror {
    TopBottom,
    LeftRight,
}

struct Bytes<'a>(&'a [u8]);

impl<'a> Bytes<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let (a, b) = self.0.split_at_checked(n)?;
        self.0 = b;
        Some(a)
    }

    /// A number of 0 to 8 bytes.
    fn number(&mut self, bytes: usize) -> Option<u64> {
        Some(self.take(bytes)?.iter().fold(0, |n, b| n << 8 | *b as u64))
    }

    fn u8(&mut self) -> Option<u8> {
        self.number(1).map(|n| n as u8)
    }

    fn u16(&mut self) -> Option<u16> {
        self.number(2).map(|n| n as u16)
    }

    fn u32(&mut self) -> Option<u32> {
        self.number(4).map(|n| n as u32)
    }

    /// Two bytes, or four where a box's version says so.
    fn id(&mut self, long: bool) -> Option<u32> {
        if long { self.u32() } else { self.u16().map(u32::from) }
    }

    /// A box's version and flags.
    fn version(&mut self) -> Option<(u8, u32)> {
        let n = self.u32()?;
        Some(((n >> 24) as u8, n & 0xff_ffff))
    }

    /// The next box's type and content.
    fn next_box(&mut self) -> Option<([u8; 4], &'a [u8])> {
        let short = self.u32()?;
        let kind = self.take(4)?.try_into().ok()?;
        let len = match short {
            0 => self.0.len(),
            1 => usize::try_from(self.number(8)?.checked_sub(16)?).ok()?,
            n => (n as usize).checked_sub(8)?,
        };
        Some((kind, self.take(len)?))
    }

    /// All boxes to the end; None if they don't fill it.
    fn boxes(mut self) -> Option<Vec<([u8; 4], &'a [u8])>> {
        let mut found = vec![];
        while !self.0.is_empty() {
            found.push(self.next_box()?);
            if found.len() > MAX_ITEMS {
                return None;
            }
        }
        Some(found)
    }
}

/// Where an item's bytes are: from the start of the file, or of `idat`.
struct Place {
    in_idat: bool,
    extents: Vec<(u64, u64)>,
}

/// `kind` is what `from` is to `to`.
struct Reference {
    kind: [u8; 4],
    from: u32,
    to: Vec<u32>,
}

struct Items<'a> {
    file: &'a [u8],
    idat: &'a [u8],
    /// How much may still be copied, for items in several pieces.
    left: Cell<usize>,
    kinds: HashMap<u32, [u8; 4]>,
    places: HashMap<u32, Place>,
    references: Vec<Reference>,
    properties: Vec<([u8; 4], &'a [u8])>,
    /// Which of those an item has, by number from 1, and whether a reader
    /// has to know them.
    has: HashMap<u32, Vec<(bool, usize)>>,
}

/// None if the file is damaged, or needs something not known here.
pub fn read(file: &[u8]) -> Option<File<'_>> {
    let mut all = Bytes(file);
    let (first, brands) = all.next_box()?;
    let known = [b"avif", b"avis", b"mif1", b"msf1"];
    if &first != b"ftyp" || !brands.as_chunks().0.iter().enumerate().any(|(i, b)| i != 1 && known.contains(&b)) {
        return None;
    }
    // What's after it may be cut short: items that are missing show below.
    let meta = std::iter::from_fn(|| all.next_box()).find(|(kind, _)| kind == b"meta")?.1;
    let (items, primary) = Items::read(file, meta)?;
    let main = items.image(primary)?;
    let (alpha, premultiplied) = items.alpha(primary)?;
    let mut out = File { main, alpha, premultiplied, nclx: None, icc: None, turns: 0, mirror: None };
    for (kind, body) in items.properties(primary)? {
        let mut b = Bytes(body);
        match &kind {
            b"irot" => out.turns = b.u8()? & 3,
            b"imir" => out.mirror = Some(if b.u8()? & 1 == 0 { Mirror::TopBottom } else { Mirror::LeftRight }),
            b"colr" => out.color(body)?,
            _ => {}
        }
    }
    // A grid's colors are its tiles' too, and some writers name them only
    // there.
    if out.nclx.is_none() && out.icc.is_none() {
        if let Some(tile) = items.tiles(primary)?.first() {
            for (_, body) in items.properties(*tile)?.iter().filter(|(kind, _)| kind == b"colr") {
                out.color(body)?;
            }
        }
    }
    Some(out)
}

impl<'a> File<'a> {
    /// The first of each kind counts.
    fn color(&mut self, body: &'a [u8]) -> Option<()> {
        let mut b = Bytes(body);
        match b.take(4)? {
            b"nclx" if self.nclx.is_none() => {
                let mut code = || u8::try_from(b.u16()?).ok();
                let codes = [code()?, code()?, code()?];
                self.nclx = Some((codes, b.u8()? & 0x80 != 0));
            }
            b"prof" | b"rICC" if self.icc.is_none() => self.icc = Some(b.0),
            _ => {}
        }
        Some(())
    }
}

impl<'a> Items<'a> {
    /// The items of a `meta` box, and which is the picture itself.
    fn read(file: &'a [u8], meta: &'a [u8]) -> Option<(Items<'a>, u32)> {
        let mut b = Bytes(meta);
        b.version()?;
        let mut items = Items { file, idat: &[], left: Cell::new(file.len()), kinds: HashMap::new(), places: HashMap::new(), references: vec![], properties: vec![], has: HashMap::new() };
        let mut primary = None;
        for (kind, body) in b.boxes()? {
            let mut b = Bytes(body);
            match &kind {
                b"pitm" => primary = Some(b.version().and_then(|(v, _)| b.id(v > 0))?),
                b"idat" => items.idat = body,
                b"iinf" => items.read_kinds(b)?,
                b"iloc" => items.read_places(b)?,
                b"iref" => items.read_references(b)?,
                b"iprp" => items.read_properties(b)?,
                _ => {}
            }
        }
        Some((items, primary?))
    }

    fn read_kinds(&mut self, mut b: Bytes<'a>) -> Option<()> {
        let (version, _) = b.version()?;
        b.id(version > 0)?;
        for (kind, body) in b.boxes()? {
            let mut b = Bytes(body);
            let (version, _) = b.version()?;
            if &kind != b"infe" || version < 2 {
                continue;
            }
            let id = b.id(version > 2)?;
            // An encrypted item is left without a type, so it isn't read.
            if b.u16()? == 0 {
                self.kinds.insert(id, b.take(4)?.try_into().ok()?);
            }
        }
        Some(())
    }

    fn read_places(&mut self, mut b: Bytes<'a>) -> Option<()> {
        let (version, _) = b.version()?;
        let sizes = b.u16()? as usize;
        let [offset, length, base, index] = [sizes >> 12, sizes >> 8 & 15, sizes >> 4 & 15, if version == 0 { 0 } else { sizes & 15 }];
        if version > 2 || [offset, length, base, index].iter().any(|n| ![0, 4, 8].contains(n)) {
            return None;
        }
        let count = b.id(version == 2)? as usize;
        if count > MAX_ITEMS {
            return None;
        }
        for _ in 0..count {
            let id = b.id(version == 2)?;
            let method = if version == 0 { 0 } else { b.u16()? & 15 };
            let elsewhere = b.u16()? != 0;
            let start = b.number(base)?;
            let extents = b.u16()? as usize;
            // Several of no size at all would be the same bytes over again.
            if extents > 1 && offset + length + index == 0 {
                return None;
            }
            let mut place = Place { in_idat: method == 1, extents: Vec::new() };
            for _ in 0..extents {
                b.number(index)?;
                place.extents.push((start.checked_add(b.number(offset)?)?, b.number(length)?));
            }
            // Bytes in other files, or in other items, aren't looked for.
            if method < 2 && !elsewhere && self.places.insert(id, place).is_some() {
                return None;
            }
        }
        Some(())
    }

    fn read_references(&mut self, mut b: Bytes<'a>) -> Option<()> {
        let long = b.version()?.0 > 0;
        for (kind, body) in b.boxes()? {
            let mut b = Bytes(body);
            let from = b.id(long)?;
            let to = (0..b.u16()?).map(|_| b.id(long)).collect::<Option<_>>()?;
            self.references.push(Reference { kind, from, to });
        }
        Some(())
    }

    fn read_properties(&mut self, b: Bytes<'a>) -> Option<()> {
        for (kind, body) in b.boxes()? {
            let mut b = Bytes(body);
            match &kind {
                b"ipco" => self.properties = b.boxes()?,
                b"ipma" => {
                    let (version, flags) = b.version()?;
                    for _ in 0..b.u32()? {
                        let id = b.id(version > 0)?;
                        let has = self.has.entry(id).or_default();
                        for _ in 0..b.u8()? {
                            let (essential, at) = if flags & 1 == 1 {
                                let n = b.u16()?;
                                (n >> 15 == 1, n & 0x7fff)
                            } else {
                                let n = b.u8()?;
                                (n >> 7 == 1, n as u16 & 0x7f)
                            };
                            has.push((essential, at as usize));
                        }
                    }
                }
                _ => {}
            }
        }
        Some(())
    }

    /// An item's properties. None if one has to be known and isn't, such as
    /// a crop.
    fn properties(&self, id: u32) -> Option<Vec<([u8; 4], &'a [u8])>> {
        let known: [&[u8; 4]; 8] = [b"ispe", b"pixi", b"colr", b"av1C", b"auxC", b"irot", b"imir", b"pasp"];
        let mut found = vec![];
        for (essential, at) in self.has.get(&id).into_iter().flatten().filter(|(_, at)| *at > 0) {
            let property = self.properties.get(at - 1)?;
            if known.contains(&&property.0) {
                found.push(*property);
            } else if *essential {
                return None;
            }
        }
        Some(found)
    }

    fn data(&self, id: u32) -> Option<Cow<'a, [u8]>> {
        let place = self.places.get(&id)?;
        let within = if place.in_idat { self.idat } else { self.file };
        let part = |&(at, len): &(u64, u64)| {
            let rest = within.get(usize::try_from(at).ok()?..)?;
            if len == 0 { Some(rest) } else { rest.get(..usize::try_from(len).ok()?) }
        };
        let data = match &place.extents[..] {
            [one] => Cow::Borrowed(part(one)?),
            many => {
                let mut whole = vec![];
                for e in many {
                    let piece = part(e)?;
                    self.left.set(self.left.get().checked_sub(piece.len())?);
                    whole.extend_from_slice(piece);
                }
                whole.into()
            }
        };
        (!data.is_empty()).then_some(data)
    }

    /// The tiles of a grid; none for any other item.
    fn tiles(&self, id: u32) -> Option<&[u32]> {
        if self.kinds.get(&id)? != b"grid" {
            return Some(&[]);
        }
        let mut lists = self.references.iter().filter(|r| r.from == id && &r.kind == b"dimg");
        match (lists.next(), lists.next()) {
            (Some(one), None) if one.to.len() <= MAX_TILES => Some(&one.to),
            _ => None,
        }
    }

    fn image(&self, id: u32) -> Option<Image<'a>> {
        self.properties(id)?;
        match self.kinds.get(&id)? {
            b"av01" => Some(Image { tiles: vec![self.data(id)?], columns: 1, rows: 1, size: None }),
            // HEIF §6.6.2.3.
            b"grid" => {
                let data = self.data(id)?;
                let mut b = Bytes(&data);
                let (version, flags) = (b.u8()?, b.u8()?);
                let (rows, columns) = (b.u8()? as usize + 1, b.u8()? as usize + 1);
                let size = (b.id(flags & 1 == 1)?, b.id(flags & 1 == 1)?);
                let tiles = self.tiles(id)?;
                if version != 0 || tiles.len() != rows * columns {
                    return None;
                }
                Some(Image { tiles: tiles.iter().map(|t| self.tile(*t, id)).collect::<Option<_>>()?, columns, rows, size: Some(size) })
            }
            _ => None,
        }
    }

    /// A tile of `grid` is a plain picture: not a grid itself, turned or
    /// mirrored. libavif gives tiles a copy of what turns the whole, which
    /// it means, and reads, as said once.
    fn tile(&self, id: u32, grid: u32) -> Option<Cow<'a, [u8]>> {
        let turns = |id| Some(self.properties(id)?.into_iter().filter(|(kind, _)| matches!(kind, b"irot" | b"imir")).collect::<Vec<_>>());
        let own = turns(id)?;
        if !(own.is_empty() || own == turns(grid)?) || self.kinds.get(&id)? != b"av01" {
            return None;
        }
        self.data(id)
    }

    /// The item with the alpha of another, and whether the colors were
    /// multiplied by it.
    fn alpha_of(&self, id: u32) -> Option<Option<(u32, bool)>> {
        let names: [&[u8]; 2] = [b"urn:mpeg:mpegB:cicp:systems:auxiliary:alpha\0", b"urn:mpeg:hevc:2015:auxid:1\0"];
        let mut found = None;
        for r in self.references.iter().filter(|r| &r.kind == b"auxl" && r.from != id && r.to.contains(&id)) {
            let named = |(kind, body): &([u8; 4], &[u8])| kind == b"auxC" && body.get(4..).is_some_and(|b| names.iter().any(|n| b.starts_with(n)));
            let alpha = self.has.get(&r.from).into_iter().flatten().any(|(_, at)| self.properties.get(at.wrapping_sub(1)).is_some_and(named));
            if alpha && found.replace(r.from).is_some() {
                return None;
            }
        }
        Some(found.map(|alpha| (alpha, self.references.iter().any(|r| &r.kind == b"prem" && r.from == id && r.to.contains(&alpha)))))
    }

    /// The picture's alpha, which a grid can also have tile by tile.
    fn alpha(&self, id: u32) -> Option<(Option<Image<'a>>, bool)> {
        if let Some((alpha, premultiplied)) = self.alpha_of(id)? {
            return Some((Some(self.image(alpha)?), premultiplied));
        }
        let each = self.tiles(id)?.iter().map(|t| self.alpha_of(*t)).collect::<Option<Vec<_>>>()?;
        if each.iter().all(|a| a.is_none()) {
            return Some((None, false));
        }
        let each = each.into_iter().collect::<Option<Vec<_>>>()?;
        let premultiplied = each[0].1;
        if each.iter().any(|a| a.1 != premultiplied) {
            return None;
        }
        let Image { columns, rows, size, .. } = self.image(id)?;
        let tiles = each.iter().map(|a| self.tile(a.0, id)).collect::<Option<_>>()?;
        Some((Some(Image { tiles, columns, rows, size }), premultiplied))
    }
}

#[cfg(test)]
#[path = "heif_tests.rs"]
pub mod tests;
