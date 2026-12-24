use super::*;

pub struct Item {
    id: u32,
    kind: [u8; 4],
    data: Vec<u8>,
    /// Essential or not, type and content.
    properties: Vec<(bool, [u8; 4], Vec<u8>)>,
}

pub fn plain(id: u32, kind: &[u8; 4], data: &[u8]) -> Item {
    Item { id, kind: *kind, data: data.to_vec(), properties: vec![] }
}

fn with(mut item: Item, essential: bool, kind: &[u8; 4], body: &[u8]) -> Item {
    item.properties.push((essential, *kind, body.to_vec()));
    item
}

fn boxed(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
    [&(body.len() as u32 + 8).to_be_bytes()[..], kind, body].concat()
}

/// A file of these items, the first of which is the picture, their data in
/// `idat`.
pub fn file(items: &[Item], references: &[(&[u8; 4], u32, Vec<u32>)]) -> Vec<u8> {
    let places: Vec<(u32, u32)> = items.iter().scan(0, |at, i| Some((std::mem::replace(at, *at + i.data.len() as u32), i.data.len() as u32))).collect();
    built(items, references, |i| vec![places[i]])
}

fn built(items: &[Item], references: &[(&[u8; 4], u32, Vec<u32>)], places: impl Fn(usize) -> Vec<(u32, u32)>) -> Vec<u8> {
    let count = (items.len() as u32).to_be_bytes();
    let mut infe = [&[1, 0, 0, 0][..], &count].concat();
    let mut iloc = [&[2, 0, 0, 0, 0x44, 0][..], &count].concat();
    let (mut ipco, mut ipma, mut number) = (vec![], [&[1, 0, 0, 0][..], &count].concat(), 0u8);
    for (n, i) in items.iter().enumerate() {
        infe.extend(boxed(b"infe", &[&[3, 0, 0, 0][..], &i.id.to_be_bytes(), &[0, 0], &i.kind, &[0]].concat()));
        let extents = places(n);
        iloc.extend([&i.id.to_be_bytes()[..], &[0, 1, 0, 0], &(extents.len() as u16).to_be_bytes()].concat());
        iloc.extend(extents.iter().flat_map(|(at, len)| [at.to_be_bytes(), len.to_be_bytes()]).flatten());
        ipma.extend(i.id.to_be_bytes());
        ipma.push(i.properties.len() as u8);
        for (essential, kind, body) in &i.properties {
            ipco.extend(boxed(kind, body));
            number += 1;
            ipma.push(number | (*essential as u8) << 7);
        }
    }
    let iref: Vec<u8> = references
        .iter()
        .flat_map(|(kind, from, to)| boxed(kind, &[&from.to_be_bytes()[..], &(to.len() as u16).to_be_bytes(), &to.iter().flat_map(|t| t.to_be_bytes()).collect::<Vec<_>>()].concat()))
        .collect();
    let data: Vec<u8> = items.iter().flat_map(|i| i.data.clone()).collect();
    let meta = [
        vec![0; 4],
        boxed(b"pitm", &[&[1, 0, 0, 0][..], &items[0].id.to_be_bytes()].concat()),
        boxed(b"iinf", &infe),
        boxed(b"iloc", &iloc),
        boxed(b"iref", &[vec![1, 0, 0, 0], iref].concat()),
        boxed(b"iprp", &[boxed(b"ipco", &ipco), boxed(b"ipma", &ipma)].concat()),
        boxed(b"idat", &data),
    ];
    [boxed(b"ftyp", b"avif\0\0\0\0mif1"), boxed(b"meta", &meta.concat())].concat()
}

const ALPHA: &[u8] = b"\0\0\0\0urn:mpeg:mpegB:cicp:systems:auxiliary:alpha\0";

fn grid(rows: u8, columns: u8) -> Item {
    plain(1, b"grid", &[0, 0, rows - 1, columns - 1, 0, 128, 0, 64])
}

fn tile(id: u32, data: &[u8]) -> Item {
    plain(id, b"av01", data)
}

#[test]
fn grids_are_read_with_what_belongs_to_them() {
    let colors = b"nclx\0\x09\0\x10\0\x09\x80";
    let top = with(with(with(grid(1, 2), true, b"irot", &[3]), true, b"imir", &[1]), false, b"colr", colors);
    let body = file(&[top, tile(2, b"left"), tile(3, b"right")], &[(b"dimg", 1, vec![2, 3])]);
    let f = read(&body).unwrap();
    assert_eq!((f.main.columns, f.main.rows, f.main.size), (2, 1, Some((128, 64))));
    assert_eq!(f.main.tiles, [&b"left"[..], b"right"]);
    assert_eq!((f.turns, f.mirror, f.nclx, f.icc), (3, Some(Mirror::LeftRight), Some(([9, 16, 9], true)), None));
    assert!(f.alpha.is_none());
    // Tiles may say again how the whole is turned, and nothing else.
    let turned = |tile_turns: u8| file(&[with(grid(1, 1), true, b"irot", &[3]), with(tile(2, b"x"), true, b"irot", &[tile_turns])], &[(b"dimg", 1, vec![2])]);
    assert_eq!(read(&turned(3)).unwrap().turns, 3);
    assert!(read(&turned(1)).is_none());
    // Colors only its tiles name.
    let body = file(&[grid(1, 1), with(tile(2, b"x"), false, b"colr", colors)], &[(b"dimg", 1, vec![2])]);
    assert_eq!(read(&body).unwrap().nclx, Some(([9, 16, 9], true)));
}

#[test]
fn alpha_is_found_and_never_left_out() {
    let alpha = |id, data: &[u8]| with(tile(id, data), true, b"auxC", ALPHA);
    let items = |last| [grid(1, 2), tile(2, b"a"), tile(3, b"b"), alpha(4, b"c"), last];
    // Tile by tile.
    let tiles: (&[u8; 4], u32, Vec<u32>) = (b"dimg", 1, vec![2, 3]);
    let body = file(&items(alpha(5, b"d")), &[tiles.clone(), (b"auxl", 4, vec![2]), (b"auxl", 5, vec![3]), (b"prem", 2, vec![4]), (b"prem", 3, vec![5])]);
    let f = read(&body).unwrap();
    assert_eq!((f.alpha.unwrap().tiles, f.premultiplied), (vec![b"c"[..].into(), b"d"[..].into()], true));
    // Only some tiles have it, or it's of two minds.
    assert!(read(&file(&items(alpha(5, b"d")), &[tiles.clone(), (b"auxl", 4, vec![2])])).is_none());
    assert!(read(&file(&items(alpha(5, b"d")), &[tiles.clone(), (b"auxl", 4, vec![2]), (b"auxl", 5, vec![3]), (b"prem", 2, vec![4])])).is_none());
    assert!(read(&file(&items(alpha(5, b"d")), &[tiles.clone(), (b"auxl", 4, vec![1]), (b"auxl", 5, vec![1])])).is_none());
    // A depth map isn't alpha, whatever else it needs.
    let depth = with(with(tile(5, b"d"), true, b"auxC", b"\0\0\0\0urn:mpeg:hevc:2015:auxid:2\0"), true, b"what", b"");
    assert!(read(&file(&items(depth), &[tiles, (b"auxl", 5, vec![1])])).unwrap().alpha.is_none());
}

#[test]
fn what_isnt_understood_or_isnt_there_is_refused() {
    let two = |a: Item, b: Item| file(&[grid(1, 2), a, b], &[(b"dimg", 1, vec![2, 3])]);
    assert!(read(&two(tile(2, b"a"), tile(3, b"b"))).is_some());
    for bad in [
        plain(3, b"grid", &[0; 8]),
        plain(3, b"hvc1", b"b"),
        plain(3, b"av01", b""),
        plain(9, b"av01", b"b"),
        with(tile(3, b"b"), true, b"irot", &[1]),
        with(tile(3, b"b"), true, b"clap", &[0; 32]),
    ] {
        assert!(read(&two(tile(2, b"a"), bad)).is_none());
    }
    let one = |item: Item| file(&[item], &[]);
    assert!(read(&one(with(tile(1, b"a"), false, b"what", b""))).is_some());
    for bad in [with(tile(1, b"a"), true, b"clap", &[0; 32]), plain(1, b"iovl", &[0; 20]), plain(1, b"grid", &[0; 8]), with(tile(1, b"a"), false, b"colr", b"nclx\xff\xff")] {
        assert!(read(&one(bad)).is_none());
    }
    // The wrong number of tiles, two lists of them, a grid of itself.
    let tiles = [grid(1, 2), tile(2, b"a"), tile(3, b"b")];
    for lists in [vec![], vec![vec![2]], vec![vec![2, 3, 2]], vec![vec![2, 3], vec![2, 3]], vec![vec![1, 1]]] {
        let lists: Vec<(&[u8; 4], u32, Vec<u32>)> = lists.into_iter().map(|l| (b"dimg", 1, l)).collect();
        assert!(read(&file(&tiles, &lists)).is_none());
    }
    assert!(read(&file(&[plain(1, b"grid", &[0, 0, 32, 31, 0, 128, 0, 64]), tile(2, b"a")], &[(b"dimg", 1, vec![2; 1056])])).is_none());
}

#[test]
fn data_stays_in_the_file_and_isnt_multiplied() {
    let item = || [tile(1, b"abcdef")];
    let data = |places: &[(u32, u32)]| read(&built(&item(), &[], |_| places.to_vec())).map(|f| f.main.tiles[0].to_vec());
    assert_eq!(data(&[(0, 6)]).unwrap(), b"abcdef");
    assert_eq!(data(&[(4, 0)]).unwrap(), b"ef");
    assert_eq!(data(&[(3, 3), (0, 2)]).unwrap(), b"defab");
    for bad in [&[(0, 7)][..], &[(7, 1)], &[(u32::MAX, u32::MAX)], &[]] {
        assert_eq!(data(bad), None);
    }
    // The same bytes over again, until it's more than the whole file.
    let long = |times| read(&built(&[tile(1, &[7; 100])], &[], |_| vec![(0, 100); times])).map(|f| f.main.tiles[0].len());
    assert_eq!((long(2), long(50)), (Some(200), None));
    let body = file(&item(), &[]);
    for cut in 0..body.len() {
        assert!(read(&body[..cut]).is_none(), "{cut}");
    }
    for at in 0..body.len() {
        for bits in [0x01, 0x80, 0xff] {
            let mut body = body.clone();
            body[at] ^= bits;
            read(&body);
        }
    }
}
