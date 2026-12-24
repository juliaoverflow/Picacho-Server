//! Unit tests for src/websocket.rs (real connections are in
//! tests/client_extensions.rs).
use super::*;

const MOST: usize = 1 << 20;

/// A client's frame.
fn masked(b0: u8, payload: &[u8]) -> Vec<u8> {
    let mut f = frame(b0, payload);
    let head = f.len() - payload.len();
    f[1] |= 0x80;
    let mask = [7u8, 0, 255, 90];
    for (i, b) in f[head..].iter_mut().enumerate() {
        *b ^= mask[i % 4];
    }
    f.splice(head..head, mask);
    f
}

fn read(deflate: bool, most: usize, wire: &[u8], step: usize) -> Result<Vec<Event>, Fail> {
    let mut d = Decoder::new(deflate, most);
    let mut out = vec![];
    for part in wire.chunks(step) {
        d.buf.extend_from_slice(part);
        while let Some(e) = d.next_event()? {
            out.push(e);
        }
    }
    Ok(out)
}

fn text(s: &str) -> Event {
    Event::Text(s.into())
}

#[test]
fn offers_are_answered_or_declined() {
    let answer = |values: &[&str]| {
        let mut h = HeaderMap::new();
        for v in values {
            h.append(header::SEC_WEBSOCKET_EXTENSIONS, HeaderValue::from_str(v).unwrap());
        }
        agree_deflate(&h)
    };
    let plain = "permessage-deflate; client_no_context_takeover; server_no_context_takeover";
    let taken = Ok(Some(plain.to_string()));
    let with_15 = Ok(Some(format!("{plain}; server_max_window_bits=15")));
    // The app's, and browsers'.
    assert_eq!(answer(&["permessage-deflate; client_no_context_takeover; server_no_context_takeover"]), taken);
    assert_eq!(answer(&["permessage-deflate; client_max_window_bits"]), taken);
    for v in ["Permessage-Deflate", "x-other; a=1, permessage-deflate", "permessage-deflate ; client_max_window_bits = \"9\"", ", permessage-deflate,"] {
        assert_eq!(answer(&[v]), taken, "{v}");
    }
    assert_eq!(answer(&["permessage-deflate; server_max_window_bits=15"]), with_15);
    assert_eq!(answer(&["permessage-deflate; server_max_window_bits=10, permessage-deflate; server_max_window_bits=\"15\""]), with_15);
    assert_eq!(answer(&["permessage-deflate; server_max_window_bits=10", "permessage-deflate"]), taken);
    for v in [
        "",
        "x-webkit-deflate-frame",
        "permessage-deflate; server_max_window_bits=14",
        "permessage-deflate; server_max_window_bits",
        "permessage-deflate; server_max_window_bits=16",
        "permessage-deflate; client_max_window_bits=7",
        "permessage-deflate; client_max_window_bits=08",
        "permessage-deflate; client_no_context_takeover=1",
        "permessage-deflate; client_max_window_bits; client_max_window_bits=15",
        "permessage-deflate; level=9",
    ] {
        assert_eq!(answer(&[v]), Ok(None), "{v}");
    }
    for v in ["permessage-deflate;", "permessage deflate", "permessage-deflate; a=", "permessage-deflate; a=\"b", "permessage-deflate; a=\"b c\"", "=", "a/b"] {
        assert_eq!(answer(&[v]), Err(()), "{v}");
    }
}

/// RFC 6455 §1.3 and §5.7, RFC 7692 §7.2.3.
#[test]
fn the_rfcs_examples() {
    assert_eq!(accept_for(b"dGhlIHNhbXBsZSBub25jZQ=="), "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=");
    assert_eq!(read(false, MOST, &[0x81, 0x85, 0x37, 0xfa, 0x21, 0x3d, 0x7f, 0x9f, 0x4d, 0x51, 0x58], 64), Ok(vec![text("Hello")]));
    let hello: [&[u8]; 4] = [
        &[0xf2, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00],
        &[0x00, 0x05, 0x00, 0xfa, 0xff, 0x48, 0x65, 0x6c, 0x6c, 0x6f, 0x00],
        &[0xf3, 0x48, 0xcd, 0xc9, 0xc9, 0x07, 0x00, 0x00],
        &[0xf2, 0x48, 0x05, 0x00, 0x00, 0x00, 0xff, 0xff, 0xca, 0xc9, 0xc9, 0x07, 0x00],
    ];
    for h in hello {
        assert_eq!(read(true, 5, &masked(0xc1, h), 64), Ok(vec![text("Hello")]), "{h:x?}");
    }
    let split = [masked(0x41, &hello[0][..3]), masked(0x80, &hello[0][3..])].concat();
    assert_eq!(read(true, MOST, &split, 64), Ok(vec![text("Hello")]));
    // A block marked final, with more after it.
    let two = [&hello[2][..7], hello[0]].concat();
    assert_eq!(read(true, MOST, &masked(0xc1, &two), 64), Ok(vec![text("HelloHello")]));
    assert_eq!(read(true, MOST, &masked(0xc1, &[0]), 64), Ok(vec![text("")]));
}

#[test]
fn fragments_with_control_frames_between_them() {
    let wire = [masked(0x01, "é".as_bytes().split_at(1).0), masked(0x89, b"hi"), masked(0x00, b""), masked(0x8a, b"late"), masked(0x80, &["é".as_bytes()[1], b'!']), masked(0x82, b"\xff"), masked(0x88, b"\x03\xe8bye")].concat();
    for step in [1, 2, 3, 7, wire.len()] {
        assert_eq!(read(false, MOST, &wire, step), Ok(vec![Event::Ping(b"hi".to_vec()), text("é!"), Event::Binary, Event::Close(Some(1000))]), "{step}");
    }
    // Uncompressed messages are fine where compression was agreed.
    assert_eq!(read(true, MOST, &masked(0x81, b"x"), 9), Ok(vec![text("x")]));
}

#[test]
fn what_breaks_the_protocol_fails_the_connection() {
    let long = |b0, b1, len: &[u8]| [&[b0, b1][..], len, &[0; 4]].concat();
    let cases: Vec<(&str, Vec<u8>, u16)> = vec![
        ("unmasked", frame(0x81, b"x"), PROTOCOL),
        ("RSV1 without deflate", masked(0xc1, b"x"), PROTOCOL),
        ("RSV2", masked(0xa1, b"x"), PROTOCOL),
        ("RSV3", masked(0x91, b"x"), PROTOCOL),
        ("opcode 3", masked(0x83, b"x"), PROTOCOL),
        ("opcode 11", masked(0x8b, b"x"), PROTOCOL),
        ("fragmented ping", masked(0x09, b"x"), PROTOCOL),
        ("long ping", masked(0x89, &[0; 126]), PROTOCOL),
        ("continuation of nothing", masked(0x80, b"x"), PROTOCOL),
        ("a message in a message", [masked(0x01, b"x"), masked(0x81, b"y")].concat(), PROTOCOL),
        ("padded 16-bit length", long(0x81, 0xfe, &[0, 5]), PROTOCOL),
        ("padded 64-bit length", long(0x81, 0xff, &[0, 0, 0, 0, 0, 0, 1, 0]), PROTOCOL),
        ("64-bit length's top bit", long(0x81, 0xff, &[0x80, 0, 0, 0, 0, 1, 0, 0]), PROTOCOL),
        ("a huge frame, refused by its header", long(0x81, 0xff, &[0x7f; 8]), TOO_BIG),
        ("too many fragments' bytes", [masked(0x01, &[b'x'; 600]), masked(0x80, &[b'x'; 401])].concat(), TOO_BIG),
        ("not UTF-8", masked(0x81, b"\xc3("), INVALID_DATA),
        ("a surrogate", masked(0x81, b"\xed\xa0\x80"), INVALID_DATA),
        ("half a close code", masked(0x88, b"\x03"), PROTOCOL),
        ("a code never sent", masked(0x88, &1005u16.to_be_bytes()), PROTOCOL),
        ("an unknown close code", masked(0x88, &2999u16.to_be_bytes()), PROTOCOL),
        ("a close reason not UTF-8", masked(0x88, b"\x03\xe8\xff"), INVALID_DATA),
    ];
    for (what, wire, code) in cases {
        for step in [1, wire.len()] {
            assert_eq!(read(false, 1000, &wire, step).map_err(|f| f.0), Err(code), "{what}");
        }
    }
    let deflate: Vec<(&str, Vec<u8>, u16)> = vec![
        ("RSV1 on a control frame", masked(0xc9, b"x"), PROTOCOL),
        ("RSV1 on a later fragment", [masked(0x41, &[0xf2, 0x48]), masked(0xc0, &[0xcd])].concat(), PROTOCOL),
        ("not deflate", masked(0xc1, &[0xff; 20]), INVALID_DATA),
        ("a distance before the start", masked(0xc1, &[0xf2, 0x00, 0x11, 0x00, 0x00]), INVALID_DATA),
        ("not UTF-8 once inflated", masked(0xc1, &[0x00, 0x01, 0x00, 0xfe, 0xff, 0xff, 0x00]), INVALID_DATA),
    ];
    for (what, wire, code) in deflate {
        assert_eq!(read(true, 1000, &wire, 3).map_err(|f| f.0), Err(code), "{what}");
    }
}

#[test]
fn the_size_limit_is_the_inflated_messages() {
    let bomb = deflated(&vec![b' '; 64 << 20]).unwrap();
    assert!(bomb.len() < MOST);
    let mut d = Decoder::new(true, MOST);
    d.buf.extend_from_slice(&masked(0xc1, &bomb));
    assert_eq!(d.next_event().unwrap_err().0, TOO_BIG);
    assert!(d.message.unwrap().data.capacity() <= 2 * MOST, "stopped while inflating");
    // Empty blocks inflate to nothing, for as long as they're let.
    let idle: Vec<u8> = [0, 0, 0, 0xff, 0xff].repeat(MOST / 4);
    assert_eq!(read(true, MOST, &masked(0xc1, &idle), CHUNK).unwrap_err().0, TOO_BIG);
    // Exactly the limit is taken, one more isn't.
    for (n, ok) in [(1000, true), (1001, false)] {
        let t = "a".repeat(n);
        assert_eq!(read(true, 1000, &masked(0xc1, &deflated(t.as_bytes()).unwrap()), 64).is_ok(), ok, "{n}");
        assert_eq!(read(false, 1000, &masked(0x81, t.as_bytes()), 64).is_ok(), ok, "{n}");
    }
}

#[test]
fn compressed_messages_come_back_as_they_were() {
    let mut seed = 7u32;
    let mut noise = |n: usize| -> String {
        (0..n)
            .map(|_| {
                seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
                (b'!' + (seed >> 16) as u8 % 90) as char
            })
            .collect()
    };
    let mut texts: Vec<String> = (120..700).step_by(7).map(|n| "{\"id\":\"e1\"},".repeat(n)).collect();
    texts.extend((1..40).map(|n| noise(n * 997)));
    for t in texts {
        let wire = text_frame(t.clone(), true);
        assert!(wire.len() <= t.len() + 10);
        let head = if wire[1] == 126 { 4 } else if wire[1] == 127 { 10 } else { 2 };
        assert_eq!(read(true, MOST, &masked(wire[0], &wire[head..]), 4096), Ok(vec![Event::Text(t)]));
    }
    // Nothing gained: sent as it is. Not agreed: never compressed.
    assert_eq!(text_frame("a".into(), true)[0], 0x81);
    assert_eq!(text_frame("a".repeat(5000), false)[0], 0x81);
}

#[tokio::test]
async fn a_read_given_up_loses_nothing() {
    let (client, server) = tokio::io::duplex(1 << 16);
    let (mut from, mut to) = tokio::io::split(client);
    let mut s = Socket::new(server, true, MOST);
    let wire = masked(0xc1, &deflated("hello ".repeat(100).as_bytes()).unwrap());
    for b in &wire[..wire.len() - 1] {
        to.write_all(&[*b]).await.unwrap();
        tokio::select! {
            biased;
            m = s.recv() => panic!("{m:?}"),
            _ = tokio::task::yield_now() => {}
        }
    }
    to.write_all(&wire[wire.len() - 1..]).await.unwrap();
    to.write_all(&masked(0x89, b"p")).await.unwrap();
    assert_eq!(s.recv().await, Incoming::Text("hello ".repeat(100)));
    let Incoming::Ping(p) = s.recv().await else { panic!() };
    s.pong(&p).await.unwrap();
    let mut pong = [0u8; 3];
    from.read_exact(&mut pong).await.unwrap();
    assert_eq!(&pong, b"\x8a\x01p");
    // The Close is answered, and the connection ended from this side.
    to.write_all(&masked(0x88, &4001u16.to_be_bytes())).await.unwrap();
    assert_eq!(s.recv().await, Incoming::Close(Some(4001)));
    let closing = tokio::spawn(s.close(Some(4001), ""));
    let mut rest = vec![];
    from.read_to_end(&mut rest).await.unwrap();
    assert_eq!(rest, frame(0x88, &4001u16.to_be_bytes()));
    to.shutdown().await.unwrap();
    drop((from, to));
    closing.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn clients_that_stall_are_let_go() {
    // Reads nothing: the write is given up.
    let (client, server) = tokio::io::duplex(1024);
    let mut s = Socket::new(server, false, MOST);
    assert_eq!(s.send("x".repeat(100_000)).await.unwrap_err().kind(), std::io::ErrorKind::TimedOut);
    tokio::time::timeout(CLOSING * 2, s.close(Some(POLICY), "")).await.expect("closing waits no longer than CLOSING");
    drop(client);

    // Silent: pinged, not cut off. Stopped inside a message: cut off.
    let (mut client, server) = tokio::io::duplex(1024);
    let mut s = Socket::new(server, false, MOST);
    for _ in 0..3 {
        assert_eq!(s.recv().await, Incoming::Quiet);
        s.ping().await.unwrap();
    }
    client.write_all(&masked(0x01, b"half")).await.unwrap();
    assert!(matches!(s.recv().await, Incoming::Bad(Fail(POLICY, _))));

    // Slow but going on: as long as it takes.
    let (mut client, server) = tokio::io::duplex(1024);
    let mut s = Socket::new(server, false, MOST);
    let slow = tokio::spawn(async move {
        for b in masked(0x81, b"slowly") {
            tokio::time::sleep(READ_STALL / 2).await;
            client.write_all(&[b]).await.unwrap();
        }
        client
    });
    assert_eq!(s.recv().await, Incoming::Text("slowly".into()));
    drop(slow.await.unwrap());
    assert_eq!(s.recv().await, Incoming::Gone);
}
