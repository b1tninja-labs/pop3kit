//! What of a stored message can be sent, and its lines, without holding it.
//!
//! The delivery store holds what was received: where the writer allows `BINARYMIME`, that need not be text. Its size
//! is reported as the file's, so a message is sent octet for octet or not at all.

use std::io::{self, BufRead, Read};

/// Longest line of a message that is sent, in octets including CRLF. It is what is held of a message at once.
pub const MAX_LINE: usize = 1 << 20;

/// What a look through a message found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Content {
    /// Lines that each end in CRLF, none too long.
    Text { octets: u64, ascii: bool },
    /// A bare CR or LF, no CRLF at the end, or a line over [`MAX_LINE`].
    Unsendable,
}

/// Look through the whole of a message, as `RETR` sends it.
pub(crate) fn inspect(message: impl Read) -> io::Result<Content> {
    scan(message, None)
}

/// Look through what `TOP` with `lines` sends: the header, the blank line and `lines` lines of the body, or all of the
/// message if it is shorter. Nothing after that is read, apart from what the last read of [`TOP_READ`] octets brought
/// in with it, and `octets` is exactly what is to be sent.
pub(crate) fn inspect_top(message: impl Read, lines: u32) -> io::Result<Content> {
    scan(message, Some(lines))
}

/// The most that one read of the store asks for when only the start of a message is wanted.
pub(crate) const TOP_READ: usize = 8 * 1024;

fn scan(mut message: impl Read, top: Option<u32>) -> io::Result<Content> {
    let mut buffer = vec![0; if top.is_some() { TOP_READ } else { 64 * 1024 }];
    let (mut octets, mut line, mut after_cr, mut ascii) = (0u64, 0usize, false, true);
    // Body lines counted once the blank line has been seen, for `TOP`.
    let mut body: Option<u32> = None;
    loop {
        let n = match message.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for &b in &buffer[..n] {
            line += 1;
            octets += 1;
            if after_cr != (b == b'\n') || line > MAX_LINE {
                return Ok(Content::Unsendable);
            }
            ascii &= b.is_ascii();
            after_cr = b == b'\r';
            if b == b'\n' {
                if let Some(want) = top {
                    body = match body {
                        Some(got) => Some(got + 1),
                        None => (line == 2).then_some(0),
                    };
                    if body.is_some_and(|got| got >= want) {
                        return Ok(Content::Text { octets, ascii });
                    }
                }
                line = 0;
            }
        }
    }
    Ok(if line == 0 {
        Content::Text { octets, ascii }
    } else {
        Content::Unsendable
    })
}

/// The next line with its end, `false` at the end of the message. No more than [`MAX_LINE`] and one octet are read
/// into `line`.
pub(crate) fn next_line(message: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<bool> {
    line.clear();
    message.take(MAX_LINE as u64 + 1).read_until(b'\n', line)?;
    Ok(!line.is_empty())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_whole_crlf_lines_are_sent() {
        let text = |octets, ascii| Content::Text { octets, ascii };
        for (message, found) in [
            (&b""[..], text(0, true)),
            (b"a\r\n\r\n", text(5, true)),
            (b"\xc3\xa9\r\n", text(4, false)),
            (b"a\0b\r\n", text(5, true)),
            (b"a", Content::Unsendable),
            (b"a\r", Content::Unsendable),
            (b"a\n", Content::Unsendable),
            (b"a\rb\r\n", Content::Unsendable),
            (b"a\r\r\n", Content::Unsendable),
        ] {
            assert_eq!(inspect(message).unwrap(), found, "{message:?}");
        }
    }

    #[test]
    fn a_line_is_bounded() {
        let mut message = vec![b'a'; MAX_LINE - 2];
        message.extend_from_slice(b"\r\n");
        assert!(matches!(
            inspect(&message[..]).unwrap(),
            Content::Text { .. }
        ));
        message.insert(0, b'a');
        assert_eq!(inspect(&message[..]).unwrap(), Content::Unsendable);
        let long = vec![b'a'; 2 * MAX_LINE];
        let mut line = Vec::new();
        assert!(next_line(&mut &long[..], &mut line).unwrap());
        assert_eq!(line.len(), MAX_LINE + 1);
    }

    /// Hands out one octet per read and counts them, so that what was read is exactly known.
    struct Dribble<'a>(&'a [u8], usize);

    impl Read for Dribble<'_> {
        fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
            if self.1 >= self.0.len() || buffer.is_empty() {
                return Ok(0);
            }
            buffer[0] = self.0[self.1];
            self.1 += 1;
            Ok(1)
        }
    }

    #[test]
    fn top_looks_at_the_header_the_blank_line_and_the_lines_asked_for_and_no_more() {
        let text = |octets, ascii| Content::Text { octets, ascii };
        let m = &b"A: b\r\n\r\none\r\n.\r\nthree\r\n"[..];
        for (message, lines, found) in [
            // The header and the blank line.
            (m, 0, text(8, true)),
            (m, 1, text(13, true)),
            (m, 2, text(16, true)),
            (m, 3, text(23, true)),
            // More lines than there are.
            (m, 4, text(23, true)),
            (m, u32::MAX, text(23, true)),
            // No header at all.
            (&b"\r\nbody\r\n"[..], 0, text(2, true)),
            // No blank line: all of it is the header.
            (&b"A: b\r\nC: d\r\n"[..], 7, text(12, true)),
            (&b""[..], 0, text(0, true)),
            // What is past the cut is not looked at: a bare LF, a missing CRLF, non-ASCII.
            (&b"A: b\r\n\r\nx\r\ny\nz"[..], 1, text(11, true)),
            (&b"A: b\r\n\r\nx\r\ny"[..], 1, text(11, true)),
            (&b"A: b\r\n\r\nx\r\n\xc3\xa9\r\n"[..], 1, text(11, true)),
            (&b"A: b\r\n\r\nx\r\n\xc3\xa9\r\n"[..], 2, text(15, false)),
            // What is inside it is.
            (&b"A: b\r\n\r\nx\r\ny\nz"[..], 2, Content::Unsendable),
            (&b"A: b\r\n\r\nx\r\ny"[..], 2, Content::Unsendable),
            (&b"A: b\r\n\r\nx\r\ny"[..], 9, Content::Unsendable),
            (&b"A: b\nC: d\r\n\r\n"[..], 0, Content::Unsendable),
            (&b"A: b\r\nC"[..], 0, Content::Unsendable),
            (&b"A: b\r\n\r"[..], 0, Content::Unsendable),
        ] {
            assert_eq!(
                inspect_top(message, lines).unwrap(),
                found,
                "{message:?} {lines}"
            );
            if let Content::Text { octets, .. } = found {
                // Taken one octet at a time, it reads what it says it will send and not one more.
                let mut one = Dribble(message, 0);
                inspect_top(&mut one, lines).unwrap();
                assert_eq!(one.1 as u64, octets, "{message:?} {lines}");
            }
        }
    }

    #[test]
    fn top_reads_a_bounded_amount_of_a_message_without_end() {
        // A header, a blank line, and then lines for ever, which is as large as a message can be.
        struct Endless(u64);
        impl Read for Endless {
            fn read(&mut self, buffer: &mut [u8]) -> io::Result<usize> {
                let n = buffer.len().min(4096);
                let start = self.0;
                for (i, b) in buffer[..n].iter_mut().enumerate() {
                    let at = start + i as u64;
                    *b = if at < 8 {
                        b"A: b\r\n\r\n"[usize::try_from(at).unwrap()]
                    } else {
                        b"yy\r\n"[usize::try_from((at - 8) % 4).unwrap()]
                    };
                }
                self.0 += n as u64;
                assert!(self.0 < 1 << 20, "read more than TOP can send");
                Ok(n)
            }
        }
        let text = |octets| Content::Text {
            octets,
            ascii: true,
        };
        assert_eq!(inspect_top(Endless(0), 0).unwrap(), text(8));
        assert_eq!(inspect_top(Endless(0), 3).unwrap(), text(20));
        assert_eq!(inspect_top(Endless(0), 10_000).unwrap(), text(8 + 40_000));
    }
}
