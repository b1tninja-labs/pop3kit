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

pub(crate) fn inspect(mut message: impl Read) -> io::Result<Content> {
    let mut buffer = vec![0; 64 * 1024];
    let (mut octets, mut line, mut after_cr, mut ascii) = (0u64, 0usize, false, true);
    loop {
        let n = match message.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        octets += n as u64;
        for &b in &buffer[..n] {
            line += 1;
            if after_cr != (b == b'\n') || line > MAX_LINE {
                return Ok(Content::Unsendable);
            }
            if b == b'\n' {
                line = 0;
            }
            after_cr = b == b'\r';
            ascii &= b.is_ascii();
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
}
