# TOP and what it reads from the store

RFC 1939 section 7: after `+OK` the server sends the headers, the blank line, and then the number of body lines asked
for; if more are asked for than the body has, it sends the whole message.

## What the server reads

`MailStore::open` already returns a `Box<dyn Read + Send>`, so a message is never loaded whole and a `TOP` can stop
early. `pop3kit-server` makes two passes per `TOP`, as it does per `RETR`, each over a fresh reader:

1. `message::inspect_top` reads in pieces of at most 8 KiB, checks that every line is CRLF-ended and at most `MAX_LINE`,
   notes whether it is ASCII, and stops at the end of the last line to be sent. It yields that length, `octets`.
2. The send pass reads the same message through `Read::take(octets)`, so it cannot take one octet more.

The cost of `TOP n` is therefore `2 x sent` plus at most one 8 KiB read beyond the end of the first pass, whatever the
size of the message (before: the whole message for the first pass, then the rest in 32 KiB pieces for the second).
Only what is sent is checked: a bare LF, a missing final CRLF or non-ASCII octets after the cut do not stop a `TOP`,
whereas the same message is refused by `RETR` (its size is what `LIST` reported). A defect inside the part sent is
refused before `+OK` as it was before. A message with no blank line is all header and is read and sent whole, up to the
size of the message; a client that asks for that gets what it pays output for.

One command is handled at a time and both readers are dropped before the next, so a connection holds at most one reader
and one line (`MAX_LINE`, 1 MiB) of one message, however many commands it pipelines. The read cost of a command is constant beyond what it sends (one 8 KiB read), so a pipeline costs the store at most
that per command plus twice its output; commands wait while `OUTPUT_LIMIT` octets of answers are unread.

## What an `mxkit-host` change would add

Nothing is needed for the bound. Two things would remove the double pass; neither is added here (`mxkit` is not edited
from this project):

```rust
/// Read `range` of the content of a message, in octets, and no more. A range past the end is cut at the end.
fn open_range(&self, account: &Account, id: MessageId, range: std::ops::Range<u64>)
    -> Result<Box<dyn Read + Send>, StoreError>;
```

With it a store that keeps a header-end offset could be asked for the header only; as it stands the first pass finds
that offset by reading. A store-supplied verdict (CRLF-clean, ASCII, line bound) for the message, computed once at
delivery, would let `RETR` skip its first pass as well:

```rust
/// Facts about a stored message that were found when it was written.
fn facts(&self, account: &Account, id: MessageId) -> Result<MessageFacts, StoreError>;
```
