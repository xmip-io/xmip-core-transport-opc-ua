//! The OPC UA binary encoding (OPC 10000-6): little-endian integers
//! (codec's `*_le`), a string and a byte string counted with a length that
//! is minus one where there is none, a node id in the shortest of its
//! forms, a variant that says its type in one byte, and the data value that
//! wraps one with its status and timestamps. What is UA Binary's own is
//! written here over codec's cursor and writer; nothing here knows which
//! service is speaking.

use codec::cursor::Cursor;
use codec::filetime;
use codec::writer::ByteWriter;
use transport::error::{Result, protocol_error};
use xcore::{Clock, SystemClock};

use crate::node::NodeId;

/// Reading UA Binary's own fields off codec's cursor.
pub trait UaBinary<'a> {
    /// A boolean: one byte, zero false.
    ///
    /// # Errors
    /// Where the buffer ends first.
    fn bool(&mut self) -> Result<bool>;

    /// A counted byte string, `None` where the length is minus one.
    ///
    /// # Errors
    /// Where the buffer ends first.
    fn byte_string(&mut self) -> Result<Option<&'a [u8]>>;

    /// A counted string, `None` where there is none.
    ///
    /// # Errors
    /// Where the buffer ends first.
    fn string(&mut self) -> Result<Option<String>>;

    /// The count that opens an array, zero where it is minus one.
    ///
    /// # Errors
    /// Where the buffer ends first, or the count is absurd.
    fn count(&mut self) -> Result<usize>;

    /// A node id in any of its forms; a GUID or an opaque one is read and
    /// not carried.
    ///
    /// # Errors
    /// Where the buffer ends first or the form is unknown.
    fn node_id(&mut self) -> Result<NodeId>;

    /// Past a localized text.
    ///
    /// # Errors
    /// Where the buffer ends first.
    fn skip_localized_text(&mut self) -> Result<()>;

    /// Past a diagnostic info and the inner ones it nests, to the depth
    /// Xmip reads (`codec::depth`).
    ///
    /// # Errors
    /// Where the buffer ends first, or the infos nest past that depth.
    fn skip_diagnostic_info(&mut self) -> Result<()>;
}

impl<'a> UaBinary<'a> for Cursor<'a> {
    fn bool(&mut self) -> Result<bool> {
        Ok(self.byte()? != 0)
    }

    fn byte_string(&mut self) -> Result<Option<&'a [u8]>> {
        // Minus one, or any length below zero, is none.
        let Ok(length) = usize::try_from(self.i32_le()?) else {
            return Ok(None);
        };
        Ok(Some(self.take(length)?))
    }

    fn string(&mut self) -> Result<Option<String>> {
        Ok(self
            .byte_string()?
            .map(|bytes| String::from_utf8_lossy(bytes).into_owned()))
    }

    fn count(&mut self) -> Result<usize> {
        // Minus one, or any count below zero, is an empty array.
        let Ok(count) = usize::try_from(self.i32_le()?) else {
            return Ok(0);
        };
        if count > self.remaining().len() {
            return Err(protocol_error("an array longer than its encoding"));
        }
        Ok(count)
    }

    fn node_id(&mut self) -> Result<NodeId> {
        match self.byte()? & 0x3f {
            0x00 => Ok(NodeId::numeric(0, u32::from(self.byte()?))),
            0x01 => {
                let namespace = u16::from(self.byte()?);
                Ok(NodeId::numeric(namespace, u32::from(self.u16_le()?)))
            }
            0x02 => Ok(NodeId::numeric(self.u16_le()?, self.u32_le()?)),
            0x03 => {
                let namespace = self.u16_le()?;
                Ok(NodeId::string(
                    namespace,
                    self.string()?.unwrap_or_default(),
                ))
            }
            0x04 => {
                self.u16_le()?;
                self.skip(16)?;
                Ok(NodeId::numeric(0, 0))
            }
            0x05 => {
                self.u16_le()?;
                self.byte_string()?;
                Ok(NodeId::numeric(0, 0))
            }
            other => Err(protocol_error(format!("a node id of form {other:#04x}"))),
        }
    }

    fn skip_localized_text(&mut self) -> Result<()> {
        let mask = self.byte()?;
        if mask & 0x01 != 0 {
            self.string()?;
        }
        if mask & 0x02 != 0 {
            self.string()?;
        }
        Ok(())
    }

    fn skip_diagnostic_info(&mut self) -> Result<()> {
        // Each info may carry an inner one (bit 0x40): walked as a loop,
        // its levels counted, so a peer's chain of them is refused past the
        // estate's depth rather than recursed into until the stack ends.
        let mut depth = 0;
        loop {
            codec::depth::within(depth, "a diagnostic info")?;
            let mask = self.byte()?;
            for bit in [0x01, 0x02, 0x04, 0x08] {
                if mask & bit != 0 {
                    self.i32_le()?;
                }
            }
            if mask & 0x10 != 0 {
                self.string()?;
            }
            if mask & 0x20 != 0 {
                self.u32_le()?;
            }
            if mask & 0x40 == 0 {
                return Ok(());
            }
            // Exact: `within` refused any depth past the estate's.
            depth = depth.saturating_add(1);
        }
    }
}

/// Writing UA Binary's own fields beside codec's [`ByteWriter`].
pub trait UaBinaryWrite {
    /// A boolean: one byte.
    fn bool(&mut self, value: bool) -> &mut Self;

    /// A counted byte string, or minus one for none.
    ///
    /// # Panics
    /// Where `bytes` is over the 2 GiB its count holds: what is read off
    /// the wire is held under [`net::MAX_BODY`], and a value written is
    /// refused past the count in [`crate::Client::write`].
    fn byte_string(&mut self, bytes: Option<&[u8]>) -> &mut Self;

    /// A counted string, or minus one for none.
    fn string(&mut self, text: Option<&str>) -> &mut Self;

    /// A localized text of `text` alone, no locale.
    fn localized_text(&mut self, text: &str) -> &mut Self;

    /// A diagnostic info with nothing in it.
    fn no_diagnostic_info(&mut self) -> &mut Self;
}

impl UaBinaryWrite for Vec<u8> {
    fn bool(&mut self, value: bool) -> &mut Self {
        self.byte(u8::from(value))
    }

    #[expect(
        clippy::expect_used,
        reason = "the panic the trait documents: what is read off the wire is held under \
                  net::MAX_BODY and a value written is refused past the count in Client::write, \
                  so no byte string here reaches 2 GiB"
    )]
    fn byte_string(&mut self, bytes: Option<&[u8]>) -> &mut Self {
        match bytes {
            Some(bytes) => self
                .i32_le(
                    i32::try_from(bytes.len())
                        .expect("a byte string should be under the 2 GiB its count holds"),
                )
                .bytes(bytes),
            None => self.i32_le(-1),
        }
    }

    fn string(&mut self, text: Option<&str>) -> &mut Self {
        self.byte_string(text.map(str::as_bytes))
    }

    fn localized_text(&mut self, text: &str) -> &mut Self {
        self.byte(0x02).string(Some(text))
    }

    fn no_diagnostic_info(&mut self) -> &mut Self {
        self.byte(0)
    }
}

/// The variant type a Stream travels as.
const BYTE_STRING: u8 = 15;
/// The variant type a text value has.
const STRING: u8 = 12;

/// A value with its source timestamp, as a data value carries it: the
/// bytes of a byte string or a string, or nothing where the value is
/// null.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DataValue {
    pub bytes: Option<Vec<u8>>,
    pub status: u32,
    pub source_timestamp: Option<i64>,
}

impl DataValue {
    /// `bytes` as a byte string, good, stamped now: what the tests build;
    /// a write puts the caller's bytes as they are ([`put_value`]).
    #[cfg(test)]
    #[must_use]
    pub(crate) fn bytes(bytes: &[u8]) -> Self {
        Self {
            bytes: Some(bytes.to_vec()),
            status: 0,
            source_timestamp: Some(now()),
        }
    }

    /// Append this value: the variant, the status where not good, the
    /// source timestamp where there is one.
    pub fn put(&self, out: &mut Vec<u8>) {
        put_value(
            out,
            self.bytes.as_deref(),
            self.status,
            self.source_timestamp,
        );
    }

    /// The data value at the cursor.
    ///
    /// # Errors
    /// Where the buffer ends first, or the value is of a type that is not
    /// a byte string or a string — a Stream is bytes, and a number or a
    /// structure is a contract technology's to read.
    pub fn take(reader: &mut Cursor<'_>) -> Result<Self> {
        let mask = reader.byte()?;
        let bytes = if mask & 0x01 == 0 {
            None
        } else {
            match reader.byte()? {
                BYTE_STRING | STRING => reader.byte_string()?.map(<[u8]>::to_vec),
                other => {
                    return Err(protocol_error(format!(
                        "a value of variant type {other}, and a Stream is a byte string"
                    )));
                }
            }
        };
        let status = if mask & 0x02 != 0 {
            reader.u32_le()?
        } else {
            0
        };
        let source_timestamp = if mask & 0x04 != 0 {
            Some(reader.i64_le()?)
        } else {
            None
        };
        if mask & 0x08 != 0 {
            reader.i64_le()?;
        }
        if mask & 0x10 != 0 {
            reader.u16_le()?;
        }
        if mask & 0x20 != 0 {
            reader.u16_le()?;
        }
        Ok(Self {
            bytes,
            status,
            source_timestamp,
        })
    }
}

/// Append a value from its parts, the bytes lent: the variant, the status
/// where not good, the source timestamp where there is one.
pub fn put_value(
    out: &mut Vec<u8>,
    bytes: Option<&[u8]>,
    status: u32,
    source_timestamp: Option<i64>,
) {
    let mut mask = 0u8;
    if bytes.is_some() {
        mask |= 0x01;
    }
    if status != 0 {
        mask |= 0x02;
    }
    if source_timestamp.is_some() {
        mask |= 0x04;
    }
    out.byte(mask);
    if let Some(bytes) = bytes {
        out.byte(BYTE_STRING).byte_string(Some(bytes));
    }
    if status != 0 {
        out.u32_le(status);
    }
    if let Some(stamp) = source_timestamp {
        out.i64_le(stamp);
    }
}

/// Now, as an OPC UA `DateTime`: hundred-nanosecond ticks since 1601, a
/// `FILETIME` (`codec::filetime`).
#[must_use]
pub fn now() -> i64 {
    let ticks = filetime::from_unix_nanos(SystemClock.unix_timestamp_nanos().max(0));
    // A ceiling: the latest time a `DateTime` holds, some 29 000 years on.
    i64::try_from(ticks).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn every_primitive_reads_back_and_none_is_minus_one() {
        let mut out = Vec::new();
        out.byte(7)
            .u16_le(300)
            .u32_le(70_000)
            .i32_le(-2)
            .i64_le(-3)
            .f64_le(1.5)
            .bool(true)
            .byte_string(Some(b"ab"))
            .byte_string(None)
            .string(Some("x"))
            .localized_text("text")
            .no_diagnostic_info();
        let mut reader = Cursor::new(&out);
        assert_eq!(reader.byte().expect("u8"), 7);
        assert_eq!(reader.u16_le().expect("u16"), 300);
        assert_eq!(reader.u32_le().expect("u32"), 70_000);
        assert_eq!(reader.i32_le().expect("i32"), -2);
        assert_eq!(reader.i64_le().expect("i64"), -3);
        assert!((reader.f64_le().expect("f64") - 1.5).abs() < f64::EPSILON);
        assert!(reader.bool().expect("bool"));
        assert_eq!(reader.byte_string().expect("bytes"), Some(&b"ab"[..]));
        assert_eq!(reader.byte_string().expect("none"), None);
        assert_eq!(reader.string().expect("string"), Some("x".to_string()));
        reader.skip_localized_text().expect("text");
        reader.skip_diagnostic_info().expect("diagnostic");
        assert_eq!(reader.remaining(), b"");
        assert_matches!(reader.byte(), Err(_), "cut short");
        assert_eq!(Cursor::new(&[0xff; 4]).count().expect("minus one"), 0);
        assert_matches!(Cursor::new(&[9, 0, 0, 0]).count(), Err(_), "absurd");
        let error = Cursor::new(&[9, 0, 0, 0, 1])
            .byte_string()
            .expect_err("cut short");
        assert!(!error.retryable);
        assert!(error.message.contains("runs past"), "{error}");
    }

    /// `infos` diagnostic infos, each but the last carrying the next as its
    /// inner one, a symbolic id in each.
    fn chained(infos: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for left in (0..infos).rev() {
            out.byte(if left == 0 { 0x01 } else { 0x41 }).i32_le(7);
        }
        out
    }

    #[test]
    fn a_chain_of_inner_diagnostic_infos_is_read_to_the_estates_depth_and_refused_past_it() {
        let deepest = codec::depth::MAX_DEPTH;
        let honest = chained(deepest + 1);
        let mut reader = Cursor::new(&honest);
        reader
            .skip_diagnostic_info()
            .expect("as deep as Xmip reads");
        assert_eq!(reader.remaining(), b"", "every level read");

        // A peer's answer of some 40 KB nesting one info in the next: it
        // was recursed into a level a byte, and the node's stack ran out.
        for infos in [deepest + 2, 8_000] {
            let hostile = chained(infos);
            let refused = Cursor::new(&hostile)
                .skip_diagnostic_info()
                .expect_err("too deep");
            assert!(!refused.retryable);
            assert_eq!(
                refused.message,
                "a diagnostic info nests past the 64 levels Xmip reads"
            );
        }
    }

    #[test]
    fn a_data_value_carries_bytes_a_status_and_a_source_timestamp() {
        let value = DataValue::bytes(b"\0\xff");
        let mut out = Vec::new();
        value.put(&mut out);
        assert_eq!(out[0], 0x05);
        assert_eq!(
            DataValue::take(&mut Cursor::new(&out)).expect("value"),
            value
        );
        let bad = DataValue {
            bytes: None,
            status: 0x8034_0000,
            source_timestamp: None,
        };
        let mut out = Vec::new();
        bad.put(&mut out);
        assert_eq!(
            DataValue::take(&mut Cursor::new(&out)).expect("status"),
            bad
        );
        let mut text = vec![0x01, STRING];
        text.string(Some("hi"));
        assert_eq!(
            DataValue::take(&mut Cursor::new(&text))
                .expect("text")
                .bytes,
            Some(b"hi".to_vec())
        );
        let number = [0x01, 6, 1, 0, 0, 0];
        let error = DataValue::take(&mut Cursor::new(&number)).expect_err("an Int32");
        assert!(error.message.contains("variant type 6"), "{error}");
        assert!(i128::from(now()) > filetime::AT_UNIX_EPOCH);
    }
}
