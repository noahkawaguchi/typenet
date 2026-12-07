use std::fmt::{self, Write as _};

/// Protocol-handling types that can be displayed as a string and can have their payload pretty
/// printed.
pub trait PrettyProtocol: fmt::Display {
    /// Wraps raw payload bytes that may be UTF-8, non-UTF-8, or empty in a `PrettyPayload` for
    /// pretty printing. If `include_content` is `false`, prints length only.
    fn pretty_payload(&self, include_content: bool) -> PrettyPayload<'_>;
}

/// Wrapper implementing `Display` to convert the raw bytes of a payload into a printable
/// representation of its length, whether it is UTF-8, and optionally its content.
pub struct PrettyPayload<'a> {
    pub(crate) data: &'a [u8],
    pub(crate) include_content: bool,
}

impl fmt::Display for PrettyPayload<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match str::from_utf8(self.data) {
            Ok("") => f.write_str("<no payload>"),

            Ok(s) => {
                write!(f, "{}-byte UTF-8 payload", s.len())?;

                if self.include_content {
                    write!(f, ": {}", s.escape_debug())?;
                }

                Ok(())
            }

            Err(_) => {
                let len = self.data.len();

                write!(f, "{len}-byte non-UTF-8 payload")?;

                if self.include_content {
                    f.write_char(':')?;

                    for (i, b) in self.data.iter().enumerate() {
                        f.write_char(if len <= 16 || i % 16 != 0 { ' ' } else { '\n' })?;
                        write!(f, "{b:02x}")?;
                    }
                }

                Ok(())
            }
        }
    }
}

/// Wrapper implementing `Display` for thousands-separator formatting.
pub(crate) struct ThousandsSeparated<T>(pub(crate) T);

pub(crate) trait WithThousandsSeparators: Sized
where
    ThousandsSeparated<Self>: fmt::Display,
{
    /// Wraps `self` in `ThousandsSeparated` for pretty printing with thousands separators.
    fn with_thousands_separators(self) -> ThousandsSeparated<Self> { ThousandsSeparated(self) }
}

impl<T> WithThousandsSeparators for T where ThousandsSeparated<T>: fmt::Display {}

/// Generates `fmt::Display for ThousandsSeparated<T>` implementations for all types passed as
/// comma-separated arguments. Limited to unsigned integer types.
macro_rules! impl_display_thousands_separated {
    ($($t:ty),+ $(,)?) => {
        $(
            impl fmt::Display for ThousandsSeparated<$t> {
                fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    match (self.0 / 1000, self.0 % 1000) {
                        (0, rem) => write!(f, "{rem}"),
                        (thousands, rem) => write!(f, "{},{rem:03}", ThousandsSeparated(thousands)),
                    }
                }
            }
        )+
    };
}

impl_display_thousands_separated!(u16, u32);

#[cfg(test)]
mod tests {
    use {
        super::*,
        pretty_assertions::assert_eq,
        std::{num::ParseIntError, str::FromStr},
    };

    /// Displays `data` as a `PrettyPayload`.
    fn pretty(data: &[u8], include_content: bool) -> String {
        PrettyPayload { data, include_content }.to_string()
    }

    /// Sixteen bytes made invalid UTF-8 by the leading 0xFF.
    const SIXTEEN_NON_UTF8: [u8; 16] = [
        0xFF, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E,
        0x0F,
    ];

    #[test]
    fn empty_payload_displays_placeholder_regardless_of_content_flag() {
        assert_eq!(pretty(&[], false), "<no payload>");
        assert_eq!(pretty(&[], true), "<no payload>");
    }

    #[test]
    fn utf8_payload_counts_bytes_not_chars_and_escapes_content() {
        // In UTF-8, the main katakana block uses three bytes per character, and the newline is one,
        // so 3 + 3 + 3 + 1 = 10 bytes total
        let data = "データ\n".as_bytes();

        assert_eq!(pretty(data, false), "10-byte UTF-8 payload");
        assert_eq!(pretty(data, true), r"10-byte UTF-8 payload: データ\n");
    }

    #[test]
    fn short_non_utf8_payload_displays_hex_on_one_line() {
        let data = [0xFF, 0x00, 0xAB];

        assert_eq!(pretty(&data, false), "3-byte non-UTF-8 payload");
        assert_eq!(pretty(&data, true), "3-byte non-UTF-8 payload: ff 00 ab");
    }

    #[test]
    fn sixteen_byte_non_utf8_payload_still_fits_on_one_line() {
        assert_eq!(
            pretty(&SIXTEEN_NON_UTF8, true),
            "16-byte non-UTF-8 payload: ff 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f"
        );
    }

    #[test]
    fn longer_non_utf8_payload_starts_on_the_second_line_and_wraps_every_sixteen_bytes() {
        let mut data = SIXTEEN_NON_UTF8.to_vec();
        data.push(0x10);

        assert_eq!(
            pretty(&data, true),
            "17-byte non-UTF-8 payload:\nff 01 02 03 04 05 06 07 08 09 0a 0b 0c 0d 0e 0f\n10"
        );
    }

    /// Removes commas from `s`, parses the result as `T`, and then adds commas back to that result.
    fn comma_round_trip<T>(s: &str) -> Result<String, T::Err>
    where
        T: FromStr,
        ThousandsSeparated<T>: fmt::Display,
    {
        s.replace(',', "")
            .parse::<T>()
            .map(|parsed| parsed.with_thousands_separators().to_string())
    }

    #[test]
    fn separates_all_widths() -> Result<(), ParseIntError> {
        for s in ["65,535", "4,321", "321", "21", "1", "0"] {
            assert_eq!(s, comma_round_trip::<u16>(s)?);
        }

        for s in [
            "4,294,967,295",
            "987,654,321",
            "87,654,321",
            "7,654,321",
            "654,321",
            "54,321",
            "4,321",
            "321",
            "21",
            "1",
            "0",
        ] {
            assert_eq!(s, comma_round_trip::<u32>(s)?);
        }

        Ok(())
    }

    #[test]
    fn handles_trailing_and_internal_zeros() -> Result<(), ParseIntError> {
        for s in ["60,000", "60,001", "4,000", "4,001", "300", "301", "20"] {
            assert_eq!(s, comma_round_trip::<u16>(s)?);
        }

        for s in [
            "4,000,000,000",
            "4,000,000,001",
            "900,000,000",
            "900,000,001",
            "80,000,000",
            "80,000,001",
            "4,000",
            "4,001",
            "300",
            "301",
            "20",
        ] {
            assert_eq!(s, comma_round_trip::<u32>(s)?);
        }

        Ok(())
    }
}
