use std::{
    any::Any,
    backtrace::{Backtrace, BacktraceStatus},
    borrow::Cow,
    fmt, io, num,
};

/// # Errors
///
/// Returns `Err` by evaluating `f` if `cond` is `false`.
pub fn ensure<E>(cond: bool, f: impl FnOnce() -> E) -> Result<(), E> { cond.ok_or_else(f) }

/// Extracts the panic message from `payload` (which should be the `Err` payload from joining a
/// thread) if it is a `String` or `&'static str`, otherwise returns a generic message.
#[must_use]
pub fn thread_panic_msg(payload: Box<dyn Any + Send + 'static>) -> Cow<'static, str> {
    match payload.downcast::<String>() {
        Ok(s) => Cow::Owned(*s),

        Err(inner) => inner
            .downcast::<&'static str>()
            .map_or(Cow::Borrowed("<non-string panic payload>"), |s| Cow::Borrowed(*s)),
    }
}

/// Custom result type that optionally includes backtrace information (controlled by
/// `RUST_BACKTRACE=1` or `RUST_LIB_BACKTRACE=1`).
///
/// If enabled, backtraces are only shown in `Debug` representations, not `Display`.
pub type TraceableResult<T = ()> = Result<T, TraceableError>;

/// Custom error struct that optionally includes backtrace information (controlled by
/// `RUST_BACKTRACE=1` or `RUST_LIB_BACKTRACE=1`).
///
/// If enabled, backtraces are only shown in `Debug` representations, not `Display`.
pub struct TraceableError {
    error: TraceableErrorKind,
    backtrace: Backtrace,
}

impl fmt::Debug for TraceableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "{:?}", self.error)?;

        match self.backtrace.status() {
            BacktraceStatus::Captured => {
                writeln!(f, "stack backtrace (trimmed):")?;

                self.backtrace
                    .to_string()
                    .lines()
                    .skip_while(|line| !line.contains(env!("CARGO_CRATE_NAME")))
                    .take_while(|line| !line.contains("__rust_begin_short_backtrace"))
                    .try_for_each(|line| writeln!(f, "{line}"))
            }

            BacktraceStatus::Disabled => f.write_str(
                "set `RUST_BACKTRACE=1` or `RUST_LIB_BACKTRACE=1` to display a backtrace",
            ),

            BacktraceStatus::Unsupported => f.write_str("(Backtrace unsupported)"),

            _ => f.write_str("unexpected backtrace status"),
        }
    }
}

impl fmt::Display for TraceableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result { fmt::Display::fmt(&self.error, f) }
}

#[cfg(any(test, feature = "test-utils"))]
impl PartialEq for TraceableError {
    fn eq(&self, Self { error, backtrace }: &Self) -> bool {
        &self.error == error && self.backtrace.status() == backtrace.status()
    }
}

impl<E: Into<TraceableErrorKind>> From<E> for TraceableError {
    fn from(value: E) -> Self {
        Self {
            error: value.into(),
            // Cheap no-op if `RUST_BACKTRACE` and `RUST_LIB_BACKTRACE` backtrace are both not set
            backtrace: Backtrace::capture(),
        }
    }
}

enum TraceableErrorKind {
    Static(&'static str),
    Dynamic(String),
    Io(io::Error),
    TryFromInt(num::TryFromIntError),
    Fmt(fmt::Error),
}

/// Generates `impl From<E> for TraceableErrorKind` blocks for the passed set of error types,
/// accepting the same syntax as the enum definition.
macro_rules! impl_from_error_types {
    {$($variant:ident($err_type:ty)),+ $(,)?} => {
        $(
            impl From<$err_type> for TraceableErrorKind {
                fn from(value: $err_type) -> Self { Self::$variant(value) }
            }
        )+
    };
}

impl_from_error_types! {
    Static(&'static str),
    Dynamic(String),
    Io(io::Error),
    TryFromInt(num::TryFromIntError),
    Fmt(fmt::Error),
}

impl From<Cow<'static, str>> for TraceableErrorKind {
    fn from(value: Cow<'static, str>) -> Self {
        match value {
            Cow::Borrowed(s) => Self::Static(s),
            Cow::Owned(s) => Self::Dynamic(s),
        }
    }
}

impl fmt::Debug for TraceableErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(s) => fmt::Debug::fmt(s, f),
            Self::Dynamic(s) => fmt::Debug::fmt(s, f),
            Self::Io(e) => write!(f, "I/O error: {e:?}"),
            Self::TryFromInt(e) => write!(f, "integer conversion error: {e:?}"),
            Self::Fmt(e) => write!(f, "formatting error: {e:?}"),
        }
    }
}

impl fmt::Display for TraceableErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Static(s) => fmt::Display::fmt(s, f),
            Self::Dynamic(s) => fmt::Display::fmt(s, f),
            Self::Io(e) => write!(f, "I/O error: {e}"),
            Self::TryFromInt(e) => write!(f, "integer conversion error: {e}"),
            Self::Fmt(e) => write!(f, "formatting error: {e}"),
        }
    }
}

#[cfg(any(test, feature = "test-utils"))]
impl PartialEq for TraceableErrorKind {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Static(s1), Self::Static(s2)) => s1 == s2,

            (Self::Dynamic(s1), Self::Dynamic(s2)) => s1 == s2,

            (Self::Io(e1), Self::Io(e2)) => {
                e1.kind() == e2.kind()
                    && e1.raw_os_error() == e2.raw_os_error()
                    && e1.to_string() == e2.to_string()
            }

            (Self::TryFromInt(e1), Self::TryFromInt(e2)) => e1 == e2,

            (Self::Fmt(e1), Self::Fmt(e2)) => e1 == e2,

            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use {super::*, pretty_assertions::assert_matches};

    // Note: These tests must use `assert_matches` instead of `assert_eq` because owned and borrowed
    // `Cow`s are equal to each other if their contents are equal

    #[test]
    fn thread_panic_msg_takes_ownership_of_string_payload() {
        // The payload type of `panic!` with format arguments
        assert_matches!(
            thread_panic_msg(Box::new(String::from("formatted 42"))),
            Cow::Owned(s) if s == "formatted 42"
        );
    }

    #[test]
    fn thread_panic_msg_borrows_static_str_payload() {
        // The payload type of `panic!` with only a literal
        assert_matches!(thread_panic_msg(Box::new("literal")), Cow::Borrowed("literal"));
    }

    #[test]
    fn thread_panic_msg_falls_back_to_generic_message_for_non_string_payload() {
        // A possible payload type of `std::panic::panic_any`
        assert_matches!(
            thread_panic_msg(Box::new(42)),
            Cow::Borrowed("<non-string panic payload>")
        );
    }
}
