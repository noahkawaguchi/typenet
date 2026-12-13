use {
    super::*,
    std::{collections::VecDeque, fs::File, os::fd::BorrowedFd},
    typenet_utils::try_ops::TryGetMut as _,
};

/// A `Read + Write + AsFd` test double. `read()` calls are scripted in advance and return an error
/// if the script runs out, while `write()` calls are recorded (and optionally scripted to fail) so
/// tests can assert on what would have gone out over the wire.
pub(super) struct MockDevice {
    reads: VecDeque<io::Result<Vec<u8>>>,
    writes: Vec<Vec<u8>>,

    /// The number of `write()` calls to allow before failing every subsequent call, along with the
    /// error message to fail with.
    write_error: Option<(usize, String)>,

    /// Backing fd only to satisfy `AsFd`. The polling function is always injected in tests, so
    /// this fd is never actually polled or read from the OS.
    dummy_fd: File,
}

impl MockDevice {
    /// Creates a new `Self` that returns the next result in `results` in order for each `read()`
    /// call.
    pub(super) fn with_read_results(
        results: impl IntoIterator<Item = io::Result<Vec<u8>>>,
    ) -> TraceableResult<Self> {
        Ok(Self {
            reads: results.into_iter().collect(),
            writes: Vec::new(),
            write_error: None,
            dummy_fd: File::open("/dev/null")?,
        })
    }

    /// Makes every subsequent `write()` call fail with `io::Error::other(message)`.
    pub(super) fn with_failing_writes(self, message: impl Into<String>) -> Self {
        self.with_writes_failing_after(0, message)
    }

    /// Allows the next `successes` `write()` calls to succeed, then makes every one after that fail
    /// with `io::Error::other(message)`.
    pub(super) fn with_writes_failing_after(
        mut self,
        successes: usize,
        message: impl Into<String>,
    ) -> Self {
        self.write_error = Some((successes, message.into()));
        self
    }

    pub(super) fn write_history(&self) -> &[Vec<u8>] { &self.writes }
}

impl Read for MockDevice {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let data = self
            .reads
            .pop_front()
            .ok_or_else(|| io::Error::other("ran out of scripted reads"))??;

        buf.try_get_mut(..data.len())
            .map_err(|e| io::Error::other(e.to_string()))?
            .copy_from_slice(&data);

        Ok(data.len())
    }
}

impl Write for MockDevice {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if let Some((successes, message)) = &self.write_error
            && self.writes.len() >= *successes
        {
            return Err(io::Error::other(message.clone()));
        }

        self.writes.push(buf.to_vec());
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> { Ok(()) }
}

impl AsFd for MockDevice {
    fn as_fd(&self) -> BorrowedFd<'_> { self.dummy_fd.as_fd() }
}

/// A scripted sequence of poll results, consumed one per call (via interior mutability since the
/// trait bound is `Fn`, not `FnMut`). Returns `Err` if the script runs out.
pub(super) struct MockPoll(RefCell<VecDeque<io::Result<PollOutcome>>>);

impl MockPoll {
    pub(super) fn with_results(results: impl IntoIterator<Item = io::Result<PollOutcome>>) -> Self {
        Self(RefCell::new(results.into_iter().collect()))
    }

    pub(super) fn next(&self) -> io::Result<PollOutcome> {
        self.0
            .try_borrow_mut()
            .map_err(io::Error::other)?
            .pop_front()
            .unwrap_or_else(|| Err(io::Error::other("poll script exhausted")))
    }
}
