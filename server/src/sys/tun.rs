use {
    libc::{IFF_MULTI_QUEUE, IFF_NO_PI, IFF_TUN, IFNAMSIZ, TUNSETIFF},
    std::{
        ffi::CString,
        fs::{File, OpenOptions},
        io, mem,
        os::unix::io::AsRawFd as _,
    },
    typenet_utils::error::{TraceableResult, ensure},
};

/// The character device (clone device) that serves as the entrypoint for TUN virtual network
/// interfaces.
const TUN_DEVICE_FILE: &str = "/dev/net/tun";

/// The flags to use for the interface request.
///
/// `IFF_TUN`         - TUN device (no Ethernet headers) rather than TAP
/// `IFF_NO_PI`       - Do not prepend packet metadata (get IP packet only)
/// `IFF_MULTI_QUEUE` - Attach as one queue of a multi-queue device (required if the interface
///                     was created with multi-queue support)
#[expect(clippy::cast_possible_truncation, reason = "0x1 | 0x1000 | 0x100 fits in a short")]
const IFRU_FLAGS: libc::c_short = (IFF_TUN | IFF_NO_PI | IFF_MULTI_QUEUE) as libc::c_short;

/// Attaches to the TUN device with name `device_name` as an opened `File`.
///
/// # Errors
///
/// Returns `Err` if the device does not exist or could not be attached to.
#[expect(unsafe_code, reason = "libc FFI to attach to TUN device")]
#[expect(clippy::disallowed_methods, reason = "`as_raw_fd` necessary for FFI")]
pub fn attach(device_name: &str) -> TraceableResult<File> {
    // The interface must already exist, otherwise the `ioctl()` syscall below will try to create it
    // and fail with permission denied.
    //
    // Query the kernel's interface table directly because path existence checks relative to
    // `/sys/class/net` are fooled by absolute paths, empty strings, etc.
    ensure(
        CString::new(device_name)
            // SAFETY: `name` is a valid, NUL-terminated C string that outlives this call.
            .is_ok_and(|name| (unsafe { libc::if_nametoindex(name.as_ptr()) }) != 0),
        || format!("TUN device {device_name} does not exist"),
    )?;

    // Initialize a new interface request C struct.
    //
    // SAFETY: All fields of `ifreq` have valid all-zero bit patterns.
    let mut ifr: libc::ifreq = unsafe { mem::zeroed() };

    // Simply copy up to `IFNAMSIZ - 1` bytes without full name validation because the kernel
    // reporting that the device exists above already proves that the name is valid
    ifr.ifr_name
        .iter_mut()
        .zip(device_name.bytes().map(u8_to_c_char))
        .take(IFNAMSIZ - 1)
        .for_each(|(ifr_byte, name_byte)| *ifr_byte = name_byte);

    // Set options in flags
    ifr.ifr_ifru.ifru_flags = IFRU_FLAGS;

    // Open the kernel's TUN/TAP device file
    let tun_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(TUN_DEVICE_FILE)?;

    // Bind the file's fd to the named interface
    ensure(
        // SAFETY: `tun_file` stays open for the whole call, so its fd is valid. `TUNSETIFF`
        // expects a pointer to an `ifreq`, and `&mut ifr` is a unique borrow of a valid, aligned,
        // fully initialized `ifreq` that outlives the call.
        unsafe { libc::ioctl(tun_file.as_raw_fd(), TUNSETIFF, &mut ifr) } != -1,
        io::Error::last_os_error,
    )?;

    Ok(tun_file)
}

/// Casts Rust `u8` to C `char` without performing any checks.
///
/// - On platforms where C `char` is unsigned (e.g. `aarch64` Linux), this is a no-op cast to the
///   same type.
/// - On platforms where C `char` is signed (e.g. `x86_64` Linux), values above 127 wrap to negative
///   numbers.
#[expect(clippy::allow_attributes, reason = "no conditional compilation for C `char` signedness")]
#[allow(
    clippy::cast_possible_wrap,
    reason = "casting is the portable solution because `libc::c_char` may be `u8` or `i8`"
)]
const fn u8_to_c_char(b: u8) -> libc::c_char { b as libc::c_char }

#[cfg(test)]
mod tests {
    use {super::*, crate::config::Config, pretty_assertions::assert_matches};

    #[test]
    fn errors_for_nonexistent_tun_with_valid_name() {
        assert_matches!(attach("nonexistent"), Err(e) if e.to_string().contains("does not exist"));
    }

    #[test]
    fn errors_for_names_that_can_never_belong_to_a_real_device() {
        // The old path-based check relative to `/sys/class/net` reported various invalid interface
        // names (e.g. absolute paths, empty strings, ".", "..") as existent paths, requiring a
        // separate name validation step returning an invalid input error. In contrast, querying the
        // kernel directly should uniformly report as not found.

        for invalid_name in
            ["/dev/null", "/proc/version", ".", "..", "", "\tun", "t\0\0n", "1234567890123456"]
        {
            assert_matches!(
                attach(invalid_name),
                Err(e) if e.to_string().contains("does not exist")
            );
        }
    }

    #[test]
    #[ignore = "requires TUN setup"]
    fn successfully_attaches_to_existing_tun() -> TraceableResult {
        assert_matches!(attach(&Config::load()?.tun_name), Ok(_));
        Ok(())
    }

    #[test]
    #[ignore = "requires TUN setup"]
    fn attaches_multiple_independent_queues_to_the_same_tun() -> TraceableResult {
        let tun_name = Config::load()?.tun_name;

        let first = attach(&tun_name)?;

        assert_matches!(
            attach(&tun_name),
            Ok(_),
            "TUN should allow attaching a second queue while the first is still attached"
        );

        drop(first);

        Ok(())
    }

    /// Causes a compilation error if the two arguments are not of the same type.
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
    const fn same_type<T: Copy>(_: T, _: T) {}

    /// Sanity check that C `char` is unsigned on `aarch64` Linux.
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    const _: () = same_type(libc::c_char::MAX, u8::MAX);

    /// Sanity check that C `char` is signed on `x86_64` Linux.
    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    const _: () = same_type(libc::c_char::MAX, i8::MAX);

    /// Sanity check that C `size_t` is equivalent to Rust `usize` on both `aarch64` Linux and
    /// `x86_64` Linux.
    #[cfg(all(target_os = "linux", any(target_arch = "aarch64", target_arch = "x86_64")))]
    const _: () = same_type(libc::size_t::MAX, usize::MAX);
}
