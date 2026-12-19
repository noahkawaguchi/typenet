# Typenet

[![CI](https://github.com/noahkawaguchi/typenet/actions/workflows/ci.yml/badge.svg)](https://github.com/noahkawaguchi/typenet/actions/workflows/ci.yml)

Typenet is a userspace IPv4/ICMP/TCP/UDP implementation and echo server that operates over Linux TUN devices. This project demonstrates low-level networking in Rust, working at the level of packet bytes and syscalls while upholding type safety.

## Table of Contents

1. [Goals and Non-Goals](#goals-and-non-goals)
2. [Features](#features)
3. [Design](#design)
4. [Prerequisites](#prerequisites)
5. [Running the Server](#running-the-server)
6. [Connecting as a Client](#connecting-as-a-client)
7. [Testing](#testing)
8. [Performance](#performance)
9. [CI and Development](#ci-and-development)
10. [Demos](#demos)
11. [RFCs and Prior Art](#rfcs-and-prior-art)

## Goals and Non-Goals

| Goal                                             | Non-goal                                   |
| ------------------------------------------------ | ------------------------------------------ |
| Learning and demonstration project               | Production-ready stack                     |
| Direct engagement with low-level Linux APIs      | Cross-platform abstraction layers          |
| Manual parsing/encoding of a few key protocols   | Supporting as many protocols as possible   |
| No panicking                                     | Avoiding theoretically infallible `Result` |
| Maximal type safety at little to no cost         | Absolutely zero-cost abstractions only     |
| Stack allocation and references where reasonable | No heap, `no_std`                          |

## Features

### Protocol Stack

- Implements all logic from scratch, using no external dependencies
- Supports TCP connections, ICMP Echo Request/Reply, and UDP datagrams over IPv4
- Follows [the sans-I/O pattern](https://www.firezone.dev/blog/sans-io), taking incoming packets, timer expirations, shutdown signals, and the current time as deterministic inputs from the caller

#### TCP Implementation

Although the TCP implementation is not complete, it covers a significant portion of RFC 9293 and is capable of reliable transmission of data in degraded network conditions (see [Network Emulation](#network-emulation)). Some highlights include:

- 4-tuple-keyed state machine
- Three-way handshake (passive open)
- Data receipt and transmission using application-specified reply logic
- Reassembly of out-of-order segments
- Retransmissions with binary exponential backoff
- Flow control (respects peer's window and buffers remaining bytes to send when the window opens)
- Active close, passive close, and simultaneous close
- Handling of unknown and aborted connections
- CLOSE call on graceful shutdown and ABORT call on grace period expiry or forced shutdown

### TUN Server

- Implements all logic from scratch, using one external dependency containing only raw FFI bindings, `libc`
- Performs low-level packet I/O using Linux multi-queue TUN virtual network interfaces rather than sockets
- Uses a shared-nothing, thread-per-core structured concurrency model where each worker thread owns a lock-free TCP connection table and shutdown is communicated through an atomic signal count and eventfds
- Allows configuration of key parameters at runtime, including a range of log levels (see [Environment Variables](#environment-variables))
- Includes a simple echo application and a shout (capitalization) application
- Catches SIGINT, drains TCP connections with a timeout, and exits gracefully (or forcefully on a second SIGINT)

## Design

### Four-Crate Workspace

The project's code is organized as a Cargo workspace with four members.

- [`typenet-stack`](stack): core protocol implementations in the form of a sans-I/O, event-driven state machine
- [`typenet-server`](server): TUN device server that handles I/O, concurrency, and minimal application logic
- [`typenet-loadgen`](loadgen): standalone TCP client for load testing the server (see [Load Testing](#load-testing))
- [`typenet-utils`](utils): general-purpose utilities outside the other crates' domains

The internal and external dependency relationships are as follows, with arrows pointing from dependent to dependency.

```
╭──────────────────────────────────╮ ╭─────────────────╮
│          typenet-server          │ │ typenet-loadgen │
╰───┬────────────┬─────────┬───────╯ ╰────────┬────────╯
    │            │         │                  │
    ▼            ▼         │                  │
┌──────┐ ╭───────────────╮ │                  │
│ libc │ │ typenet-stack │ │                  │
└──────┘ ╰───────┬───────╯ │                  │
                 │         │                  │
                 ▼         ▼                  ▼
         ╭─────────────────────────────────────────────╮
         │                typenet-utils                │
         ╰─────────────────────────────────────────────╯
```

### Static Dispatch Architecture

The project separates IPv4 handling from ICMP/TCP/UDP-specific logic using an `Ipv4Packet` struct and a `ProtocolRouter` enum with variants for each supported protocol. Each variant wraps a protocol-specific struct responsible for:

- Parsing headers and payloads from raw bytes
- Determining the packets to send to clients
- Encoding appropriate reply packets into raw bytes

```
┌──────────────────────────────┐
│             TUN              │
│            device            │
└──────────────┬───────────────┘
               │
               ▼
╭──────────────────────────────╮   ╮
│  thread management, server   │   ├ typenet-server crate
│ loop, shutdown coordination  │   │
╰──────────────┬───────────────╯   ╯
               │
               ▼
╭──────────────────────────────╮   ╮
│      event-driven API,       │   │
│      Ipv4Packet struct       │   │
╰───────┬──────────────┬───────╯   │
        │              │           │
        ▼              │           │
╭─────────────────╮    │           │
│   IPv4 header   │    │           │
│ parsing/writing │    │           │
╰─────────────────╯    │           │
                       │           ├ typenet-stack crate
                       ▼           │
╭──────────────────────────────╮   │
│     ProtocolRouter enum      │   │
│      (static dispatch)       │   │
╰────┬─────────┬──────────┬────╯   │
     │         │          │        │
     ▼         ▼          ▼        │
╭────────╮ ╭────────╮ ╭────────╮   │
│  ICMP  │ │  TCP   │ │  UDP   │   │
│ module │ │ module │ │ module │   │
╰────────╯ ╰────────╯ ╰────────╯   ╯
```

### Hand-Rolled Everything

As mentioned above, the project's only external runtime dependency is `libc`, and only in the `typenet-server` crate. (`criterion` and `pretty_assertions` are `dev-dependencies` only used for benchmarking and testing.) Moreover, `libc` is just raw FFI bindings to platform C APIs, is maintained by the Rust project, and is already a dependency of the standard library.

Taking this approach means the project is Linux-only (including Docker and WSL2 as explained in [Prerequisites](#prerequisites)) and the protocol implementations progress more slowly than they could if they were the sole focus. For example, the `typenet-stack` crate could parse and encode raw bytes with a library like [etherparse](https://github.com/JulianSchmid/etherparse), or the `typenet-server` crate could manage TUN devices with a library like [tun-rs](https://github.com/tun-rs/tun-rs) and avoid `unsafe` syscall code with a library like [rustix](https://github.com/bytecodealliance/rustix), improving cross-platform support and putting more focus on implementing more of the behavior of the protocols.

However, keeping things plain and unabstracted is the better trade-off given that the purpose of the project is learning and demonstration. Parsing and encoding by hand from RFCs in the `typenet-stack` crate provides a clearer and more explicit picture of the details of each protocol. Similarly, working with raw POSIX and Linux APIs from their man pages in the `typenet-server` crate as one would do in C provides a clearer and more explicit picture of the primitives provided by Linux itself instead of a specific Rust wrapper.

### Encoding Domain Logic in the Type System

A driving force throughout the codebase is the use of domain types to create and uphold static guarantees that make invalid states and operations unrepresentable.

Some of these types center around the idea that many classes of bugs usually considered logic errors are fundamentally type errors. For example, incoming and outgoing TCP sequence numbers are different kinds of values, much like meters and feet, even though both are 32-bit unsigned integers on the wire. Treating them as distinct types makes the implementation reflect that fundamental property of the problem.

Concretely, the [sealed traits](https://rust-lang.github.io/api-guidelines/future-proofing.html#sealed-traits-protect-against-downstream-implementations-c-sealed) `Direction` and `Endpoint` each have two zero-sized implementers that are used as [phantom type parameters](https://doc.rust-lang.org/rust-by-example/generics/phantom.html) throughout the codebase.

- [`Direction`](stack/src/direction.rs), implemented by `In` and `Out`, represents the two opposing directions of packet traffic, making operations between them impossible. For example, an incoming segment's `SEG.ACK` acknowledges outgoing data and is typed accordingly, so mistakenly comparing it to `RCV.NXT` instead of `SND.UNA` does not compile. It also makes it possible to restrict production builds to parsing incoming packets and encoding outgoing ones, as the opposite operations are only useful and valid in test builds.
- [`Endpoint`](stack/src/endpoint.rs), implemented by `Local` and `Remote`, provides similar guarantees for each end of a connection. Each `Direction` names its source and destination `Endpoint`, and reversing a direction swaps them, so bugs like building a reply packet with the source and destination addresses flipped are caught at compile time.

Some other types follow more established patterns. For example, [`SeqPoint` and `SeqOffset`](stack/src/protocol/tcp/seq_space.rs) are [newtypes](https://doc.rust-lang.org/rust-by-example/generics/new_types.html) that ensure TCP sequence numbers use wrapping arithmetic and circular comparisons, and that points in sequence space are considered distinct from offsets between them. And as might be most expected from a type-focused stack, the TCP state machine uses the [typestate pattern](https://cliffle.com/blog/rust-typestate/), where [each TCP state's type](stack/src/protocol/tcp/state.rs) ensures that only the operations and transitions legal from that state compile.

The main trade-off is the added plumbing of generics, conditional compilation, and having to explicitly allow every valid operation, including test-only ones. However, encoding the protocols' [essential complexity](https://www.cs.unc.edu/techreports/86-020.pdf) in the type system upfront alleviates the burden of manually remembering every rule every time it's relevant. In other words, a simpler representation would still have to solve the same problems, just at each usage site instead of once in types. Also, since the marker types are zero-sized, none of this has a runtime cost.

> [!NOTE]
> See these blog posts for deeper dives into this aspect of the project:
>
> - [Encoding TCP in Rust’s Type System, Part 1: A Sequence Number Is Not a `u32`](https://noahkawaguchi.com/blog/typenet-post-1/)
> - [Encoding TCP in Rust’s Type System, Part 2: Placeholder Values Are Not Our Friends](https://noahkawaguchi.com/blog/typenet-post-2/)

## Prerequisites

The project requires Linux because it uses TUN devices and various low-level APIs, but it is set up for cross-platform use as described below.

### Toolchain Installation Methods (Choose One)

#### Nix (Linux/WSL2)

For [Nix](https://github.com/NixOS/nix) users, the toolchain is included as a flake.

#### Manual (Linux/WSL2)

Ensure the following toolchain is installed:

- The [Rust toolchain](https://rust-lang.org/tools/install)
- The command runner [Just](https://github.com/casey/just)
- _Likely already installed_: `telnet`, `nc`/`netcat`, `ping`, and `tc`
- _Optional, used for generating test coverage reports_: [`cargo-llvm-cov`](https://github.com/taiki-e/cargo-llvm-cov)
- _Only used in development_:
  - [ast-grep](https://github.com/ast-grep/ast-grep) (for linting)
  - Nightly Rust: `rustup toolchain install nightly` (for formatting)
  - [Tombi](https://github.com/tombi-toml/tombi) (for linting and formatting)
  - [Codebook](https://github.com/blopker/codebook) (for spell checking)

#### Docker (macOS/Linux/WSL2)

- [Docker](https://docs.docker.com/get-started/get-docker/) must be installed.
- Note that you will be `root` inside the container. This is fine on macOS using [Docker Desktop](https://docs.docker.com/desktop/setup/install/mac-install/) or [Colima](https://github.com/abiosoft/colima) or if using rootless Docker on Linux/WSL2. If using rootful Docker, files created inside the container will be owned by `root` on the host, so one of the other two methods might be preferable.
- The `typenet-docker.sh` script manages this method, dropping you into a shell with the toolchain available.

```sh
./typenet-docker.sh        # Start a shell in the container, building as necessary
./typenet-docker.sh down   # Remove the container and network
./typenet-docker.sh clean  # Remove the container, network, volumes, and image
```

### Packet Capture (Optional)

<details>
<summary><i>Capture and save traffic with TShark (click to expand)</i></summary>
<br />

Although the server has logging functionality built in, [TShark](https://www.wireshark.org/docs/man-pages/tshark.html) can also be used to capture network traffic on the TUN device and save/read PCAP files.

#### Installation

> [!NOTE]
> If using the Docker method from above, this installation is already done.

In most package managers, the CLI-only version is called `tshark` or `wireshark-cli`, while the full [Wireshark](https://www.wireshark.org) GUI version is called `wireshark`.

If using TShark/Wireshark for live packet capture specifically, the `dumpcap` binary requires CAP_NET_RAW and CAP_NET_ADMIN capabilities. It works to just use `sudo` and be done, but to be more granular:

- On FHS-based distros (i.e. most normal Linux): Grant it the capabilities as described [here](https://wiki.wireshark.org/capturesetup/captureprivileges).
- On NixOS: Enable the `wireshark` program and add yourself to the `"wireshark"` group. This creates a setcap wrapper for `dumpcap` in your PATH.

```nix
programs.wireshark.enable = true;
users.users.<you>.extraGroups = [ "wireshark" ];
```

You should then be able to capture traffic without `sudo`.

#### Usage

Run `just sniff` in another terminal while creating traffic on the TUN device (see [Connecting as a Client](#connecting-as-a-client)).

```sh
just sniff          # Capture, log, and save to PCAP
just sniff-inspect  # Read back a saved PCAP file (defaults to most recent)
just sniff-clean    # Remove `pcap` directory
```

For each of these three recipes, see `just --usage <RECIPE>` for further options.

</details>

## Running the Server

### Environment Variables

<details>
<summary><i>Optional environment variable configuration (click to expand)</i></summary>
<br />

The following environment variables can be used to configure the TUN device and server. When running commands using the [`justfile`](justfile), a `.env` file will automatically be read if present.

| Key                     | Meaning                                                   | Default     |
| ----------------------- | --------------------------------------------------------- | ----------- |
| TYPENET_TUN_NAME        | Name of the TUN device to create and use                  | `tun0`      |
| TYPENET_TUN_CIDR        | CIDR used when creating the TUN device                    | 10.0.0.1/24 |
| TYPENET_WORKERS         | Number of worker threads to spawn                         | CPU count\* |
| TYPENET_APP             | Application to run, either `echo` or `shout`              | `echo`      |
| TYPENET_INIT_RTO_MILLIS | Initial retransmission timeout before exponential backoff | 1000\*\*    |
| TYPENET_MAX_RETRANSMITS | Number of retransmissions before giving up                | 15          |
| TYPENET_TCP_PORTS       | Comma-separated ports to accept new TCP connections on    | All ports   |
| TYPENET_GRACE_SECS      | Wait time before shutdown when draining connections       | 60\*\*\*    |
| TYPENET_LOG_LEVEL       | Level of output for logging (see table below)             | 4           |

\* Estimated using `std::thread::available_parallelism`. The estimation may differ from the exact number of CPUs or be completely unavailable, in which case the environment variable is required.
<br />
\*\* 250 in debug builds. All RTOs are clamped to between 200 milliseconds and 2 minutes in all builds.
<br />
\*\*\* 5 in debug builds.

| Log level | Meaning                                                                   |
| --------- | ------------------------------------------------------------------------- |
| 0         | No logging to stdout, but unexpected errors are still reported to stderr  |
| 1         | Information about the server overall, but nothing for individual packets  |
| 2         | Minimal indicators for each packet with no details                        |
| 3         | Packet header details but only payload lengths and whether they are UTF-8 |
| 4         | Packet header details and payload content                                 |

</details>

### Build and Run

You will be prompted to create the TUN device on first use, once per reboot, which requires `sudo` privileges. The server will attach to the TUN device, listen for and reply to packets, and log processed data until it receives SIGINT (Ctrl+C). Open TCP connections are then closed gracefully until all connections finish draining, the grace period expires, or a second SIGINT is received.

```sh
just serve
```

The [`justfile`](justfile) also includes recipes for saving logs to file.

```sh
just serve-save     # Run and save log file to `logs` directory
just log-clean      # Remove `logs` directory
```

The server crate also includes a "shout" app, verifying that the protocol stack crate respects application logic rather than hardcoding payload echo. With the environment variable `TYPENET_APP=shout`, TCP and UDP payloads will be returned with all ASCII letters capitalized. Note that the recipes with exact equality checks on the server's response (see [File Transfer Throughput](#file-transfer-throughput) and [Load Testing](#load-testing)) are meant for the default echo app and will fail for the shout app.

```sh
TYPENET_APP=shout just serve
```

## Connecting as a Client

_Optional_: Use the `TYPENET_TARGET_PORT` environment variable to specify the server port to connect to. Defaults to 8080 if not set.

### Interactive Use

With the server running, the different protocols can be tested from another terminal. If connecting with TCP or UDP, type a message and press Enter to see it echoed back.

```sh
just tcp     # TCP using telnet
just tcp-nc  # TCP using netcat
just udp
just icmp
```

### File Transfer Throughput

To send a random binary blob through the server using TCP and verify byte-identical echo:

```sh
just blob
just blob-clean  # Remove the generated `blob` directory
```

To send a text file through the server using TCP and diff the reply against the original:

```sh
just text                # Defaults to the `justfile`
just text -f Cargo.toml  # Send `Cargo.toml` instead
```

### Network Emulation

To emulate real-world networks with delay/loss/corruption/duplication/reordering, run the `netem` recipe and then try connecting to the server again.

```sh
just netem -d 100ms -l 5%  # Add 100 ms delay and 5% packet loss to the device (uses sudo)
just netem-show            # Show current network emulation and packet counters
just netem-clear           # Remove emulated network conditions (uses sudo)

# Presets (least to most degradation)
just netem-jitter  # Jittery delay, no impairment
just netem-wan     # WAN/cross-region conditions
just netem-mobile  # Poor mobile/Wi-Fi conditions
just netem-abuse   # Extreme conditions to stress test correctness
```

See `just --usage netem` for further options.

## Testing

As with running the server, you will be prompted to create the TUN device if it does not already exist.

```sh
just test
```

Or with a coverage report:

```sh
just cov       # Text summary
just cov-open  # Detailed HTML (in `reports/coverage/html`) opened in browser
```

The project includes unit and integration tests for:

- Parsing, send/receive logic, and encoding for IPv4 headers, TCP segments, ICMP Echo Request/Reply, and UDP datagrams
- Server loop packet I/O, timers, and connection draining
- Low-level signal handling and syscall interrupts
- Internet checksum calculation
- Serial number arithmetic
- Various custom type invariants

## Performance

### Microbenchmarking

In addition to running benchmarks with summaries in the terminal, this will also generate HTML reports in the `reports/criterion` directory.

```sh
just bench
```

The `checksum` benchmark target compares the production Internet checksum implementation (64-bit and 128-bit integers used as groups of 16-bit lanes) with 16-bit and 32-bit alternatives.

![Checksum Line Chart](img/checksum_line_chart.svg)

### Load Testing

`typenet-loadgen` is a standalone TCP client that opens many concurrent connections to the running server, sends a random payload on each, verifies it's echoed back byte-for-byte, and reports aggregate throughput and latency percentiles. Unlike the [File Transfer Throughput](#file-transfer-throughput) recipes, which drive single connections (always routed to a single thread even if more are available), measuring with many concurrent connections shows how the server's default thread-per-core concurrency compares with single-threaded execution.

The `loadgen-cmp` recipe runs the server in the background once with the default `TYPENET_WORKERS` and once with `TYPENET_WORKERS=1`, load testing each to compare the reported throughput, latency, and server CPU usage. Server logging is turned off because writing per-packet output to the terminal would dominate the measurements and serialize the worker threads on stdout.

```sh
just loadgen-cmp
```

To load test a server you started yourself (e.g., with other configuration), run the server and `just loadgen` in separate terminals.

```sh
TYPENET_LOG_LEVEL=0 just serve  # Terminal 1
just loadgen                    # Terminal 2
```

#### Environment Variables

<details>
<summary><i>Optional environment variable configuration (click to expand)</i></summary>
<br />

| Key                      | Meaning                                               | Default  |
| ------------------------ | ----------------------------------------------------- | -------- |
| TYPENET_LG_ADDR          | IP address of the server to load test                 | 10.0.0.2 |
| TYPENET_LG_PORT          | TCP port of the server to load test                   | 8080     |
| TYPENET_LG_CONNECTIONS   | Number of concurrent TCP connections to open          | 50       |
| TYPENET_LG_PAYLOAD_BYTES | Number of random bytes sent and echoed per connection | 65536    |

</details>

#### Output Examples

The examples below compare multithreaded and single-threaded runs with the default 50 connections and 64 KiB payloads, with the client and server sharing an 8-core VM on an Apple M5.

Without network emulation, the server's packet processing is the bottleneck. The single-threaded server was busy for 93% of the run, while the multithreaded server's CPU time exceeded wall time (202%) because its work was spread across cores. The multithreaded server reached about 4 times the throughput of the single-threaded server, at about 1/14 of its p50 latency and about 1/5 of its p95 and p99 latencies.

Under `netem-wan` emulation, network latency and loss recovery dominate. Server CPU time was only 1.3% of wall time in both modes, so additional worker threads had almost nothing to speed up, and the two modes performed about the same.

<details>
<summary><i>No network emulation, multithreaded (click to expand)</i></summary>
<br />

```
Attempted connections : 50
Verified echoes       : 50
Mismatched echoes     : 0
Connection errors     : 0

Bytes transferred     : 3276800
Wall time             : 17.023059ms
Server CPU time       : 34.387397ms
Server CPU / wall     : 202.0%
Throughput            : 192.49 MB/s

Latency p50           : 3.438046ms
Latency p95           : 11.963074ms
Latency p99           : 13.270925ms
Latency max           : 13.581054ms
```

</details>

<details>
<summary><i>No network emulation, single threaded (click to expand)</i></summary>
<br />

```
Attempted connections : 50
Verified echoes       : 50
Mismatched echoes     : 0
Connection errors     : 0

Bytes transferred     : 3276800
Wall time             : 68.107505ms
Server CPU time       : 63.568425ms
Server CPU / wall     : 93.3%
Throughput            : 48.11 MB/s

Latency p50           : 48.305669ms
Latency p95           : 63.791028ms
Latency p99           : 63.852404ms
Latency max           : 63.85632ms
```

</details>

<details>
<summary><i><code>netem-wan</code> emulation, multithreaded (click to expand)</i></summary>
<br />

```
Attempted connections : 50
Verified echoes       : 50
Mismatched echoes     : 0
Connection errors     : 0

Bytes transferred     : 3276800
Wall time             : 4.567118571s
Server CPU time       : 60.367847ms
Server CPU / wall     : 1.3%
Throughput            : 0.72 MB/s

Latency p50           : 1.660212166s
Latency p95           : 3.719206807s
Latency p99           : 4.332713574s
Latency max           : 4.563227724s
```

</details>

<details>
<summary><i><code>netem-wan</code> emulation, single threaded (click to expand)</i></summary>
<br />

```
Attempted connections : 50
Verified echoes       : 50
Mismatched echoes     : 0
Connection errors     : 0

Bytes transferred     : 3276800
Wall time             : 4.841614224s
Server CPU time       : 62.222931ms
Server CPU / wall     : 1.3%
Throughput            : 0.68 MB/s

Latency p50           : 1.823302207s
Latency p95           : 4.081685712s
Latency p99           : 4.605760823s
Latency max           : 4.838370423s
```

</details>

## CI and Development

Tests, lints, format checking, and spell checking, as well as a build of the Docker image and an end-to-end smoke test inside the container, run in CI as defined in [`.github/workflows/ci.yml`](.github/workflows/ci.yml). All checks pass before merging into `main`. Tests and lints run on both `ubuntu-26.04-arm` and `ubuntu-26.04` because the results can differ between architectures, especially due to the C FFI.

The project takes a strict approach to linting (as defined in [`Cargo.toml`](Cargo.toml)), completely forbidding panicking constructs like `unwrap` and `expect` and isolating limited use of `unsafe`.

The [`justfile`](justfile) includes recipes for running CI checks locally.

```sh
just lint
just fmt-check    # Run `just fmt` to apply changes
just spell-check
just smoke        # ICMP/TCP/UDP smoke test with a background server
just ci-checks    # All CI checks (including tests)
```

See `just --usage --unsorted` for the full listing of recipes and their usage.

## Demos

### "hello world" Exchange and Server Shutdown

This example includes a brief exchange of "hello" and "world" before active close from the server side and draining of TCP connections.

<details>
<summary><i>Example log (click to expand)</i></summary>
<br />

```log
[00:00:00.000] Waiting for packets on TUN device tun0 (Ctrl+C to stop)

================================================================================

 ==== Packet received ====
00:00:01.681
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,561 ack=0 win=64,240 | SYN
<no payload>

 ==== Packet sent ====
00:00:01.681
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 53666 | seq=2,732,711,060 ack=1,250,353,562 win=65,535 | SYN-ACK
<no payload>

================================================================================

 ==== Packet received ====
00:00:01.681
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,562 ack=2,732,711,061 win=64,240 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:02.957
IPv4 | 46 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,562 ack=2,732,711,061 win=64,240 | ACK
6-byte UTF-8 payload: hello\n

 ==== Packet sent ====
00:00:02.957
IPv4 | 46 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 53666 | seq=2,732,711,061 ack=1,250,353,568 win=65,535 | ACK
6-byte UTF-8 payload: hello\n

================================================================================

 ==== Packet received ====
00:00:02.957
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,568 ack=2,732,711,067 win=64,234 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:04.306
IPv4 | 46 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,568 ack=2,732,711,067 win=64,234 | ACK
6-byte UTF-8 payload: world\n

 ==== Packet sent ====
00:00:04.306
IPv4 | 46 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 53666 | seq=2,732,711,067 ack=1,250,353,574 win=65,535 | ACK
6-byte UTF-8 payload: world\n

================================================================================

 ==== Packet received ====
00:00:04.307
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,574 ack=2,732,711,073 win=64,228 | ACK
<no payload>

<no reply>

================================================================================


[00:00:06.030] Shutdown signal received, closing established connections...

================================================================================

 ==== Packet sent ====
00:00:06.030
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 53666 | seq=2,732,711,073 ack=1,250,353,574 win=65,535 | FIN-ACK
<no payload>

================================================================================

 ==== Packet received ====
00:00:06.074
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,574 ack=2,732,711,074 win=64,227 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:07.321
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 53666 -> 8080 | seq=1,250,353,574 ack=2,732,711,074 win=64,227 | FIN-ACK
<no payload>

 ==== Packet sent ====
00:00:07.321
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 53666 | seq=2,732,711,074 ack=1,250,353,575 win=65,535 | ACK
<no payload>

================================================================================


[00:00:07.321] All connections closed within grace period, exiting
```

</details>

### Echoing `Cargo.toml`

This example shows the bytes of `Cargo.toml` being echoed through the server instead of simple interactive use.

<details>
<summary><i>Example log (click to expand)</i></summary>
<br />

```log
[00:00:00.000] Waiting for packets on TUN device tun0 (Ctrl+C to stop)

================================================================================

 ==== Packet received ====
00:00:03.974
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,556,073 ack=0 win=64,240 | SYN
<no payload>

 ==== Packet sent ====
00:00:03.974
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 58716 | seq=3,071,982,751 ack=2,581,556,074 win=65,535 | SYN-ACK
<no payload>

================================================================================

 ==== Packet received ====
00:00:03.974
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,556,074 ack=3,071,982,752 win=64,240 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,556,074 ack=3,071,982,752 win=64,240 | ACK
536-byte UTF-8 payload

 ==== Packet sent ====
00:00:03.975
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 58716 | seq=3,071,982,752 ack=2,581,556,610 win=65,535 | ACK
536-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,556,610 ack=3,071,982,752 win=64,240 | ACK
536-byte UTF-8 payload

 ==== Packet sent ====
00:00:03.975
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 58716 | seq=3,071,983,288 ack=2,581,557,146 win=65,535 | ACK
536-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 320 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,146 ack=3,071,982,752 win=64,240 | ACK
280-byte UTF-8 payload

 ==== Packet sent ====
00:00:03.975
IPv4 | 320 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 58716 | seq=3,071,983,824 ack=2,581,557,426 win=65,535 | ACK
280-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,426 ack=3,071,982,752 win=64,240 | FIN-ACK
<no payload>

 ==== Packet sent ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 58716 | seq=3,071,984,104 ack=2,581,557,427 win=65,535 | FIN-ACK
<no payload>

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,427 ack=3,071,983,288 win=63,784 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,427 ack=3,071,983,824 win=63,784 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,427 ack=3,071,984,104 win=63,784 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:03.975
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 58716 -> 8080 | seq=2,581,557,427 ack=3,071,984,105 win=63,784 | ACK
<no payload>

<no reply>

================================================================================


[00:00:07.262] Shutdown signal received with no established connections, exiting
```

</details>

### Degraded Network Conditions

This example includes:

- Not letting an out-of-order FIN prematurely close the connection
- Dropping packets with invalid checksums
- Retransmitting a segment with exponential backoff until it is acknowledged

<details>
<summary><i>Example log (click to expand)</i></summary>
<br />

<!--
Commands used here for future reference:
  just netem --delay 100ms --loss 50% --corrupt 25% --duplicate 50% --reorder 1%
  just text --input-file Cargo.toml
-->

```log
[00:00:00.000] Waiting for packets on TUN device tun0 (Ctrl+C to stop)

================================================================================

 ==== Packet received ====
00:00:01.779
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,599,708 ack=0 win=64,240 | SYN
<no payload>

 ==== Packet sent ====
00:00:01.780
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,924,240 ack=3,407,599,709 win=65,535 | SYN-ACK
<no payload>

================================================================================

 ==== Packet received ====
00:00:01.864
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,599,709 ack=948,924,241 win=64,240 | ACK
536-byte UTF-8 payload

 ==== Packet sent ====
00:00:01.864
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,924,241 ack=3,407,600,245 win=65,535 | ACK
536-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:01.864
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,600,245 ack=948,924,241 win=64,240 | ACK
536-byte UTF-8 payload

 ==== Packet sent ====
00:00:01.864
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,924,777 ack=3,407,600,781 win=65,535 | ACK
536-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:01.872
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,601,061 ack=948,924,241 win=64,240 | FIN-ACK
<no payload>

 ==== Packet sent ====
00:00:01.872
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,925,313 ack=3,407,600,781 win=65,535 | ACK
<no payload>

================================================================================

[00:00:01.933] Skipping packet: Invalid TCP checksum

================================================================================

 ==== Packet received ====
00:00:01.956
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,601,062 ack=948,925,313 win=63,784 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:01.957
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,601,062 ack=948,924,777 win=63,784 | ACK
<no payload>

<no reply>

================================================================================

 ==== Packet received ====
00:00:02.238
IPv4 | 320 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,600,781 ack=948,925,313 win=63,784 | FIN-ACK
280-byte UTF-8 payload

 ==== Packet sent ====
00:00:02.238
IPv4 | 320 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,925,313 ack=3,407,601,062 win=65,535 | FIN-ACK
280-byte UTF-8 payload

================================================================================

[00:00:02.336] Skipping packet: Invalid IPv4 header checksum

================================================================================

 ==== Packet sent (retransmission) ====
00:00:02.742
IPv4 | 320 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,925,313 ack=3,407,601,062 win=65,535 | FIN-ACK
280-byte UTF-8 payload

================================================================================

 ==== Packet sent (retransmission) ====
00:00:03.743
IPv4 | 320 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,925,313 ack=3,407,601,062 win=65,535 | FIN-ACK
280-byte UTF-8 payload

================================================================================

[00:00:03.909] Skipping packet: Invalid TCP checksum

================================================================================

 ==== Packet sent (retransmission) ====
00:00:05.746
IPv4 | 320 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 45952 | seq=948,925,313 ack=3,407,601,062 win=65,535 | FIN-ACK
280-byte UTF-8 payload

================================================================================

 ==== Packet received ====
00:00:05.847
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 45952 -> 8080 | seq=3,407,601,062 ack=948,925,594 win=63,784 | ACK
<no payload>

<no reply>

================================================================================


[00:00:09.633] Shutdown signal received with no established connections, exiting
```

</details>

## RFCs and Prior Art

Main RFCs for each of the protocols this project (incompletely) implements:

- IPv4: [RFC 791](https://datatracker.ietf.org/doc/html/rfc791)
- ICMP (v4): [RFC 792](https://datatracker.ietf.org/doc/html/rfc792)
- TCP: [RFC 9293](https://datatracker.ietf.org/doc/html/rfc9293)
- UDP: [RFC 768](https://datatracker.ietf.org/doc/html/rfc768)

Some relevant prior art:

- [`net/ipv4` in the Linux kernel source tree](https://elixir.bootlin.com/linux/latest/source/net/ipv4) (contains the kernel's core implementations of the protocols above)
- [smoltcp](https://github.com/smoltcp-rs/smoltcp) (no heap requirement, primarily targets microcontrollers)
- Jon Gjengset's "Implementing TCP in Rust" streams:
  [part 1](https://youtu.be/bzja9fQWzdA)
  [part 2](https://youtu.be/OCpt1I0MWXE)
  [part 3](https://youtu.be/8GE6ltLRJA4)
  [repository](https://github.com/jonhoo/rust-tcp)
