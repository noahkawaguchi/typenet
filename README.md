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
- Distributes work across threads with a shared-nothing, thread-per-core structured concurrency model where each worker thread owns a lock-free TCP connection table and shutdown is communicated through an atomic signal count and eventfds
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

The `checksum_ranging` benchmark group covers inputs ranging from 20 to 131,090 bytes, which crosses the correctness threshold of naive implementations.

![Checksum Line Chart](img/checksum_line_chart.svg)

The `checksum_small` benchmark group covers inputs ranging from 20 to 1500 bytes, providing a better picture of the expected input sizes in this project, and produces equivalent results.

![Checksum Line Chart (Small Inputs)](img/checksum_line_chart_small_inputs.svg)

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

> [!NOTE]
> These demos use one worker thread for simplicity since there is only one client. (`w1` refers to worker 1.) See [Load Testing](#load-testing) for demonstrations of many concurrent clients spread across workers.

### "hello world" Exchange and Graceful Shutdown

This example includes a brief exchange of "hello" and "world" before active close from the server side and draining of TCP connections.

<details>
<summary><i>Commands and log (click to expand)</i></summary>
<br />

Commands (in separate terminals):

```sh
TYPENET_WORKERS=1 just serve
just tcp-nc
```

Server log:

```log
[w1 19:16:24.838] waiting for packets on TUN device tun0 (Ctrl+C to stop)
--------------------------------------------------------------------------------
[w1 #1 19:16:27.271] packet received
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,467 ack=0 win=64,240 | SYN
<no payload>

[w1 #2 19:16:27.271] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 43288 | seq=1,188,048,767 ack=136,914,468 win=65,535 | SYN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #3 19:16:27.271] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,468 ack=1,188,048,768 win=64,240 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #4 19:16:28.785] packet received
IPv4 | 46 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,468 ack=1,188,048,768 win=64,240 | ACK
6-byte UTF-8 payload: hello\n

[w1 #5 19:16:28.785] packet sent
IPv4 | 46 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 43288 | seq=1,188,048,768 ack=136,914,474 win=65,535 | ACK
6-byte UTF-8 payload: hello\n
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #6 19:16:28.785] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,474 ack=1,188,048,774 win=64,234 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #7 19:16:30.634] packet received
IPv4 | 46 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,474 ack=1,188,048,774 win=64,234 | ACK
6-byte UTF-8 payload: world\n

[w1 #8 19:16:30.634] packet sent
IPv4 | 46 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 43288 | seq=1,188,048,774 ack=136,914,480 win=65,535 | ACK
6-byte UTF-8 payload: world\n
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #9 19:16:30.634] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,480 ack=1,188,048,780 win=64,228 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
^C[w1 19:16:31.922] shutdown signal received, closing 1 connection(s) (Ctrl+C again to abort)
--------------------------------------------------------------------------------
[w1 #10 19:16:31.923] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 43288 | seq=1,188,048,780 ack=136,914,480 win=65,535 | FIN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #11 19:16:31.967] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,480 ack=1,188,048,781 win=64,227 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #12 19:16:33.136] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 43288 -> 8080 | seq=136,914,480 ack=1,188,048,781 win=64,227 | FIN-ACK
<no payload>

[w1 #13 19:16:33.136] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 43288 | seq=1,188,048,781 ack=136,914,481 win=65,535 | ACK
<no payload>
--------------------------------------------------------------------------------
[w1 19:16:33.136] all connections closed within grace period, exiting

Packets sent (excluding retransmissions)    : 5
Retransmissions                             : 0
Packets received (excluding errors/ignored) : 8
Errors/ignored                              : 0
Total packets sent/received                 : 13
```

</details>

### Forced Shutdown

In this example, the connection is stuck in FIN-WAIT-2 because the client never sends its FIN, and a second SIGINT forces an ABORT call and immediate exit (which would also happen on grace period expiry).

<details>
<summary><i>Commands and log (click to expand)</i></summary>
<br />

Commands (in separate terminals):

```sh
TYPENET_WORKERS=1 just serve
just tcp-nc
```

Server log:

```log
[w1 11:42:42.275] waiting for packets on TUN device tun0 (Ctrl+C to stop)
--------------------------------------------------------------------------------
[w1 #1 11:42:43.947] packet received
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 55292 -> 8080 | seq=4,163,089,300 ack=0 win=64,240 | SYN
<no payload>

[w1 #2 11:42:43.947] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 55292 | seq=2,412,938,489 ack=4,163,089,301 win=65,535 | SYN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #3 11:42:43.947] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 55292 -> 8080 | seq=4,163,089,301 ack=2,412,938,490 win=64,240 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
^C[w1 11:42:47.057] shutdown signal received, closing 1 connection(s) (Ctrl+C again to abort)
--------------------------------------------------------------------------------
[w1 #4 11:42:47.057] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 55292 | seq=2,412,938,490 ack=4,163,089,301 win=65,535 | FIN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #5 11:42:47.059] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 55292 -> 8080 | seq=4,163,089,301 ack=2,412,938,491 win=64,239 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
^C[w1 11:42:50.325] second shutdown signal received, aborting 1 connection(s) and exiting
--------------------------------------------------------------------------------
[w1 #6 11:42:50.325] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 55292 | seq=2,412,938,491 ack=0 win=65,535 | RST
<no payload>
--------------------------------------------------------------------------------

Packets sent (excluding retransmissions)    : 3
Retransmissions                             : 0
Packets received (excluding errors/ignored) : 3
Errors/ignored                              : 0
Total packets sent/received                 : 6
```

</details>

### Echoing `Cargo.toml`

This example shows the bytes of `Cargo.toml` being echoed through the server instead of simple interactive use.

<details>
<summary><i>Commands and log (click to expand)</i></summary>
<br />

Commands (in separate terminals):

```sh
TYPENET_WORKERS=1 TYPENET_LOG_LEVEL=3 just serve
just text --input-file Cargo.toml
```

Server log:

```log
[w1 19:25:32.604] waiting for packets on TUN device tun0 (Ctrl+C to stop)
--------------------------------------------------------------------------------
[w1 #1 19:25:34.238] packet received
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,416,968 ack=0 win=64,240 | SYN
<no payload>

[w1 #2 19:25:34.238] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,098,592 ack=2,986,416,969 win=65,535 | SYN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #3 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,416,969 ack=4,164,098,593 win=64,240 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #4 19:25:34.238] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,416,969 ack=4,164,098,593 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #5 19:25:34.238] packet sent
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,098,593 ack=2,986,417,505 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #6 19:25:34.238] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,417,505 ack=4,164,098,593 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #7 19:25:34.238] packet sent
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,099,129 ack=2,986,418,041 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #8 19:25:34.238] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,041 ack=4,164,098,593 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #9 19:25:34.238] packet sent
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,099,665 ack=2,986,418,577 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #10 19:25:34.238] packet received
IPv4 | 410 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,577 ack=4,164,098,593 win=64,240 | ACK
370-byte UTF-8 payload

[w1 #11 19:25:34.238] packet sent
IPv4 | 410 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,100,201 ack=2,986,418,947 win=65,535 | ACK
370-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #12 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,947 ack=4,164,098,593 win=64,240 | FIN-ACK
<no payload>

[w1 #13 19:25:34.238] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 47418 | seq=4,164,100,571 ack=2,986,418,948 win=65,535 | FIN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #14 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,948 ack=4,164,099,129 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #15 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,948 ack=4,164,099,665 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #16 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,948 ack=4,164,100,201 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #17 19:25:34.238] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,948 ack=4,164,100,571 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #18 19:25:34.239] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 47418 -> 8080 | seq=2,986,418,948 ack=4,164,100,572 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
^C[w1 19:25:35.951] shutdown signal received with no connections to drain, exiting

Packets sent (excluding retransmissions)    : 6
Retransmissions                             : 0
Packets received (excluding errors/ignored) : 12
Errors/ignored                              : 0
Total packets sent/received                 : 18
```

</details>

### Echoing `Cargo.toml` Under Degraded Network Conditions

This example shows the stack recovering from several kinds of impairment. Note that the emulated network conditions are extreme and unrealistic, only used so the impairment is visible in a log this short. Numbers in parentheses refer to the `#` packet counter in the log.

- Packets with invalid IPv4 header checksums or invalid TCP checksums are dropped without a reply (`#3` through `#5`, `#15` through `#17`, and `#19`).
- With no ACK arriving for the SYN-ACK, the SYN-ACK is retransmitted (`#6`). A later ACK from the client is ahead of the expected sequence number and gets a duplicate ACK showing that no data has arrived yet (`#7` and `#8`), but it still completes the handshake, since the first data segment is echoed right after (`#9` and `#10`).
- A duplicate segment is recognized as already received and answered with a plain ACK rather than being echoed a second time (`#11` and `#12`).
- ACK-only segments that arrive ahead of the expected sequence number are still used to acknowledge echoed data, which stops it from being retransmitted any further (`#18` and `#24`).
- An out-of-order FIN-ACK carrying the last 370 bytes gets a duplicate ACK instead of being echoed (`#20` and `#21`). The client never resends it, yet once the missing segment before it arrives, a single 906-byte echo covers both, showing that the out-of-order data was buffered rather than discarded. The server's own FIN rides in the same segment as that final echo (`#26` and `#27`).
- Unacknowledged segments are retransmitted with binary exponential backoff, visible in the timestamps as a wait of 1 second followed by 2 seconds (`#14`, `#22`, and `#23`).

<details>
<summary><i>Commands and log (click to expand)</i></summary>
<br />

Commands (`serve` and `text` in separate terminals):

```sh
just netem --delay 200ms --loss 25% --corrupt 25% --duplicate 25% --reorder 25%
TYPENET_WORKERS=1 TYPENET_LOG_LEVEL=3 just serve
just text --input-file Cargo.toml
```

Server log:

```log
[w1 14:45:15.825] waiting for packets on TUN device tun0 (Ctrl+C to stop)
--------------------------------------------------------------------------------
[w1 #1 14:45:17.063] packet received
IPv4 | 60 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,089,930 ack=0 win=64,240 | SYN
<no payload>

[w1 #2 14:45:17.063] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,368 ack=85,089,931 win=65,535 | SYN-ACK
<no payload>
--------------------------------------------------------------------------------
[w1 #3 14:45:17.063] skipping packet: invalid IPv4 header checksum
[w1 #4 14:45:17.469] skipping packet: invalid IPv4 header checksum
[w1 #5 14:45:17.469] skipping packet: invalid IPv4 header checksum
--------------------------------------------------------------------------------
[w1 #6 14:45:18.067] packet sent (retransmission)
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,368 ack=85,089,931 win=65,535 | SYN-ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #7 14:45:18.478] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,910 ack=219,273,369 win=64,240 | ACK
<no payload>

[w1 #8 14:45:18.478] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,369 ack=85,089,931 win=65,535 | ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #9 14:45:18.699] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,089,931 ack=219,273,369 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #10 14:45:18.699] packet sent
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,369 ack=85,090,467 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #11 14:45:18.699] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,089,931 ack=219,273,369 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #12 14:45:18.699] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,905 ack=85,090,467 win=65,535 | ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #13 14:45:18.904] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,090,467 ack=219,273,369 win=64,240 | ACK
536-byte UTF-8 payload

[w1 #14 14:45:18.904] packet sent
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,905 ack=85,091,003 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
[w1 #15 14:45:18.904] skipping packet: invalid TCP checksum
[w1 #16 14:45:18.904] skipping packet: invalid TCP checksum
[w1 #17 14:45:19.109] skipping packet: invalid TCP checksum
--------------------------------------------------------------------------------
[w1 #18 14:45:19.109] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,910 ack=219,273,905 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
[w1 #19 14:45:19.109] skipping packet: invalid IPv4 header checksum
--------------------------------------------------------------------------------
[w1 #20 14:45:19.314] packet received
IPv4 | 410 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,539 ack=219,273,905 win=63,784 | FIN-ACK
370-byte UTF-8 payload

[w1 #21 14:45:19.314] packet sent
IPv4 | 40 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,274,441 ack=85,091,003 win=65,535 | ACK
<no payload>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #22 14:45:19.909] packet sent (retransmission)
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,905 ack=85,091,003 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #23 14:45:21.915] packet sent (retransmission)
IPv4 | 576 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,273,905 ack=85,091,003 win=65,535 | ACK
536-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #24 14:45:22.117] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,910 ack=219,274,441 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #25 14:45:22.117] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,910 ack=219,274,441 win=63,784 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #26 14:45:26.916] packet received
IPv4 | 576 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,003 ack=219,274,441 win=63,784 | ACK
536-byte UTF-8 payload

[w1 #27 14:45:26.916] packet sent
IPv4 | 946 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,274,441 ack=85,091,910 win=65,535 | FIN-ACK
906-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #28 14:45:27.921] packet sent (retransmission)
IPv4 | 946 bytes total | TCP | 10.0.0.2 -> 10.0.0.1
TCP | 8080 -> 50244 | seq=219,274,441 ack=85,091,910 win=65,535 | FIN-ACK
906-byte UTF-8 payload
--------------------------------------------------------------------------------
--------------------------------------------------------------------------------
[w1 #29 14:45:28.328] packet received
IPv4 | 40 bytes total | TCP | 10.0.0.1 -> 10.0.0.2
TCP | 50244 -> 8080 | seq=85,091,910 ack=219,275,348 win=62,877 | ACK
<no payload>

<no reply>
--------------------------------------------------------------------------------
^C[w1 14:45:31.573] shutdown signal received with no connections to drain, exiting

Packets sent (excluding retransmissions)    : 7
Retransmissions                             : 4
Packets received (excluding errors/ignored) : 11
Errors/ignored                              : 7
Total packets sent/received                 : 29
```

</details>

### Echoing a Binary Blob Under Degraded Network Conditions

This example shows the stack sustaining a larger transfer through the heavily impaired `netem-abuse` preset. The log level is set to 1 due to the large number of packets. The summary shows hundreds of retransmissions and over a hundred errored or ignored packets along the way, but the 1 MiB of random bytes still comes back from the server identical to what the client sent.

<details>
<summary><i>Commands and log (click to expand)</i></summary>
<br />

Commands (`serve` and `blob` in separate terminals):

```sh
just netem-abuse
TYPENET_WORKERS=1 TYPENET_LOG_LEVEL=1 just serve
just blob
```

Server log:

```log
[w1 14:34:15.691] waiting for packets on TUN device tun0 (Ctrl+C to stop)
^C[w1 14:37:08.370] shutdown signal received with no connections to drain, exiting

Packets sent (excluding retransmissions)    : 2560
Retransmissions                             : 824
Packets received (excluding errors/ignored) : 3624
Errors/ignored                              : 108
Total packets sent/received                 : 7116
```

Client output:

```
real    2m46.151s
user    0m0.005s
sys     0m0.017s

1.0M blob echo matched byte for byte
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
