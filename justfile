####################################################################################################
# Config
####################################################################################################

set dotenv-load

project-name := 'typenet'
user := env('USER')

# Address and port of the server that the client recipes connect to. Any address in the TUN device's
# subnet other than the host's own address reaches the server, and any port works unless the server
# is configured to only listen on specific ones.
server-addr := '10.0.0.2'
server-port := env('TYPENET_TARGET_PORT', '8080')

# NOTE: "TYPENET_TUN_NAME" is also read by the server with a "tun0" fallback
tun-name := env('TYPENET_TUN_NAME', 'tun0')
tun-cidr := env('TYPENET_TUN_CIDR', '10.0.0.1/24')

# Intermediate functional block device that the TUN device's incoming traffic (i.e. packets sent by
# the server) is redirected through, since netem can only impair outgoing traffic
ifb-name := 'ifb-' + tun-name

# Packets each TUN queue can buffer before the kernel drops them (the default of 500 overflows under
# load testing when all connections send their initial burst at once)
tun-txqueuelen := '10000'

logs-dir := justfile_dir() / 'logs'
log-file := logs-dir / project-name + '_' + datetime('%F_%T') + '.log'
pcap-dir := justfile_dir() / 'pcap'
pcap-file := pcap-dir / project-name + '_' + datetime('%F_%T') + '.pcap'
blob-dir := justfile_dir() / 'blob'
blob-file := blob-dir / 'random.bin'
reports-dir := justfile_dir() / 'reports'

everything-flags := '--workspace --all-targets --all-features'
tshark-cmd := 'tshark -n --print' \
    + ' -o ip.check_checksum:true -o tcp.check_checksum:true -o udp.check_checksum:true'

####################################################################################################
# Running the server (including TUN device setup)
####################################################################################################

# Run the server (default recipe)
[continue]
serve *ARGS: tun
    cargo run --release --package typenet-server {{ ARGS }}

# Run the server and save a log file to the `logs` directory
[continue]
serve-save:
    mkdir -p '{{ logs-dir }}'
    just serve "--quiet 2>&1 | tee --ignore-interrupts --append '{{ log-file }}'"
    @echo 'Saved to {{ log-file }}'

# Remove the `logs` directory
log-clean:
    rm -rf '{{ logs-dir }}'

# Create the TUN device if it doesn't already exist
tun:
    @if ! ip addr show {{ tun-name }} >/dev/null 2>&1; then \
        echo 'TUN device {{ tun-name }} not found'; \
        just tun-create; \
    fi

# Internal helper for the `tun` recipe (also used in CI for unconditional creation)
[private]
[confirm(f'Create TUN device {{ tun-name }}? (uses sudo)')]
tun-create:
    sudo ip tuntap add dev {{ tun-name }} mode tun multi_queue user {{ user }}
    sudo ip addr add {{ tun-cidr }} dev {{ tun-name }}
    sudo ip link set {{ tun-name }} txqueuelen {{ tun-txqueuelen }} up
    @echo 'TUN device created: name={{ tun-name }}, CIDR={{ tun-cidr }}, user={{ user }}, \
        txqueuelen={{ tun-txqueuelen }}'

# Remove the TUN device manually instead of waiting for it to be destroyed on reboot (uses sudo)
tun-del:
    sudo ip link del {{ tun-name }}

####################################################################################################
# Connecting as a client (interactive)
####################################################################################################

# Connect to the server using TCP (telnet)
tcp:
    telnet {{ server-addr }} {{ server-port }}

# Connect to the server using TCP (netcat)
tcp-nc:
    nc -Nnv {{ server-addr }} {{ server-port }}

# Connect to the server using UDP
udp:
    -nc -nu {{ server-addr }} {{ server-port }}

# Connect to the server using ICMP
[continue]
icmp:
    ping {{ server-addr }}

####################################################################################################
# File throughput
####################################################################################################

# Time echoing a text file through the server using TCP and diff the reply against the original
[arg('input-file', short='f', long, help='File to send')]
text input-file=justfile():
    time nc -Nnv {{ server-addr }} {{ server-port }} \
        < '{{ input-file }}' > '/tmp/{{ project-name }}-text-out'

    if command -v delta >/dev/null 2>&1; then \
        delta --paging never '{{ input-file }}' '/tmp/{{ project-name }}-text-out'; \
    else \
        diff '{{ input-file }}' '/tmp/{{ project-name }}-text-out'; \
    fi

    @echo 'Echoed data matched input exactly'

# Time echoing a random binary blob through the server using TCP and verify identical output bytes
blob: blob-gen
    time nc -Nnv {{ server-addr }} {{ server-port }} \
        < '{{ blob-file }}' > '/tmp/{{ project-name }}-blob-out'

    cmp '{{ blob-file }}' '/tmp/{{ project-name }}-blob-out'
    @echo "$(wc -c < '{{ blob-file }}' | numfmt --to=iec) blob echo matched byte for byte"

# Generate the random binary blob if it doesn't already exist
[private]
blob-gen size='1M':
    @mkdir -p '{{ blob-dir }}'
    @if [ ! -f '{{ blob-file }}' ]; then \
        head -c {{ size }} /dev/urandom > '{{ blob-file }}'; \
        echo 'Generated {{ size }} blob at {{ blob-file }}'; \
    fi

# Remove the generated binary blob
blob-clean:
    rm -rf '{{ blob-dir }}'

####################################################################################################
# Network emulation
####################################################################################################

# Add emulation of real-world networks to the TUN device (uses sudo)
[
    arg('delay', short, long),
    arg('jitter', short, long),
    arg('loss', short, long),
    arg('corrupt', short, long),
    arg('duplicate', short='u', long),
    arg('reorder', short, long)
]
netem delay='1ms' jitter='0ms' loss='0%' corrupt='0%' duplicate='0%' reorder='0%': tun
    #!/usr/bin/env bash
    set -euo pipefail

    # Every value in `netem_args` applies to each direction independently. For example, the
    # round-trip delay is about double the given delay. Netem's correlation parameters are
    # deliberately omitted because they blend each random draw with the previous one, which
    # drastically reduces the effective rate of any probability far from 50%.

    netem_args=(delay '{{ delay }}' '{{ jitter }}')

    # tc rejects a delay distribution if the jitter is zero
    if [[ ! '{{ jitter }}' =~ ^0+(\.0*)?[a-z]*$ ]]; then
        netem_args+=(distribution paretonormal)
    fi

    netem_args+=(
        loss random '{{ loss }}'
        corrupt '{{ corrupt }}'
        duplicate '{{ duplicate }}'
        reorder '{{ reorder }}'
    )

    # Packets sent to the server leave the host through the TUN device's egress
    sudo tc qdisc replace dev '{{ tun-name }}' root netem "${netem_args[@]}"

    # Packets sent by the server enter the host through the TUN device's ingress, so redirect them
    # to the egress of an IFB device where netem can act on them
    if ! ip link show '{{ ifb-name }}' >/dev/null 2>&1; then
        sudo ip link add '{{ ifb-name }}' type ifb
    fi
    sudo ip link set '{{ ifb-name }}' up
    sudo tc qdisc replace dev '{{ ifb-name }}' root netem "${netem_args[@]}"
    sudo tc qdisc del dev '{{ tun-name }}' ingress 2>/dev/null || true
    sudo tc qdisc add dev '{{ tun-name }}' ingress
    sudo tc filter add dev '{{ tun-name }}' parent ffff: \
        matchall action mirred egress redirect dev '{{ ifb-name }}'

# Apply a small, jittery delay (can still reorder closely spaced packets) but no impairment
netem-jitter: (netem '1ms' '1ms' '0%' '0%' '0%' '0%')
# Apply typical WAN/cross-region conditions
netem-wan: (netem '40ms' '5ms' '0.1%' '0%' '0%' '0.1%')
# Apply poor mobile/Wi-Fi conditions
netem-mobile: (netem '75ms' '20ms' '1%' '0.01%' '0.1%' '0.5%')
# Apply extreme conditions to stress test correctness
netem-abuse: (netem '100ms' '20ms' '10%' '3%' '10%' '10%')

# Show current network emulation and packet counters
netem-show:
    @echo 'Client -> server ({{ tun-name }} egress):'
    -@tc -stats qdisc show dev '{{ tun-name }}' root
    @echo 'Server -> client ({{ ifb-name }} egress):'
    -@tc -stats qdisc show dev '{{ ifb-name }}' root

# Remove emulated network conditions (uses sudo)
netem-clear:
    -sudo tc qdisc del dev '{{ tun-name }}' root
    -sudo tc qdisc del dev '{{ tun-name }}' ingress
    -sudo ip link del '{{ ifb-name }}'

####################################################################################################
# Observation (TShark and PCAP files)
####################################################################################################

# Capture and print TUN device traffic and save to PCAP
[arg('x', short, value='-x', help='Show hex and ASCII')]
[continue]
sniff x='': tun
    mkdir -p '{{ pcap-dir }}'
    {{ tshark-cmd }} -i {{ tun-name }} -w '{{ pcap-file }}' {{ x }}
    @echo 'Saved to {{ pcap-file }}'

# Read a PCAP file with TShark (defaults to the most recent)
[
    arg('pcap', short, long, help='Name of PCAP file to read'),
    arg('x', short, value='-x', help='Show hex and ASCII'),
    arg('V', short, value='-V', help='Show full packet dissection')
]
sniff-inspect pcap=`just most-recent-pcap` x='' V='':
    @if [ -z "{{ pcap }}" ]; then \
        echo 'No PCAP file to inspect' >&2; \
        exit 1; \
    fi

    {{ tshark-cmd }} -r '{{ pcap }}' {{ x }} {{ V }} | "${PAGER:-less}"

# Internal helper for the `sniff-inspect` recipe's default PCAP file path
[private]
most-recent-pcap:
    ls -t {{ pcap-dir / "*.pcap" }} | head -n 1

# Remove the `pcap` directory
sniff-clean:
    rm -rf '{{ pcap-dir }}'

####################################################################################################
# Microbenchmarking and load testing
####################################################################################################

# Run benchmarks (generates HTML in `reports/criterion`)
bench:
    CRITERION_HOME='{{ reports-dir / "criterion" }}' cargo bench {{ everything-flags }}

# Open many concurrent TCP connections to measure throughput and latency (server must be running)
loadgen:
    cargo run --release --package typenet-loadgen

# Load test a background server with default workers and then with one worker
loadgen-cmp: tun
    #!/usr/bin/env bash
    set -euo pipefail

    # Build separately and run the binaries directly so the background process is the server itself
    # instead of cargo
    cargo build --release --package typenet-server --package typenet-loadgen
    bin_dir="${CARGO_TARGET_DIR:-{{ justfile_dir() / 'target' }}}/release"
    server_pid=''

    # Gracefully shut down the background server with SIGINT and wait for it to drain and exit
    stop_server() {
        if [[ -n $server_pid ]]; then
            kill -INT "$server_pid" 2>/dev/null || true
            wait "$server_pid" || true
            server_pid=''
        fi
    }
    trap stop_server EXIT

    # Start the server with the given env vars, wait for it to answer pings, run the load test, then
    # stop the server
    run_load() {
        echo "--- $1 ---"
        shift
        env TYPENET_LOG_LEVEL=0 "$@" "$bin_dir/typenet-server" &
        server_pid=$!

        until ping -c 1 -W 1 {{ server-addr }} >/dev/null 2>&1; do
            if ! kill -0 "$server_pid" 2>/dev/null; then
                echo 'Server exited before becoming ready' >&2
                exit 1
            fi
        done

        "$bin_dir/typenet-loadgen"
        stop_server
    }

    run_load 'Multithreaded (default TYPENET_WORKERS)'
    run_load 'Single threaded (TYPENET_WORKERS=1)' TYPENET_WORKERS=1

####################################################################################################
# Testing and quality
####################################################################################################

# Run tests, lints, format checking, spell checking, and the smoke test to match CI
ci-checks: (test '--quiet') lint fmt-check spell-check smoke

# Run tests, including ignored
test *ARGS: tun
    cargo test {{ everything-flags }} {{ ARGS }} -- --include-ignored

# Generate test coverage report and print summary (includes ignored tests)
cov *ARGS: tun
    cargo llvm-cov {{ everything-flags }} {{ ARGS }} -- --include-ignored

# Generate HTML test coverage report (in `reports/coverage/html`) and open in browser
cov-open: (cov f"--open --output-dir '{{ reports-dir }}/coverage'")

# Lint with Clippy, ast-grep, and Tombi (warnings as errors)
lint:
    CARGO_BUILD_WARNINGS=deny cargo clippy {{ everything-flags }}
    ast-grep test && ast-grep scan --error
    tombi lint --error-on-warnings

# Check formatting with rustfmt and Tombi
fmt-check:
    RUSTUP_TOOLCHAIN=nightly cargo fmt --all --check && echo 'Formatting check passed'
    tombi format --error-on-warnings --check --diff

# Apply formatting changes with rustfmt and Tombi
fmt:
    RUSTUP_TOOLCHAIN=nightly cargo fmt --all
    tombi format --diff

# Check spelling with Codebook
spell-check:
    git ls-files -z | xargs -0 codebook-lsp lint

# Run a background server and check that it replies correctly over ICMP, TCP, and UDP
smoke: tun
    #!/usr/bin/env bash
    set -euo pipefail

    # Build separately and run the binary directly so the background process is the server itself
    # instead of cargo. Use a debug build for faster compile times since performance doesn't matter
    # for this smoke test.
    cargo build --package typenet-server
    bin_dir="${CARGO_TARGET_DIR:-{{ justfile_dir() / 'target' }}}/debug"

    TYPENET_LOG_LEVEL=1 "$bin_dir/typenet-server" &
    server_pid=$!

    # Gracefully shut down the background server with SIGINT and wait for it to drain and exit,
    # propagating a nonzero exit status so a failed shutdown also fails the smoke test
    stop_server() {
        if [[ -n $server_pid ]]; then
            kill -INT "$server_pid" 2>/dev/null || true
            local status=0
            wait "$server_pid" || status=$?
            server_pid=''
            return "$status"
        fi
    }
    trap stop_server EXIT

    until ping -c 1 -W 1 {{ server-addr }} >/dev/null 2>&1; do
        if ! kill -0 "$server_pid" 2>/dev/null; then
            echo 'Server exited before becoming ready' >&2
            exit 1
        fi
    done

    ping -c 3 -W 1 {{ server-addr }}
    echo 'ICMP: received echo replies'

    msg='{{ project-name }} smoke test'

    # Fail if the echoed reply $2 doesn't match the message sent for protocol $1
    check_reply() {
        if [[ $2 != $msg ]]; then
            echo "$1: expected reply \"$msg\", got \"$2\"" >&2
            exit 1
        fi
        echo "$1: reply matched"
    }

    check_reply TCP "$(printf '%s' "$msg" | nc -Nnw 5 {{ server-addr }} {{ server-port }})"
    check_reply UDP "$(printf '%s' "$msg" | nc -unw 2 {{ server-addr }} {{ server-port }})"

    stop_server
    echo 'Smoke test passed'

####################################################################################################
# General development cleanup
####################################################################################################

# Remove the `reports` directory
reports-clean:
    rm -rf '{{ reports-dir }}'

# Remove all artifacts generated by other recipes, optionally including the Cargo target directory
[arg('cargo', short, long, value='cargo clean', help='Also clean the Cargo target directory')]
clean cargo='': log-clean sniff-clean blob-clean reports-clean
    {{ cargo }}
