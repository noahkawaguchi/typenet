use {
    std::{iter, num::NonZeroUsize, thread},
    typenet_server::{
        config::Config,
        logger, server,
        sys::{ShutdownSignal, poll, time::LocalClock, tun},
    },
    typenet_utils::error::{TraceableResult, thread_panic_msg},
};

/// Runs an echo server that uses a TUN device to read and write IPv4 packets: TCP, UDP, and ICMP.
///
/// Spawns one worker thread per `Config::worker_count`, each attached to its own queue of the same
/// multi-queue TUN device and managing a disjoint set of TCP connections. (Since UDP and ICMP are
/// stateless, they can be handled independently by any thread.)
fn main() -> TraceableResult {
    let shutdown = ShutdownSignal::install()?;
    let config = Config::load()?;

    let mut tuns = iter::repeat_with(|| tun::attach(&config.tun_name))
        .take(config.worker_count.get())
        .collect::<TraceableResult<Vec<_>>>()?;

    let graceful_eventfd = shutdown.borrow_graceful_eventfd();
    let forced_eventfd = shutdown.borrow_forced_eventfd();

    // Share one clock across all worker threads so their logged timestamps use the same UTC offset
    let clock = LocalClock::new()?;

    let result = thread::scope(|scope| {
        let handles = tuns
            .iter_mut()
            .zip(NonZeroUsize::MIN..)
            .map(|(tun, worker_id)| {
                // Create references outside the `spawn` closure because it needs to be marked
                // `move` for `worker_id`
                let config_ref = &config;
                let shutdown_ref = &shutdown;

                scope.spawn(move || {
                    server::run(
                        tun,
                        |fd, timeout, draining| {
                            poll::readable(
                                fd,
                                // A draining thread has already reacted to the graceful eventfd,
                                // so it watches the forced eventfd instead
                                if draining { forced_eventfd } else { graceful_eventfd },
                                timeout,
                            )
                        },
                        || shutdown_ref.load_stage(),
                        config_ref,
                        clock,
                        worker_id,
                    )
                })
            })
            .collect::<Vec<_>>();

        // Each worker thread above inherited the still-unblocked mask from this thread at spawn
        // time, so they can keep reacting to `SIGINT`. Blocking it here stops `SIGINT` from being
        // delivered to this thread instead of a worker (particularly used for repeated Ctrl+C
        // during graceful shutdown).
        ShutdownSignal::block_sigint_on_this_thread()?;

        handles
            .into_iter()
            .try_for_each(|handle| handle.join().map_err(thread_panic_msg)?)
    });

    // Even on failure, print any stats that were successfully recorded
    logger::report_totals(&config);

    result
}
