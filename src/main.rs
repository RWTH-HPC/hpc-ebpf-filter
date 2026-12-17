use anyhow::Result;
use clap::Parser;
use libbpf_rs::RingBufferBuilder;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use log::{error, info};
use skel_links_pin_macro::pin_skel_links;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use std::path::Path;
use tokio::io::{Interest, unix::AsyncFd};

mod filter {
    include!(concat!(env!("OUT_DIR"), "/filter.skel.rs"));
}
mod bindings;
mod sandbox;

use bindings::*;
use filter::*;
use sandbox::*;

const PIN_DIR: &str = "/sys/fs/bpf/hpc-ebpf-filter";

#[derive(Debug, Parser)]
struct Args {
    /// unpin previous programs and exit
    #[arg(long)]
    unpin: bool,
    /// test whether attaching the eBPF programs succeeds and exit
    #[arg(long)]
    test_attach: bool,
}

fn handle_event(data: &[u8]) -> i32 {
    if data.len() < std::mem::size_of::<Event>() {
        return 0;
    }
    // Safety: BPF ringbuf data is aligned to 8 bytes
    // Event requires 4-byte alignment.
    // The length check above guarantees sufficient size.
    let event = unsafe { &*(data.as_ptr() as *const Event) };
    info!("operation denied: {}", event);
    0
}

fn unpin() -> Result<()> {
    let pin_dir = Path::new(PIN_DIR);
    if pin_dir.exists() {
        std::fs::remove_dir_all(pin_dir)?;
        info!("eBPF program unpinned from {}", PIN_DIR);
    } else {
        info!("No pinned eBPF program found at {}", PIN_DIR);
    }
    Ok(())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let env = env_logger::Env::default().filter_or("RUST_LOG", "info");
    env_logger::init_from_env(env);

    let args = Args::parse();

    if args.unpin {
        return unpin();
    }

    let builder = FilterSkelBuilder::default();

    let mut open_object = MaybeUninit::uninit();
    let open_skel = builder.open(&mut open_object)?;
    let mut skel = open_skel.load()?;

    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&skel.maps.EVENTS, handle_event)?;
    let ringbuf = rb_builder.build()?;

    // libbpf owns this epoll fd for the lifetime of the ring buffer. Clone it
    // now so Tokio owns an independent fd that cannot be closed by libbpf.
    let ringbuf_fd = ringbuf.epoll_fd();
    anyhow::ensure!(ringbuf_fd >= 0, "ring buffer has no epoll fd");
    // SAFETY: ringbuf is alive, owns ringbuf_fd, and is not modified while
    // this borrow is cloned into an independently owned descriptor.
    let epoll_fd = unsafe { BorrowedFd::borrow_raw(ringbuf_fd) }.try_clone_to_owned()?;
    // SAFETY: OwnedFd stays open and refers to the same epoll file description
    // until AsyncFd drops it; no code replaces its underlying descriptor.
    let async_fd = unsafe { AsyncFd::register_with_interest(epoll_fd, Interest::READABLE)? };

    // Attach the new program first so there is no coverage gap.
    skel.attach()?;

    info!("HPC eBPF filter attached");

    if args.test_attach {
        return Ok(());
    }

    // Now that the new program is active, atomically replace any existing pin.
    let pin_dir = Path::new(PIN_DIR);
    if pin_dir.exists() {
        for entry in std::fs::read_dir(pin_dir)? {
            let entry = entry?;
            if entry.file_type()?.is_file() {
                std::fs::remove_file(entry.path())?;
                info!(
                    "Removed previously pinned eBPF program at {}",
                    entry.path().display()
                );
            }
        }
    } else {
        std::fs::create_dir(pin_dir)?;
    }

    pin_skel_links!(FilterLinks, skel.links, pin_dir);

    let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;

    if let Err(e) = init_sandbox() {
        error!("Failed to initialize sandbox: {}", e);
    }

    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {
                break;
            }
            _ = sigterm.recv() => {
                break;
            }
            _ = async_fd.async_io(tokio::io::Interest::READABLE, |_| {
                let consumed = ringbuf.consume_raw();
                match consumed {
                    n if n > 0 => Ok(n),
                    0 => Err(std::io::ErrorKind::WouldBlock.into()),
                    n => Err(std::io::Error::from_raw_os_error(-n)),
                }
            }) => {},
        }
    }

    info!(
        "Userspace exiting, eBPF programs remain pinned at {}",
        PIN_DIR
    );
    Ok(())
}
