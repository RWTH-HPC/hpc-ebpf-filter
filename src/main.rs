use anyhow::Result;
use clap::Parser;
use libbpf_rs::skel::{OpenSkel, Skel, SkelBuilder};
use libbpf_rs::{MapCore, MapFlags, RingBufferBuilder};
use log::{error, info};
use skel_links_pin_macro::pin_skel_links;
use std::mem::MaybeUninit;
use std::os::fd::BorrowedFd;
use tokio::io::{Interest, unix::AsyncFd};

mod filter {
    include!(concat!(env!("OUT_DIR"), "/filter.skel.rs"));
}
mod bindings;
mod pins;
mod policy;
mod sandbox;

use bindings::*;
use filter::*;
use pins::*;
use policy::Rule;
use sandbox::*;

#[derive(Debug, Parser)]
struct Args {
    /// unpin previous programs and exit
    #[arg(long)]
    unpin: bool,
    /// test whether attaching the eBPF programs succeeds and exit
    #[arg(long)]
    test_attach: bool,
    /// disable a policy rule; repeat this option to disable several rules
    #[arg(long = "disable-rule", value_enum, conflicts_with = "unpin")]
    disable_rules: Vec<Rule>,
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

    // Update before attach so the first decision already uses the selected
    // policy. A zero mask preserves the built-in policy.
    let disabled_mask = args
        .disable_rules
        .iter()
        .fold(0u64, |mask, rule| mask | rule.mask());
    skel.maps.POLICY.update(
        &0u32.to_ne_bytes(),
        &disabled_mask.to_ne_bytes(),
        MapFlags::ANY,
    )?;
    if !args.disable_rules.is_empty() {
        info!("Disabled policy rules: {:?}", args.disable_rules);
    }

    let mut rb_builder = RingBufferBuilder::new();
    rb_builder.add(&skel.maps.EVENTS, handle_event)?;
    let ringbuf = rb_builder.build()?;

    let async_fd = AsyncFd::with_interest(
        unsafe { BorrowedFd::borrow_raw(ringbuf.epoll_fd()) },
        Interest::READABLE,
    )?;

    // Serialize attach/pin with --unpin and other loader instances. A failed
    // attach drops the empty staging directory and leaves old pins untouched.
    let pending = if args.test_attach {
        None
    } else {
        Some(PendingPins::new()?)
    };

    // Attach the new program first so there is no coverage gap.
    skel.attach()?;

    info!("HPC eBPF filter attached");

    if args.test_attach {
        return Ok(());
    }

    // Keep the old pinned generation until every new link has a pin. Modern
    // bpffs can exchange directories atomically; older kernels use a pinned
    // backup through two renames. Either way, failed staging keeps old links.
    let pending = pending.expect("non-test attach has a staging directory");
    let staging_dir = pending.staging_dir();
    pin_skel_links!(FilterLinks, skel.links, staging_dir);
    pending.commit()?;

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
