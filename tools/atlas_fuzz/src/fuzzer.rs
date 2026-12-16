use core::time::Duration;
use std::{ops::Range, path::PathBuf, process};

use clap::Parser;
use libafl::{
    corpus::{Corpus, InMemoryOnDiskCorpus, OnDiskCorpus},
    events::SimpleRestartingEventManager,
    executors::ExitKind,
    feedback_or,
    feedbacks::{CrashFeedback, MaxMapFeedback, TimeFeedback},
    fuzzer::{Fuzzer, StdFuzzer},
    inputs::{BytesInput, HasTargetBytes},
    monitors::SimpleMonitor,
    mutators::{havoc_mutations, HavocScheduledMutator},
    observers::{CanTrack, HitcountsMapObserver, TimeObserver, VariableMapObserver},
    schedulers::QueueScheduler,
    stages::StdMutationalStage,
    state::{HasCorpus, StdState},
    Error,
};
use libafl_bolts::{
    ownedref::OwnedMutSlice, rands::StdRand,
    shmem::{ShMemProvider, StdShMemProvider},
    tuples::tuple_list,
};
use libafl_qemu::{
    elf::EasyElf,
    modules::{
        edges::{EdgeCoverageFullVariant, StdEdgeCoverageModule},
        utils::filters::{HasAddressFilter, NopPageFilter, StdAddressFilter},
        EdgeCoverageModule, SnapshotModule,
    }, ArchExtras, Emulator, GuestAddr,
    GuestReg, MmapPerms, QemuExecutor, QemuExitError, QemuExitReason, Regs, TargetSignalHandling,
};
use libafl_targets::{edges_map_mut_ptr, EDGES_MAP_ALLOCATED_SIZE, MAX_EDGES_FOUND};
use tuple_list_ex::MatchFirstType;

const MAX_INPUT_SIZE: usize = 1 << 20;

#[derive(Parser, Debug)]
#[command(
    name = "atlas-fuzz",
    about = "LibAFL QEMU usermode driver for Atlas++ harnesses"
)]
struct Opts {
    /// Seed corpus directory.
    #[arg(short = 'i', long)]
    input: PathBuf,
    /// Output directory (queue/ and crashes/).
    #[arg(short = 'o', long)]
    output: PathBuf,
    /// Per-execution timeout in milliseconds.
    #[arg(short = 't', long, default_value_t = 5000)]
    timeout_ms: u64,
    /// RNG seed (0 = derive from wall clock, useful when a supervisor restarts the client).
    #[arg(long, default_value_t = 0)]
    rng_seed: u64,
    /// Target library path suffix whose code should be instrumented (repeatable).
    /// When empty, the whole address space is instrumented.
    #[arg(long = "inst-lib")]
    inst_libs: Vec<String>,
    /// Target binary and its arguments, after `--`.
    #[arg(last = true, required = true)]
    target: Vec<String>,
}

pub fn main() {
    std::panic::set_hook(Box::new(|info| {
        use std::io::Write;
        if let Ok(mut f) = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open("/tmp/atlas_panic.log")
        {
            let _ = writeln!(f, "{info}");
        }
    }));
    let opts = Opts::parse();
    if let Err(err) = fuzz(opts) {
        eprintln!("atlas-fuzz failed: {err}");
        process::exit(1);
    }
}

fn coverage_ranges(qemu: &libafl_qemu::Qemu, libs: &[String]) -> Vec<Range<GuestAddr>> {
    let mut ranges = Vec::new();
    for mapping in qemu.mappings() {
        let Some(path) = mapping.path() else {
            continue;
        };
        if !libs.iter().any(|lib| path.ends_with(lib)) {
            continue;
        }
        if !matches!(
            mapping.flags(),
            MmapPerms::Execute
                | MmapPerms::ReadExecute
                | MmapPerms::WriteExecute
                | MmapPerms::ReadWriteExecute
        ) {
            continue;
        }
        ranges.push(mapping.start() as GuestAddr..mapping.end() as GuestAddr);
    }
    ranges
}

fn fuzz(opts: Opts) -> Result<(), Error> {
    let queue_dir = opts.output.join("queue");
    let crashes_dir = opts.output.join("crashes");
    std::fs::create_dir_all(&queue_dir)?;
    std::fs::create_dir_all(&crashes_dir)?;

    let mut edges_observer = unsafe {
        HitcountsMapObserver::new(VariableMapObserver::from_mut_slice(
            "edges",
            OwnedMutSlice::from_raw_parts_mut(edges_map_mut_ptr(), EDGES_MAP_ALLOCATED_SIZE),
            &raw mut MAX_EDGES_FOUND,
        ))
        .track_indices()
    };

    let module = StdEdgeCoverageModule::builder()
        .map_observer(edges_observer.as_mut())
        .build()?;

    let mut qemu_args = opts.target.clone();
    qemu_args.insert(0, "atlas-fuzz".to_string());

    let mut emulator = Emulator::empty()
        .qemu_parameters(qemu_args)
        .modules(tuple_list!(SnapshotModule::new(), module))
        .build()?;

    // Route guest crashes back to this process instead of letting the guest libc abort the fuzzer.
    emulator.set_target_crash_handling(&TargetSignalHandling::ReturnToHarness);

    let qemu = emulator.qemu();
    let target_path = qemu.binary_path().to_string();
    println!("[atlas-fuzz] target: {target_path}");

    let mut elf_buffer = Vec::new();
    let elf = EasyElf::from_file(qemu.binary_path(), &mut elf_buffer)?;
    let entry = elf
        .resolve_symbol("atlas_run_input", qemu.load_addr())
        .ok_or_else(|| Error::empty_optional("symbol atlas_run_input not found"))?;
    println!("[atlas-fuzz] atlas_run_input @ {entry:#x}");

    // Run the harness initialisation once, stopping at the first entry into the fuzzed function.
    qemu.set_breakpoint(entry);
    unsafe {
        match qemu.run() {
            Ok(QemuExitReason::Breakpoint(_)) => {}
            other => panic!("unexpected QEMU exit during init: {other:?}"),
        }
    }

    let stack_ptr: GuestReg = qemu.read_reg(Regs::Sp).unwrap();
    let ret_addr: GuestAddr = qemu.read_return_address().unwrap();
    println!("[atlas-fuzz] sp = {stack_ptr:#x}, ret = {ret_addr:#x}");

    qemu.remove_breakpoint(entry);
    qemu.set_breakpoint(ret_addr);

    if !opts.inst_libs.is_empty() {
        let ranges = coverage_ranges(&qemu, &opts.inst_libs);
        if ranges.is_empty() {
            panic!(
                "no loaded mapping matched --inst-lib {:?}",
                opts.inst_libs
            );
        }
        for r in &ranges {
            println!("[atlas-fuzz] instrumenting {:#x}..{:#x}", r.start, r.end);
        }
        let filter = StdAddressFilter::allow_list(ranges);
        emulator
            .modules_mut()
            .modules_mut()
            .match_first_type_mut::<EdgeCoverageModule<
                StdAddressFilter,
                NopPageFilter,
                EdgeCoverageFullVariant,
                false,
                0,
            >>()
            .expect("edge coverage module not found")
            .update_address_filter(qemu, filter);
        // Drop the coverage collected while the runtime/JVM was initialising.
        unsafe {
            std::ptr::write_bytes(edges_map_mut_ptr(), 0, EDGES_MAP_ALLOCATED_SIZE);
            MAX_EDGES_FOUND = 0;
        }
    }

    // Mock harnesses abort inside the guest when the target crashes (bionic debuggerd);
    // force default signal handling so QEMU reports it as a crash instead.
    if std::env::var("ATLAS_FORCE_DFL").ok().as_deref() == Some("1") {
        qemu.force_dfl();
    }

    let input_addr = qemu.map_private(0, MAX_INPUT_SIZE, MmapPerms::ReadWrite)?;
    println!("[atlas-fuzz] input buffer @ {input_addr:#x}");

    let mut harness =
        |_emulator: &mut Emulator<_, _, _, _, _, _, _>, _state: &mut _, input: &BytesInput| {
            let target = input.target_bytes();
            let buf = target.as_ref();
            let len = buf.len().min(MAX_INPUT_SIZE);

            unsafe {
                qemu.write_mem_unchecked(input_addr, &buf[..len]);

                qemu.write_reg(Regs::Pc, entry as GuestReg).unwrap();
                qemu.write_reg(Regs::Sp, stack_ptr).unwrap();
                qemu.write_reg(Regs::X0, input_addr as GuestReg).unwrap();
                qemu.write_reg(Regs::X1, len as GuestReg).unwrap();
                qemu.write_reg(Regs::X30, ret_addr as GuestReg).unwrap();

                match qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_)) => ExitKind::Ok,
                    Ok(QemuExitReason::Crash) => ExitKind::Crash,
                    Ok(QemuExitReason::Timeout) => ExitKind::Timeout,
                    Err(QemuExitError::UnexpectedExit) => ExitKind::Crash,
                    other => {
                        eprintln!("[atlas-fuzz] qemu exit: {other:?}");
                        ExitKind::Ok
                    }
                }
            }
        };

    let time_observer = TimeObserver::new("time");

    let mut feedback = feedback_or!(
        MaxMapFeedback::new(&edges_observer),
        TimeFeedback::new(&time_observer)
    );
    let mut objective = CrashFeedback::new();

    let monitor = SimpleMonitor::new(|s| println!("{s}"));
    let mut shmem_provider = StdShMemProvider::new()?;
    let (state, mut mgr) =
        match SimpleRestartingEventManager::launch(monitor, &mut shmem_provider, true) {
            Ok(res) => res,
            Err(Error::ShuttingDown) => return Ok(()),
            Err(err) => return Err(err),
        };

    let rng_seed = if opts.rng_seed == 0 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0x5eed)
    } else {
        opts.rng_seed
    };

    let mut state = match state {
        Some(state) => state,
        None => StdState::new(
            StdRand::with_seed(rng_seed),
            InMemoryOnDiskCorpus::new(queue_dir)?,
            OnDiskCorpus::new(crashes_dir)?,
            &mut feedback,
            &mut objective,
        )?,
    };

    let scheduler = QueueScheduler::new();
    let mut fuzzer = StdFuzzer::new(scheduler, feedback, objective);

    let mut executor = QemuExecutor::new(
        emulator,
        &mut harness,
        tuple_list!(edges_observer, time_observer),
        &mut fuzzer,
        &mut state,
        &mut mgr,
        Duration::from_millis(opts.timeout_ms),
    )?;

    let mut stages = tuple_list!(StdMutationalStage::new(HavocScheduledMutator::new(
        havoc_mutations()
    )));

    if state.must_load_initial_inputs() {
        state.load_initial_inputs(
            &mut fuzzer,
            &mut executor,
            &mut mgr,
            std::slice::from_ref(&opts.input),
        )?;
        println!(
            "[atlas-fuzz] imported {} seed(s)",
            state.corpus().count()
        );
    }

    fuzzer.fuzz_loop(&mut stages, &mut executor, &mut state, &mut mgr)?;

    Ok(())
}
