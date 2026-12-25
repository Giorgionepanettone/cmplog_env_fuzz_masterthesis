extern crate capstone;
use capstone::prelude::*;
use crate::{hooks_harness, instance::Instance};

use std::sync::{LazyLock, RwLock};
use std::{cell::RefCell};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use std::sync::OnceLock;
use crate::stream;
use libafl::{
    executors::ExitKind,
    inputs::{BytesInput, HasTargetBytes},
    Error,
};
use libafl_bolts::{AsSlice, os::{exit, unix_signals::Signal}};
use libafl_qemu::{
    ArchExtras, BlockHookId, GuestAddr, GuestReg, MmapPerms, Qemu, QemuExitReason, QemuShutdownCause, Regs, elf::EasyElf
};
use std::process;
use capstone::{Capstone, InsnDetail, arch::BuildsCapstone};
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicPtr, AtomicU64, Ordering};

pub struct Harness {
    qemu: Qemu,
    input_addr: GuestAddr,
    pub pc: GuestAddr,
    pub stack_ptr: GuestAddr,
    ret_addr: GuestAddr,
}

static SEARCH_LIMIT_IN_SECONDS: f32 = 15.0;
static SEARCH_START_TIME: RwLock<Option<Instant>> = RwLock::new(None);

pub static MAIN: AtomicU64 = AtomicU64::new(0);
static ARGC: AtomicU64 = AtomicU64::new(0);
static ARGUMENTS: LazyLock<RwLock<Vec<String>>> = LazyLock::new(|| RwLock::new(Vec::new()));

thread_local! {
    static BLOCK_HOOKS_ID: RefCell<Vec<BlockHookId>> = RefCell::new(Vec::new()); 
    static INSTRUCTION_HOOKS_ADDR: RefCell<Vec<u64>> = RefCell::new(Vec::new()); 
}

pub const MAX_INPUT_SIZE: usize = 1_048_576; // 1MB

fn reset_state(){
    MAIN.store(0, Ordering::Relaxed);
    ARGC.store(0, Ordering::Relaxed);
    ARGUMENTS.write().unwrap().clear();

    SEARCH_START_TIME.write().unwrap().take();
}

pub fn stop_execution(qemu: Qemu){
    if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint(); 
        } 
        /*unsafe {
            libafl_qemu_sys::libafl_sync_exit_cpu();
        }*/
}

fn remove_hooks(qemu: Qemu){
    BLOCK_HOOKS_ID.with(|block_hooks_id_vector| { 
        let ids = block_hooks_id_vector.borrow();
        for id in ids.iter() {
            let _ = qemu.remove_hook(id, false);
        }
        drop(ids);
        block_hooks_id_vector.borrow_mut().clear();
    });

    INSTRUCTION_HOOKS_ADDR.with(|instruction_hooks_addr_vector| { 
        let addrs = instruction_hooks_addr_vector.borrow();
        for addr in addrs.iter() {
            let _= qemu.hooks().remove_instruction_hooks_at(*addr, false);
        }
        drop(addrs);
        instruction_hooks_addr_vector.borrow_mut().clear();
    });
}

fn read_string_from_memory(qemu: Qemu, address: GuestAddr) -> Option<String>{
    let mut string: Vec<u8> = Vec::new();
    let mut index = 0;
    loop {
        let byte: u8 = unsafe{
            //let byte: Result<u8, libafl_qemu::QemuRWError> = qemu.read_mem_val(address+index);
            let Ok(byte) = qemu.read_mem_val(address+index) else{
                return None
            };
            byte
        };
        index += 1;
        match byte{
            0 => break,
            c => string.push(c)
        }
    }
    match String::from_utf8(string){
        Ok(string) => Some(string),
        Err(e) => None,
    }
}

fn is_executable(qemu: Qemu, addr: GuestAddr) -> bool {
    qemu.mappings().any(|m| {
        (m.start() as GuestAddr <= addr) &&
        (m.end() as GuestAddr > addr) &&
        m.flags().executable()
    })
}

fn do_arguments_match(qemu: Qemu, argv: GuestAddr) -> bool {
    for i in 0..ARGC.load(Ordering::Relaxed){
            
            let pointer_to_string: u64 = unsafe{
                match qemu.read_mem_val(argv+i*8){
                    Ok(p) => p,
                    Err(e) => return false,
                }
            };

            let Some(possible_argument) = read_string_from_memory(qemu, pointer_to_string) else{
                return false;
            };

            if possible_argument != *ARGUMENTS.read().expect("harness.rs: arguments rwlock poisoned").get(i as usize).unwrap(){
                return false;
            }
    }
    true
}

extern "C" fn is_this_call_main(_: u64, current_ip: GuestAddr) {

    let qemu = Qemu::get().unwrap();
    let potential_main = qemu.read_reg(Regs::Rdi).unwrap();
    let potential_argc = qemu.read_reg(Regs::Rsi).unwrap();
    let potential_argv = qemu.read_reg(Regs::Rdx).unwrap();

    if potential_argc == ARGC.load(Ordering::Relaxed) &&
    is_executable(qemu, potential_main as GuestAddr) &&
    do_arguments_match(qemu, potential_argv){
        let main: u64 = potential_main;

        #[cfg(debug_assertions)]
        eprintln!("found main!! Main: {:#x}", main);

        MAIN.store(main, Ordering::Relaxed);
        remove_hooks(qemu);
        qemu.write_reg(Regs::Pc, current_ip).unwrap();
        stop_execution(qemu);
    } else{
        let _ = qemu.hooks().remove_instruction_hooks_at(current_ip, false);
    }
}

fn get_time_elapsed() -> f32{
    let mut lock = SEARCH_START_TIME.write().unwrap();
    let start_time = lock.get_or_insert(Instant::now());
    
    start_time.elapsed().as_secs_f32()
}

unsafe extern "C" fn block_function(_: u64, block_start_addr: GuestAddr) -> u64{

    let qemu = Qemu::get().unwrap();

    let cap = Capstone::new()
        .x86()
        .mode(arch::x86::ArchMode::Mode64)
        .syntax(arch::x86::ArchSyntax::Att)
        .detail(true)
        .build()
        .expect("Failed to create Capstone object");
    //let cap = Capstone::new().x86().mode(Arch::x86::ArchMode::Mode64).build().unwrap();//  .detail(true).build().unwrap();

    //let start= qemu.g2h(block_start_addr) as u64;


    let mut iaddr = block_start_addr;
    let mut code = unsafe { std::slice::from_raw_parts(qemu.g2h(block_start_addr), 512) };

    'disassemble: while let Ok(instruction) = cap.disasm_count(code, iaddr as u64, 1){
        if instruction.is_empty(){
            break;
        }

        let instruction = instruction.first().unwrap();
        let instruction_detail = cap.insn_detail(instruction).unwrap();
        for detail in instruction_detail.groups(){
            match u32::from(detail.0){
                capstone::InsnGroupType::CS_GRP_CALL =>{
                    qemu.hooks().add_instruction_hooks(0 ,iaddr as GuestAddr, is_this_call_main ,false);
                    INSTRUCTION_HOOKS_ADDR.with(|instruction_hooks_addr_vector| instruction_hooks_addr_vector.borrow_mut().push(iaddr as u64)); 
                }
                capstone::InsnGroupType::CS_GRP_RET
                | capstone::InsnGroupType::CS_GRP_INVALID
                | capstone::InsnGroupType::CS_GRP_JUMP
                | capstone::InsnGroupType::CS_GRP_IRET
                | capstone::InsnGroupType::CS_GRP_PRIVILEGE => {
                    break 'disassemble;
                }
                _ => {}
            }
        }

        iaddr += instruction.bytes().len() as GuestAddr;
        code = unsafe { std::slice::from_raw_parts(qemu.g2h(iaddr), 512) };

    }
    return 0;
}

unsafe extern "C" fn block_timeout_function(_: u64, __: u64) {
    if get_time_elapsed() > SEARCH_LIMIT_IN_SECONDS {
        println!("Search limit ({} seconds) reached", SEARCH_LIMIT_IN_SECONDS);
        MAIN.store(1, Ordering::Relaxed);

        let qemu = Qemu::get().unwrap();
        stop_execution(qemu);
    }
}

impl Harness {
    pub fn find_main_from_start(qemu: Qemu, entry_point: GuestAddr) -> Option<GuestAddr> {
        reset_state();

        eprintln!("finding main from entry point: {:#x}", entry_point);
        //qemu.entry_break(entry_point);

        let initial_rsp: GuestReg = qemu.read_reg(Regs::Sp)
        .map_err(|e| Error::unknown(format!("Failed to read rsp: {e:?}"))).ok()?;
        let argc: u64 = unsafe{
            qemu.read_mem_val(initial_rsp).unwrap()
        };
        ARGC.store(argc, Ordering::Relaxed);

        for i in 0..argc{

            let pointer_to_argument: GuestAddr = unsafe{
                qemu.read_mem_val(initial_rsp + 8*(i+1) as GuestAddr).unwrap()
            };

            let mut string: Vec<u8> = Vec::new();
            let mut index = 0;
            loop {
                let byte: u8 = unsafe{
                    qemu.read_mem_val(pointer_to_argument+index).unwrap()
                };
                index += 1;
                match byte{
                    0 => break,
                    c => string.push(c)
                }
            }
            let string = String::from_utf8(string).unwrap();
            
            ARGUMENTS.write().expect("harness.rs: arguments rwlock poisoned").push(string);
            #[cfg(debug_assertions)]
            println!("argument #{}: {}", i, ARGUMENTS.read().expect("harness.rs: arguments rwlock poisoned").get(i as usize).unwrap());
        }

        let block_hook_id = qemu.hooks().add_block_hooks(initial_rsp, Some(block_function), None, Some(block_timeout_function));
        BLOCK_HOOKS_ID.with(|block_hooks_id_vector| block_hooks_id_vector.borrow_mut().push(block_hook_id)); 
            
        hooks_harness::SEARCHING.store(true, Ordering::Relaxed);

        while MAIN.load(Ordering::Relaxed) == 0{
            unsafe{
                match qemu.run() {
                    Ok(exit_reason) =>{
                        match exit_reason {
                            QemuExitReason::Breakpoint(addr) =>{
                                match MAIN.load(Ordering::Relaxed) {
                                    0 => {
                                        #[cfg(debug_assertions)]
                                        eprintln!("QemuExitReason::Breakpoint when main == 0");
                                        continue;
                                    },
                                    _ => {
                                        #[cfg(debug_assertions)]
                                        eprintln!("QemuExitReason::Breakpoint when main != 0");
                                        break;
                                    }
                                }
   
                            }   
                            
                            QemuExitReason::Crash =>{
                                eprintln!("QemuExitReason::Crash");
                                break;
                            }
                            QemuExitReason::SyncExit =>{
                                eprintln!("QemuExitReason::SyncExit");
                                break;
                            }
                            QemuExitReason::End(shutdown_cause) =>{
                                eprintln!("QemuExitReason::End");
                                break;
                            }
                            QemuExitReason::Timeout =>{
                                eprintln!("QemuExitReason::Timeout");
                                break;
                            }
                        }
                    }
                    Err(error_reason) =>{
                        eprintln!("find_main_from_start: qemu.run() run into error: {:?}", error_reason);
                        break;
                    }
                }
            }
        }

        remove_hooks(qemu);
        

        match MAIN.load(Ordering::Relaxed){
            0 | 1 => None,
            addr => {
                Some(addr as GuestAddr)
            },
        }


        /*let binary_path = qemu.binary_path();
        let file_bytes = std::fs::read(binary_path).ok()?;
        
        let e_type = u16::from_le_bytes(file_bytes.get(16..18)?.try_into().ok()?);
        let vaddr = entry_point - qemu.load_addr();
        let file_offset = if e_type == 2 {
            vaddr.saturating_sub(0x400000) as usize
        } else {
            vaddr as usize
        };
        
        let buf = file_bytes.get(file_offset..file_offset + 64)?;
    
        for i in 0..buf.len().saturating_sub(6) {
            if buf[i] == 0x48 && buf[i+1] == 0xc7 && buf[i+2] == 0xc7 {
                let imm = u32::from_le_bytes(buf[i+3..i+7].try_into().ok()?);
                // eprintln!("found main at {:#x}", imm);
                return Some(imm as GuestAddr);
            }
        }
        None*/
    }
    /// Change environment
    #[inline]
    pub fn edit_env(_env: &mut Vec<(String, String)>) {}

    /// Change arguments
    #[inline]
    pub fn edit_args(_args: &mut Vec<String>) {}

    /// Helper function to find the function we want to fuzz.
    fn start_pc(qemu: Qemu) -> Result<GuestAddr, Error> {

        return match hooks_harness::HARNESS_ENTRY.load(Ordering::Relaxed) {
            0 => Err(Error::unknown("harness.rs: start_pc\nHARNESS_ENTRY is 0".to_string())),
            addr => Ok(addr as GuestAddr),
        };
        
        return Ok(hooks_harness::HARNESS_ENTRY.load(Ordering::Relaxed));

        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(qemu.binary_path(), &mut elf_buffer)?;
        let is_static = elf.get_section(".interp", qemu.load_addr()).is_none();

        if let Some(start_pc) = elf.resolve_symbol("main", qemu.load_addr()){
                    return  Ok(start_pc);
                }
        eprintln!("no main found in symbols");
        


        let entry_point = elf.entry_point(qemu.load_addr()).expect("no entry point");
        if let Some(main_addr) = Self::find_main_from_start(qemu, entry_point) {
            // eprintln!("found main dynamically: {:#x}", main_addr);
            return Ok(main_addr);
        }
        if let Some(range) = elf.get_section(".text", qemu.load_addr()) {
            // eprintln!("falling back to .text start: {:#x}", range.start);
            return Ok(range.start);
        }
        Ok(entry_point)
    }

    /// Initialize the emulator, run to the entrypoint (or jump there) and return the [`Harness`] struct
    pub fn init(qemu: Qemu) -> Result<Harness, Error> {
        let start_pc = Self::start_pc(qemu)?;
        log::info!("start_pc @ {start_pc:#x}");
       
        qemu.entry_break(start_pc);
        
        let mut elf_buffer = Vec::new();
        let elf = EasyElf::from_file(qemu.binary_path(), &mut elf_buffer)?;
        let elf_entry = elf.entry_point(qemu.load_addr()).expect("no entry point");
        

        //hooks_harness::HARNESS_ENTRY.store(start_pc as u64, Ordering::Relaxed);

        //if let Some(real_main) = Self::find_main_from_start(qemu, elf_entry) {
        //    hooks_harness::HARNESS_ENTRY.store(real_main as u64, Ordering::Relaxed);
        //}

        let ret_addr: GuestAddr = qemu
            .map_private(0, 4096, MmapPerms::ReadWrite)
            .map_err(|e| Error::unknown(format!("Failed to map fake ret: {e:}")))?;
            // .read_return_address()
            // .map_err(|e| Error::unknown(format!("Failed to read return address: {e:?}")))?;
        log::info!("ret_addr is {ret_addr:#x}");
        hooks_harness::HARNESS_FAKE_RET.store(ret_addr as u64, Ordering::Relaxed);
        
        qemu.set_breakpoint(ret_addr);
        
        let input_addr = qemu
            .map_private(0, MAX_INPUT_SIZE, MmapPerms::ReadWrite)
            .map_err(|e| Error::unknown(format!("Failed to map input buffer: {e:}")))?;
        
        let pc: GuestReg = qemu
            .read_reg(Regs::Pc)
            .map_err(|e| Error::unknown(format!("Failed to read PC: {e:?}")))?;

        let stack_ptr: GuestAddr = qemu
            .read_reg(Regs::Sp)
            .map_err(|e| Error::unknown(format!("Failed to read stack pointer: {e:?}")))?;

        let ret_addr: GuestAddr = qemu
            .read_return_address()
            .map_err(|e| Error::unknown(format!("Failed to read return address: {e:?}")))?;
       
        let argc: GuestReg = qemu.read_reg(Regs::Rdi).unwrap();
        let argv: GuestReg = qemu.read_reg(Regs::Rsi).unwrap();
        hooks_harness::HARNESS_PC.store(pc as u64, Ordering::Relaxed);
        hooks_harness::HARNESS_SP.store(stack_ptr as u64, Ordering::Relaxed);
        hooks_harness::HARNESS_ARGC.store(argc as u64, Ordering::Relaxed);
        hooks_harness::HARNESS_ARGV.store(argv as u64, Ordering::Relaxed);
        hooks_harness::HARNESS_READY.store(true, Ordering::Relaxed); 
        hooks_harness::SNAPSHOT_TAKEN.store(true, Ordering::Relaxed);
       
        Ok(Harness {
            qemu,
            input_addr,
            pc,
            stack_ptr,
            ret_addr,
        })
    }

    /// If we need to do extra work after forking, we can do that here.
    #[inline]
    #[expect(clippy::unused_self)]
    pub fn post_fork(&self) {}

    pub fn run(&self, input: &BytesInput) -> ExitKind {
        self.reset(input).unwrap();
        ExitKind::Ok
    }

    fn reset(&self, input: &BytesInput) -> Result<(), Error> {
        hooks_harness::FAKED_FD_MAPPING.with(|f| {
            let map = f.borrow();
            for (_fake_fd, real_fd) in map.iter() {
                unsafe { libc::close(*real_fd); }
            }
        });

        hooks_harness::FAKED_FD_MAPPING.with(|f: &RefCell<HashMap<i32,i32>>| {
            f.borrow_mut().clear();
        });

        hooks_harness::REAL_SOCKETS.with(|s| {
            let sockets = s.borrow();
            for fd in sockets.iter() {
                unsafe { libc::close(*fd); }
            }
            drop(sockets);
            s.borrow_mut().clear();
        });

        let target = input.target_bytes();
        let mut buf = target.as_slice();
        let mut len = buf.len();
        if len > MAX_INPUT_SIZE {
            buf = &buf[0..MAX_INPUT_SIZE];
            len = MAX_INPUT_SIZE;
        }
        let len = len as GuestReg;

        stream::set_current_stream(buf);

        self.qemu.write_mem(self.input_addr, buf).map_err(|e| {
            Error::unknown(format!(
                "Failed to write to memory@{:#x}: {e:?}",
                self.input_addr
            ))
        })?;

        self.qemu
            .write_reg(Regs::Pc, self.pc)
            .map_err(|e| Error::unknown(format!("Failed to write PC: {e:?}")))?;

        self.qemu
            .write_reg(Regs::Sp, self.stack_ptr)
            .map_err(|e| Error::unknown(format!("Failed to write SP: {e:?}")))?;

        self.qemu
            .write_return_address(self.ret_addr)
            .map_err(|e| Error::unknown(format!("Failed to write return address: {e:?}")))?;

        // self.qemu
        //     .write_function_argument(0, self.input_addr)
        //     .map_err(|e| Error::unknown(format!("Failed to write argument 0: {e:?}")))?;

        // self.qemu
        //     .write_function_argument(1, len)
        //     .map_err(|e| Error::unknown(format!("Failed to write argument 1: {e:?}")))?;

        self.qemu.write_reg(Regs::Rdi, hooks_harness::HARNESS_ARGC.load(Ordering::Relaxed) as GuestAddr).unwrap();
        self.qemu.write_reg(Regs::Rsi, hooks_harness::HARNESS_ARGV.load(Ordering::Relaxed) as GuestAddr).unwrap();
        
        unsafe {
            // let _ = self.qemu.run();
            match self.qemu.run() {
                    Ok(QemuExitReason::Breakpoint(_)) => {}
                    Ok(QemuExitReason::End(QemuShutdownCause::HostSignal(
                        Signal::SigInterrupt,
                    ))) => process::exit(0),
                    Ok(QemuExitReason::End(QemuShutdownCause::GuestReset)) => {}
                    _ => {}
                }
        };
        Ok(())
    }
}
