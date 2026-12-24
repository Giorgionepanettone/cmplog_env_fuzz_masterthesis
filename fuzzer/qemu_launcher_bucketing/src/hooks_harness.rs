// hooks the syscalls
// reads the right segment from the byte stream at the correct offset
// using prehooks for syscalls with no side effects
// handles possible side effects where needed
use crate::class_path;
use crate::stream;
use crate::syscalls;
use crate::metrics;
use crate::harness;

use libafl_qemu::{GuestAddr, Qemu, Regs, SyscallHookResult};

use std::cell::RefCell;
use std::collections::HashMap;
use std::collections::HashSet;

use std::sync::atomic::{AtomicBool, Ordering};
use std::ptr;
use libafl_qemu::modules::SnapshotModule;
use std::sync::atomic::AtomicU64;

use syscalls_external::x86_64::Sysno;

thread_local! {
    pub static FAKED_FD_MAPPING: RefCell<HashMap<i32,i32>> = RefCell::new(HashMap::new());
    pub static SYSCALL_COUNT: RefCell<HashMap<(u64,u64),u32>> = RefCell::new(HashMap::new());
    pub static REAL_SOCKETS: RefCell<Vec<i32>> = RefCell::new(Vec::new()); 
    pub static MEMFD_SET: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
    pub static FD_SET: RefCell<HashSet<u64>> = RefCell::new(HashSet::new());
}

pub static SNAPSHOT_TAKEN: AtomicBool = AtomicBool::new(false);
pub static HARNESS_PC: AtomicU64 = AtomicU64::new(0);
pub static HARNESS_SP: AtomicU64 = AtomicU64::new(0);
pub static HARNESS_ARGV: AtomicU64 = AtomicU64::new(0);
pub static HARNESS_ARGC: AtomicU64 = AtomicU64::new(0);
pub static HARNESS_READY: AtomicBool = AtomicBool::new(false);
pub static HARNESS_ENTRY: AtomicU64 = AtomicU64::new(0);
pub static HARNESS_FAKE_RET: AtomicU64 = AtomicU64::new(0);

pub static SEARCHING: AtomicBool = AtomicBool::new(false);

fn get_syscall_name(sys_num: i32) -> Option<String>{

    if sys_num < 0 || sys_num > 467 {
        return None;
    }
    let sys_name = Sysno::from(sys_num);
    Some(format!("{sys_name}"))
}

fn check_sysopen_flags(flags: u64) -> bool{
    let flags = flags as i32;
    (flags & libc::O_ACCMODE) == libc::O_RDONLY &&
    (flags & (libc::O_CREAT | libc::O_TRUNC)) == 0
}

pub fn clear_fd(){
    FD_SET.with(|fd_set| {
        let mut fd_set = fd_set.borrow_mut();
        for fd in fd_set.iter(){
            unsafe{
                libc::close(*fd as i32);
            }
        }

        fd_set.clear();
    });

    MEMFD_SET.with(|memfd_set| {
        let mut memfd_set = memfd_set.borrow_mut();
        for fd in memfd_set.iter(){
            unsafe{
                libc::close(*fd as i32);
            }
        }
        memfd_set.clear();
    })
}

fn is_fd_anonymous(fd: u64) -> bool {
    MEMFD_SET.with(|fd_set| {
        let fd_set = fd_set.borrow();
        for anon_fd in fd_set.iter(){
            if *anon_fd == fd {
                return true
            }
        }
        return false
    })
}

fn startup_syscall_allowed(syscall_number: i64, a0: u64, a1: u64, a2: u64, a3: u64, qemu: Qemu) -> bool { //syscalls used by unpackers
    match syscall_number{
        libc::SYS_open => {
            let flags: u64 = a1;
            check_sysopen_flags(flags)
        },

        libc::SYS_openat => {
            let flags: u64 = a2;
            check_sysopen_flags(flags)
        },

        libc::SYS_openat2 => {
            let usize: u64 = a3;
            let how: u64 = a2;
            if usize as i64 <= 0{
                return false;
            }
            let Ok(flags) = (unsafe {
                qemu.read_mem_val(how)
            }) else {
                return false;
            };

            check_sysopen_flags(flags)
        },

        libc::SYS_write => {
            true
            //check_fd(a1) //just realized we don't need this cause open is allowed only with O_RDONLY.
        },

        libc::SYS_writev => {
            true
            //check_fd(a0)
        }

        | libc::SYS_mmap
        | libc::SYS_mprotect
        | libc::SYS_brk
        | libc::SYS_munmap
        | libc::SYS_close
        | libc::SYS_prctl
        | libc::SYS_rseq
        | libc::SYS_set_robust_list
        | libc::SYS_set_tid_address
        | libc::SYS_prlimit64
        | libc::SYS_getrandom
        | libc::SYS_readlinkat
        | libc::SYS_readlink
        | libc::SYS_read
        | libc::SYS_memfd_create
        | libc::SYS_ftruncate
        | libc::SYS_msync
        | libc::SYS_pread64
        | libc::SYS_access
        | libc::SYS_fstat
        | libc::SYS_arch_prctl  => true,
        _ => false,
    }
}

fn is_exit(syscall_number: i64) -> bool{
    match syscall_number{
        libc::SYS_exit
        | libc::SYS_exit_group => true,
        _ => false
    }
}

fn classify_path(qemu: &Qemu, addr: GuestAddr, num: i32) -> class_path::PathRules {
    let mut buf = vec![0u8; 256];
    qemu.read_mem(addr, &mut buf).unwrap();
    let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let path = std::str::from_utf8(&buf[..nul_pos]).unwrap_or("invalid_utf8");
    metrics::behavior_seen(num as i64, path);
    class_path::class_path(path)
}

fn fuzzed_size(num: i32, max: GuestAddr) -> u32 {
    if max == 0 {
        return 0;
    }
    let mut fuzzed_size = crate::stream::consume_bytes(num, 4);
    fuzzed_size.resize(4, 0);
    let fuzzed_size = u32::from_le_bytes(fuzzed_size.as_slice().try_into().unwrap());
    fuzzed_size % (max as u32)
}

fn write_fuzzed_bytes(qemu: &Qemu, addr: GuestAddr, num: i32, size: usize) {
    if addr == 0 || size == 0 || addr > 0x7fffffffffff {
        return;
    }
    let size = size.min(65536);
    let mut fuzzed_bytes = crate::stream::consume_bytes(num, size);
    let _ = &fuzzed_bytes.resize(size, 0); // this already checks if it is even less then 4
    qemu.write_mem(addr, &fuzzed_bytes[..size]).ok();
}

fn write_ret_32(qemu: &Qemu, num: i32, size: usize) -> i32{
    let mut fuzzed_bytes = crate::stream::consume_bytes(num, size);
    let _ = &fuzzed_bytes.resize(4, 0); // this already checks if it is even less then 4
    i32::from_le_bytes(fuzzed_bytes.as_slice().try_into().unwrap())
}

fn write_ret_64(qemu: &Qemu, num: i32, size: usize) -> i64{
    let mut fuzzed_bytes = crate::stream::consume_bytes(num, size);
    let _ = &fuzzed_bytes.resize(size, 0); // this already checks if it is even less then 4
    i64::from_le_bytes(fuzzed_bytes.as_slice().try_into().unwrap())
}

extern "C" fn pre_hooks(
    _data: u64,
    mut sys_num: i32,
    _a0: GuestAddr,
    _a1: GuestAddr,
    _a2: GuestAddr,
    _a3: GuestAddr,
    _a4: GuestAddr,
    _a5: GuestAddr,
    _a6: GuestAddr,
    _a7: GuestAddr,
) -> SyscallHookResult {
    let qemu = unsafe { libafl_qemu::Qemu::get_unchecked() };

    if SEARCHING.load(Ordering::Relaxed) {
        if startup_syscall_allowed(sys_num as i64, _a0, _a1, _a2, _a3, qemu) {
            return SyscallHookResult::Run;
        } else if is_exit(sys_num as i64){
            harness::MAIN.store(1, Ordering::Relaxed);
            harness::stop_execution(qemu);
        }
        return SyscallHookResult::Skip(-libc::EPERM as GuestAddr);
    }

    // eprintln!("PRE HOOKS {} \n", sys_num);
    metrics::syscall_seen(sys_num as i64, _a0, _a1, _a2, _a3, _a4, _a5, _a6, _a7);
   
   
    let pc = qemu.read_reg(Regs::Pc).unwrap();
    let key = (sys_num as u64, pc as u64);
    let count = SYSCALL_COUNT.with(|c| {
        let mut c = c.borrow_mut();
        let counter = c.entry(key).or_insert(0);
        *counter += 1;
        *counter
    });

    if count > 200 {
           
        SYSCALL_COUNT.with(|c: &RefCell<HashMap<(u64, u64), u32>>| {
            c.borrow_mut().clear();
        });
        
        FAKED_FD_MAPPING.with(|f: &RefCell<HashMap<i32,i32>>| {
            f.borrow_mut().clear();
        });

        REAL_SOCKETS.with(|s| {
            
            let sockets = s.borrow();
            for fd in sockets.iter() {
                let result = unsafe { libc::close(*fd) };
            }
            drop(sockets);
            s.borrow_mut().clear();
        });
        
        if let Some(cpu) = qemu.current_cpu() {
            cpu.trigger_breakpoint(); 
        } unsafe {
            libafl_qemu_sys::libafl_sync_exit_cpu();
        }
        return SyscallHookResult::Skip(0)
    }


    if !SNAPSHOT_TAKEN.load(Ordering::Relaxed) 
        && sys_num != syscalls::SYS_EXIT.num 
        && sys_num != syscalls::SYS_EXIT_GROUP.num {
        return SyscallHookResult::Run;
    }

    match sys_num {
        n if n == syscalls::SYS_WAIT4.num => {
            if _a1 != 0 {
                let status: i32 = 0; 
                qemu.write_mem(_a1, &status.to_le_bytes()).unwrap();
            }
            SyscallHookResult::Skip(1337)
        }
        n if n == syscalls::SYS_EXIT.num || n == syscalls::SYS_EXIT_GROUP.num => {

            let ready = HARNESS_READY.load(Ordering::Relaxed);
            let entry = HARNESS_ENTRY.load(Ordering::Relaxed) as GuestAddr;

            SYSCALL_COUNT.with(|c: &RefCell<HashMap<(u64, u64), u32>>| {
                c.borrow_mut().clear();
            });

            FAKED_FD_MAPPING.with(|f: &RefCell<HashMap<i32,i32>>| {
                f.borrow_mut().clear();
            });

            REAL_SOCKETS.with(|s| { 
                let sockets = s.borrow();
                for fd in sockets.iter() {
                    let result = unsafe { libc::close(*fd) };
                }
                drop(sockets);
                s.borrow_mut().clear();
            });

            if !ready {
                if entry != 0 {
                    let sp = qemu.read_reg(Regs::Sp).unwrap() as GuestAddr;
                    //doing aligning of the stack here 
                    let mut new_sp = sp & !0xf; 
                    new_sp -= 8;               
                    let fake_ret = HARNESS_FAKE_RET.load(Ordering::Relaxed);
                    qemu.write_mem(new_sp, &fake_ret.to_le_bytes()).unwrap();
                    qemu.write_reg(Regs::Sp, new_sp).unwrap(); 
                    qemu.write_reg(Regs::Pc, entry).unwrap();
                   
                    return SyscallHookResult::Skip(0);
                }
                return SyscallHookResult::Run;
            }
            
            let pc = HARNESS_PC.load(Ordering::Relaxed) as GuestAddr;
            let sp = HARNESS_SP.load(Ordering::Relaxed) as GuestAddr;
            let argc = HARNESS_ARGC.load(Ordering::Relaxed) as GuestAddr;
            let argv = HARNESS_ARGV.load(Ordering::Relaxed) as GuestAddr;

            qemu.write_reg(Regs::Pc, pc).unwrap();
            qemu.write_reg(Regs::Sp, sp).unwrap();
            qemu.write_reg(Regs::Rdi, argc).unwrap();
            qemu.write_reg(Regs::Rsi, argv).unwrap();

            if let Some(cpu) = qemu.current_cpu() {
                cpu.trigger_breakpoint(); 
            }
            return SyscallHookResult::Skip(0);
        }

        n if n == syscalls::SYS_UNAME.num => {
            let pc = qemu.read_reg(Regs::Pc).unwrap();

            write_fuzzed_bytes(
                &qemu,
                _a0,
                syscalls::SYS_UNAME.num,
                syscalls::SYS_UNAME.consume_size,
            );
           
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_STAT.num || n == syscalls::SYS_NEWLSTAT.num || n == syscalls::SYS_LSTAT.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                n,
                syscalls::SYS_STAT.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_STATX.num => {
            write_fuzzed_bytes(
                &qemu,
                _a4,
                n,
                syscalls::SYS_STATX.consume_size,
            );
            SyscallHookResult::Skip(0)
        }        

        n if n == syscalls::SYS_SYSINFO.num => {
            write_fuzzed_bytes(
                &qemu,
                _a0,
                syscalls::SYS_SYSINFO.num,
                syscalls::SYS_SYSINFO.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_GETTIMEOFDAY.num => {
            write_fuzzed_bytes(
                &qemu,
                _a0,
                syscalls::SYS_GETTIMEOFDAY.num,
                syscalls::SYS_GETTIMEOFDAY.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_CLOCKGETTIME.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                syscalls::SYS_CLOCKGETTIME.num,
                syscalls::SYS_CLOCKGETTIME.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_TGKILL.num || n == syscalls::SYS_KILL.num || n == syscalls::SYS_TKILL.num => {
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_NANOSLEEP.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                syscalls::SYS_NANOSLEEP.num,
                syscalls::SYS_NANOSLEEP.consume_size,
            );
            let ret = write_ret_32(&qemu, syscalls::SYS_NANOSLEEP.num, 4);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETRUSAGE.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                syscalls::SYS_GETRUSAGE.num,
                syscalls::SYS_GETRUSAGE.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_SCHEDGETAFFINITY.num => {
           
            write_fuzzed_bytes(
                &qemu,
                _a2,
                syscalls::SYS_SCHEDGETAFFINITY.num,
                syscalls::SYS_SCHEDGETAFFINITY.consume_size,
            );
            SyscallHookResult::Skip(_a1 as GuestAddr)
        }

        n if n == syscalls::SYS_GETCWD.num => {
            write_fuzzed_bytes(
                &qemu,
                _a0,
                syscalls::SYS_GETCWD.num,
                syscalls::SYS_GETCWD.consume_size,
            );
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_EXECVE.num || n == syscalls::SYS_EXECVEAT.num => {
            let mut buf = vec![0u8; 256];
            qemu.read_mem(_a0, &mut buf).unwrap();
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let path = std::str::from_utf8(&buf[..nul_pos]).unwrap_or("invalid_utf8");
            metrics::behavior_seen(n as i64, path);
            SyscallHookResult::Skip(-libc::ENOENT as GuestAddr) // returns ENOENT, so seems like the doesnt exist so it cant just start a new process that is not followed by the fuzzer. 
            // SyscallHookResult::Skip(0) 
        }

        n if n == syscalls::SYS_CHMOD.num => {
            
            let mut buf = vec![0u8; 256];
            qemu.read_mem(_a0, &mut buf).unwrap();
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let path = std::str::from_utf8(&buf[..nul_pos]).unwrap_or("invalid_utf8");
            metrics::behavior_seen(n as i64, &format!("{},mode =  {:o}", path, _a1));
            SyscallHookResult::Skip(0) // faking success so it doesnt actually modify the file system
        }

        n if n == syscalls::SYS_UNLINK.num => {
           
            let mut buf = vec![0u8; 256];
            qemu.read_mem(_a0, &mut buf).unwrap();
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let path = std::str::from_utf8(&buf[..nul_pos]).unwrap_or("invalid_utf8");
            metrics::behavior_seen(n as i64, path);
            SyscallHookResult::Skip(0) // faking success so it doesnt actually modify the file system
        }

        n if n == syscalls::SYS_UNLINKAT.num => {
            
            let mut buf = vec![0u8; 256];
            qemu.read_mem(_a1, &mut buf).unwrap();
            let nul_pos = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            let path = std::str::from_utf8(&buf[..nul_pos]).unwrap_or("invalid_utf8");
            metrics::behavior_seen(n as i64, path);
            SyscallHookResult::Skip(0) // faking success so it doesnt actually modify the file system
        }

        n if n == syscalls::SYS_ACCESS.num || n == syscalls::SYS_FACCESSAT.num || n == syscalls::SYS_FACCESSAT2.num => {
            let ret = write_ret_32(&qemu, n, syscalls::SYS_ACCESS.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETPID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETPID.num, syscalls::SYS_GETPID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETPPID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETPPID.num, syscalls::SYS_GETPPID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETUID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETUID.num, syscalls::SYS_GETUID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETEUID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETEUID.num, syscalls::SYS_GETEUID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETGID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETGID.num, syscalls::SYS_GETGID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETEGID.num => {
            let ret = write_ret_32(&qemu, syscalls::SYS_GETEGID.num, syscalls::SYS_GETEGID.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_PTRACE.num => {
            let ret = write_ret_64(&qemu, syscalls::SYS_PTRACE.num, syscalls::SYS_PTRACE.consume_size);
            SyscallHookResult::Skip(ret as GuestAddr)
        }

        n if n == syscalls::SYS_TIME.num => {
            let ret = write_ret_64(&qemu, syscalls::SYS_TIME.num, syscalls::SYS_TIME.consume_size);
            SyscallHookResult::Skip(ret as GuestAddr)
        }

        n if n == syscalls::SYS_PRCTL.num => {
            metrics::behavior_seen(n as i64, &format!("cmd={}", _a0));
            let ret = write_ret_64(&qemu, syscalls::SYS_PRCTL.num, syscalls::SYS_PRCTL.consume_size);
            SyscallHookResult::Skip(ret as GuestAddr)
        }

        n if n == syscalls::SYS_IOCTL.num => {
            let request_num = _a1 as u64; 
            let buf_dir = (request_num >> 30) & 0x3; 
            let buf_size = ((request_num >> 16) & 0x3FFF) as usize;

            
            //because of old style just fuzzing everyhting that has buff
            let size = match request_num {
                libc::TIOCGWINSZ  =>  8,   // TIOCGWINSZ 
                libc::SIOCGIFCONF   => 64,  // SIOCGIFCONF
                libc::SIOCGIFADDR   => 40,  // SIOCGIFADDR
                libc::SIOCGIFHWADDR => 40,  // SIOCGIFHWADDR
                _ if buf_size > 0 => buf_size, _ => 0,  
            };

            if size>0 && _a2 != 0 {
                write_fuzzed_bytes(&qemu, _a2, syscalls::SYS_IOCTL.num, size);
            }
            let ret = write_ret_32(&qemu, syscalls::SYS_IOCTL.num, syscalls::SYS_IOCTL.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_CONNECT.num || n == syscalls::SYS_BIND.num => {
            let mut buf = vec![0u8;16];
            let arguments = if qemu.read_mem(_a1, &mut buf).is_ok(){format!("{}.{}.{}.{}:{}", buf[4], buf[5], buf[6], buf[7], u16::from_be_bytes([buf[2],buf[3]]))}
            
            else{
                "unknown".to_string()
            };
            metrics::behavior_seen(n as i64, &arguments);
            let ret = write_ret_32(&qemu, n, syscalls::SYS_CONNECT.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_SENDTO.num => {
            let mut buf = vec![0u8;16];
            let arguments = if qemu.read_mem(_a4, &mut buf).is_ok(){format!("{}.{}.{}.{}:{}", buf[4], buf[5], buf[6], buf[7], u16::from_be_bytes([buf[2],buf[3]]))}

            else{ "unknown".to_string()};
            metrics::behavior_seen(n as i64, &arguments);
            let ret = write_ret_32(&qemu, n, syscalls::SYS_SENDTO.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_LISTEN.num => {
            let ret = write_ret_32(&qemu, n, syscalls::SYS_LISTEN.consume_size);
            SyscallHookResult::Skip(ret as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_RECVFROM.num => {
            let size = _a2;
            write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_RECVFROM.num, size as usize);
            SyscallHookResult::Skip(size as GuestAddr)
        }
        
        n if n == syscalls::SYS_ACCEPT.num || n == syscalls::SYS_ACCEPT4.num => {
            let mut fuzzed_fd  = write_ret_32(&qemu, n, syscalls::SYS_ACCEPT.consume_size);

            if fuzzed_fd >= 0 && fuzzed_fd <= 10 {
                fuzzed_fd = fuzzed_fd.wrapping_abs() + 0x100000;
            }
            SyscallHookResult::Skip(fuzzed_fd as i64 as GuestAddr)
        }

        n if n == syscalls::SYS_GETRANDOM.num => {
            if _a1 == 0 {
                return SyscallHookResult::Skip(0);
            }

            let size = _a1;
            write_fuzzed_bytes(&qemu, _a0, syscalls::SYS_GETRANDOM.num, size as usize);
            SyscallHookResult::Skip(size as GuestAddr)
        }

        n if n == syscalls::SYS_PRLIMIT64.num => {
            if _a2 == 0 {
                // in dit geval wordt er gelezen van de env (en er worden dus niet gezet)
                write_fuzzed_bytes(
                    &qemu,
                    _a3,
                    syscalls::SYS_PRLIMIT64.num,
                    syscalls::SYS_PRLIMIT64.consume_size,
                );
                SyscallHookResult::Skip(0)
            } else {
                // anders worden er waarden gezet dus dan gwn laten gaaaan
                SyscallHookResult::Run
            }
        }

        n if n == syscalls::SYS_GETDENTS64.num => {
            let fd = _a0 as i32;

            FAKED_FD_MAPPING.with(|fd_map| {
                let fd_map = fd_map.borrow();

                if let Some(real_fd) = fd_map.get(&fd) {
                    // checking if fd is faked
                    //fuzzing size
                    let size = fuzzed_size(syscalls::SYS_GETDENTS64.num, _a2);
                    //value
                    write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_GETDENTS64.num, size as usize);
                    return SyscallHookResult::Skip(size as GuestAddr);
                }
                SyscallHookResult::Run
            })
        }

        n if n == syscalls::SYS_NEWFSTATAT.num => {
            //classing path
            let path_class = classify_path(&qemu, _a1, n);
            if path_class == class_path::PathRules::Env_resources {
                //if path is env related
                write_fuzzed_bytes(
                    &qemu,
                    _a2,
                    syscalls::SYS_NEWFSTATAT.num,
                    syscalls::SYS_NEWFSTATAT.consume_size,
                );
                return SyscallHookResult::Skip(0);
            }
            SyscallHookResult::Run
        }

        n if n == syscalls::SYS_READ.num || n == syscalls::SYS_PREAD64.num => {
            let fd = _a0 as i32;

            FAKED_FD_MAPPING.with(|fd_map| {
                let fd_map = fd_map.borrow();
               
                if let Some(real_fd) = fd_map.get(&fd) {
                    //checking if fd is faked, in that case fuzzing
                    write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_READ.num, _a2 as usize);
                    return SyscallHookResult::Skip(_a2 as GuestAddr);
                }
                SyscallHookResult::Run
            })
        }

        n if n == syscalls::SYS_READLINK.num => {
            
            //classing path
            let path_class = classify_path(&qemu, _a0, n);

            if path_class == class_path::PathRules::Env_resources {
                let size = _a2;
                write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_READLINK.num, size as usize);
                return SyscallHookResult::Skip(size as GuestAddr);
            }
            SyscallHookResult::Run
        }

        n if n == syscalls::SYS_READLINKAT.num => {
            //classing path
            let path_class = classify_path(&qemu, _a1, n);

            if path_class == class_path::PathRules::Env_resources {
                let size = _a3;
                write_fuzzed_bytes(&qemu, _a2, syscalls::SYS_READLINKAT.num, size as usize);
                return SyscallHookResult::Skip(size as GuestAddr);
            }
            SyscallHookResult::Run
        }

        n if n == syscalls::SYS_FSTAT.num => {
            let fd = _a0 as i32;

            FAKED_FD_MAPPING.with(|fd_map| {
                let fd_map = fd_map.borrow();

                if let Some(real_fd) = fd_map.get(&fd) {
                    //checking if fd is faked
                    write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_FSTAT.num, syscalls::SYS_FSTAT.consume_size);
                    return SyscallHookResult::Skip(_a2 as GuestAddr);
                }
                SyscallHookResult::Run
            })
        }

         n if n == syscalls::SYS_FSTATFS.num => {
            let fd = _a0 as i32;

            FAKED_FD_MAPPING.with(|fd_map| {
                let fd_map = fd_map.borrow();

                if let Some(real_fd) = fd_map.get(&fd) {
                    //checking if fd is faked
                    write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_FSTATFS.num, syscalls::SYS_FSTATFS.consume_size);
                    return SyscallHookResult::Skip(_a2 as GuestAddr);
                }
                SyscallHookResult::Run
            })
        }

        n if n == syscalls::SYS_CLOSE.num =>{
            let fd = _a0 as i32;
            FAKED_FD_MAPPING.with(|fd_map| {
                if let Some(real_fd) = fd_map.borrow_mut().remove(&fd) {
                    unsafe{libc::close(real_fd)};
                }
            });
            SyscallHookResult::Skip(0)
        }

        n if n == syscalls::SYS_FORK.num || n == syscalls::SYS_VFORK.num || n == syscalls::SYS_CLONE.num || n == syscalls::SYS_CLONE3.num || n == syscalls::SYS_SELECT.num || n == syscalls::SYS_PSELECT6.num => {
            SyscallHookResult::Skip(0) // child gets 0
        }

        n if n == syscalls::SYS_SETSID.num || n == syscalls::SYS_CHDIR.num || n == syscalls::SYS_CHROOT.num => {
            SyscallHookResult::Skip(0) // fake success
        }

        n if n == syscalls::SYS_SETRLIMIT.num => {
            SyscallHookResult::Skip(0) // faking success
        }

        n if n == syscalls::SYS_MMAP.num => {
            let fd = _a4 as i32;

            FAKED_FD_MAPPING.with(|fd_map| {
                let fd_map = fd_map.borrow();

                if let Some(real_fd) = fd_map.get(&fd) {
                    println!("NOOO should not have fake {}\n", real_fd);
                    // return SyscallHookResult::Skip(0);
                }
            });
            SyscallHookResult::Run
        }
        _ => SyscallHookResult::Run,
    }
}

extern "C" fn post_hooks(
    _data: u64,
    ret: GuestAddr,
    sys_num: i32,
    _a0: GuestAddr,
    _a1: GuestAddr,
    _a2: GuestAddr,
    _a3: GuestAddr,
    _a4: GuestAddr,
    _a5: GuestAddr,
    _a6: GuestAddr,
    _a7: GuestAddr,
) -> GuestAddr {

    let qemu = unsafe { libafl_qemu::Qemu::get_unchecked() };

    
    if SEARCHING.load(Ordering::Relaxed){
        #[cfg(debug_assertions)]
        {
            eprintln!("sys: {}", get_syscall_name(sys_num).unwrap_or_else(|| format!("err unknown syscall number {}", sys_num)));
            eprintln!("ret value: {:#x}", ret);
            eprintln!("arguments: {:#x} {:#x} {:#x}", _a0, _a1, _a2);
            eprintln!();
        }
        
        match sys_num as i64{
            libc::SYS_getrandom => { //fake getrandom result to get unpackers to load code at the same addresses every time
                let size = _a1;
                let buf = _a0;
                if size > 0 && ret as i64 >= 0{
                    let _ = qemu.write_mem(buf, &vec![147;ret as usize]);
                }
                return ret;
            },

            libc::SYS_memfd_create => {
                if ret as i64 >= 0 {
                    MEMFD_SET.with(|memfd_set| {
                        let mut memfd_set = memfd_set.borrow_mut();
                        memfd_set.insert(ret);
                    });
                }
            }

            libc::SYS_close => {
                if ret == 0 {
                    let fd = _a0;
                    FD_SET.with(|fd_set| {
                        let mut fd_set = fd_set.borrow_mut();
                        fd_set.remove(&fd);
                    });
                    MEMFD_SET.with(|memfd_set| {
                        let mut memfd_set = memfd_set.borrow_mut();
                        memfd_set.remove(&fd);
                    })
                }
            }

            libc::SYS_open
            | libc::SYS_openat
            | libc::SYS_openat2 => {
                if ret as i64 >= 0{
                    FD_SET.with(|fd_set| {
                        let mut fd_set = fd_set.borrow_mut();
                        fd_set.insert(ret);
                    });
                }
            }

            _ => {},
        }
    }

    if !SNAPSHOT_TAKEN.load(Ordering::Relaxed) {
        return ret;
    }

    match sys_num {
        n if n == syscalls::SYS_OPENAT.num || n == syscalls::SYS_OPENAT2.num => {
            //classify path
            let path_class = classify_path(&qemu, _a1, n);
           
            if path_class == class_path::PathRules::Env_resources {
                // faking fd
                let mut fuzzed_bytes = crate::stream::consume_bytes(
                    n,
                    syscalls::SYS_OPENAT.consume_size,
                );
                fuzzed_bytes.resize(syscalls::SYS_OPENAT.consume_size, 0);
                let mut fuzzed_fd = i32::from_le_bytes(fuzzed_bytes.as_slice().try_into().unwrap());

                if fuzzed_fd >= 0 && fuzzed_fd <= 10 {
                    fuzzed_fd = fuzzed_fd.wrapping_abs() + 0x100000;
                }

                FAKED_FD_MAPPING.with(|fd_map| {
                    fd_map.borrow_mut().insert(fuzzed_fd.wrapping_abs(), ret as i32);
                });
                return fuzzed_fd.wrapping_abs() as GuestAddr;
            }

            ret as GuestAddr
        }

        n if n == syscalls::SYS_OPEN.num => {
            
            //classify path
            let path_class = classify_path(&qemu, _a0, n);
            if path_class == class_path::PathRules::Env_resources {
                // faking fd
                let mut fuzzed_bytes = crate::stream::consume_bytes(
                    syscalls::SYS_OPEN.num,
                    syscalls::SYS_OPEN.consume_size,
                );
                fuzzed_bytes.resize(syscalls::SYS_OPEN.consume_size, 0);
                let mut fuzzed_fd = i32::from_le_bytes(fuzzed_bytes.as_slice().try_into().unwrap());

                if fuzzed_fd >= 0 && fuzzed_fd <= 10 {
                    fuzzed_fd = fuzzed_fd.wrapping_abs() + 0x100000;
                }

                FAKED_FD_MAPPING.with(|fd_map| {
                    fd_map.borrow_mut().insert(fuzzed_fd.abs(), ret as i32);
                });
                return fuzzed_fd.wrapping_abs() as GuestAddr;
            }

            ret as GuestAddr
        }

        n if n == syscalls::SYS_SOCKET.num => { 
            REAL_SOCKETS.with(|s| s.borrow_mut().push(ret as i32)); 
            ret  as GuestAddr
        }

        n if n == syscalls::SYS_READ.num || n == syscalls::SYS_PREAD64.num => {
            let real_nbytes = (ret as usize).min(stream::BUCKET_SIZE);
            write_fuzzed_bytes(&qemu, _a1, syscalls::SYS_READ.num, real_nbytes);
            ret
        }

        n if n == syscalls::SYS_FSTAT.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                syscalls::SYS_FSTAT.num,
                syscalls::SYS_FSTAT.consume_size,
            );
            ret
        }

        n if n == syscalls::SYS_FSTATFS.num => {
            write_fuzzed_bytes(
                &qemu,
                _a1,
                syscalls::SYS_FSTATFS.num,
                syscalls::SYS_FSTATFS.consume_size,
            );
            ret
        }
        _ => ret,
    }
}

pub fn init_hooks(qemu: &Qemu) {
    
    qemu.hooks().add_pre_syscall_hook(0u64, pre_hooks);
    qemu.hooks().add_post_syscall_hook(0u64, post_hooks);
}
