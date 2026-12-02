"""Read a single capture on stdin and return only aggregate counts."""

import ctypes
import errno
import json
import resource
import sys

from nexguard.sensor.frames import read_flow, read_pcap


def restrict_syscalls():
    """Allow only basic I/O on inherited pipes, memory and process bookkeeping."""
    lib = ctypes.CDLL("libseccomp.so.2")
    lib.seccomp_init.argtypes = [ctypes.c_uint32]
    lib.seccomp_init.restype = ctypes.c_void_p
    lib.seccomp_syscall_resolve_name.argtypes = [ctypes.c_char_p]
    lib.seccomp_rule_add.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_int, ctypes.c_uint]
    lib.seccomp_load.argtypes = [ctypes.c_void_p]
    lib.seccomp_release.argtypes = [ctypes.c_void_p]
    deny = 0x00050000 | errno.EPERM  # SCMP_ACT_ERRNO
    allow = 0x7fff0000                # SCMP_ACT_ALLOW
    ctx = lib.seccomp_init(deny)
    if not ctx:
        raise RuntimeError("could not initialize upload isolation")
    try:
        names = ("read write close fstat brk mmap mmap2 munmap mremap mprotect madvise "
                 "futex clock_gettime rt_sigaction rt_sigprocmask rt_sigreturn "
                 "sigaltstack gettid getpid exit exit_group")
        for name in names.split():
            number = lib.seccomp_syscall_resolve_name(name.encode())
            if number >= 0 and lib.seccomp_rule_add(ctx, allow, number, 0) != 0:
                raise RuntimeError("could not configure upload isolation")
        if lib.seccomp_load(ctx) != 0:
            raise RuntimeError("could not enable upload isolation")
    finally:
        lib.seccomp_release(ctx)


def main():
    resource.setrlimit(resource.RLIMIT_CPU, (3, 3))
    resource.setrlimit(resource.RLIMIT_AS, (192 << 20, 192 << 20))
    try:
        restrict_syscalls()
    except (RuntimeError, OSError):
        return 2
    frames = ip_frames = 0
    for frame in read_pcap(sys.stdin.buffer):
        frames += 1
        ip_frames += read_flow(frame) is not None
    print(json.dumps({"frames": frames, "ip_frames": ip_frames}))


if __name__ == "__main__":
    sys.exit(main())
