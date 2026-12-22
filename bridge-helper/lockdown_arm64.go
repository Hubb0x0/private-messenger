// SPDX-License-Identifier: AGPL-3.0-only

package main

import "syscall"

const (
	auditArch    = 0xc00000b7
	sysSeccomp   = 277
	sysGetrandom = 278
)

var allowedCalls = []uintptr{
	syscall.SYS_READ, syscall.SYS_READV, syscall.SYS_WRITE, syscall.SYS_WRITEV, syscall.SYS_CLOSE,
	syscall.SYS_CONNECT, syscall.SYS_ACCEPT4, syscall.SYS_SHUTDOWN,
	syscall.SYS_GETSOCKNAME, syscall.SYS_GETPEERNAME, syscall.SYS_GETSOCKOPT, syscall.SYS_SETSOCKOPT,
	syscall.SYS_EPOLL_CREATE1, syscall.SYS_EPOLL_CTL, syscall.SYS_EPOLL_PWAIT, syscall.SYS_EVENTFD2,
	syscall.SYS_FCNTL, syscall.SYS_FUTEX, syscall.SYS_MUNMAP, syscall.SYS_MADVISE, syscall.SYS_MINCORE,
	syscall.SYS_NANOSLEEP, syscall.SYS_CLOCK_GETTIME, syscall.SYS_CLOCK_NANOSLEEP, syscall.SYS_RESTART_SYSCALL,
	syscall.SYS_RT_SIGACTION, syscall.SYS_RT_SIGPROCMASK, syscall.SYS_RT_SIGRETURN, syscall.SYS_SIGALTSTACK,
	syscall.SYS_GETPID, syscall.SYS_GETTID, syscall.SYS_SCHED_YIELD, syscall.SYS_SCHED_GETAFFINITY,
	syscall.SYS_EXIT, syscall.SYS_EXIT_GROUP,
	sysGetrandom,
}
