//go:build darwin && cgo

// Package platform contains the OS specific integrations (macOS: libproc, networksetup, keychain; Windows: iphlpapi, WinINET registry, certutil): libproc socket
// attribution, system proxy configuration, keychain trust and bundle lookups.
package platform

/*
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <libproc.h>
#include <sys/proc_info.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp_fsm.h>
#include <arpa/inet.h>

typedef struct {
	int pid;
	int fd;
	int family;   // AF_INET / AF_INET6
	int proto;    // IPPROTO_TCP / IPPROTO_UDP
	int state;    // TCP state (TCPS_*), -1 for UDP
	int lport;
	int fport;
	unsigned char laddr[16];
	unsigned char faddr[16];
} nm_sock;

static int nm_fill(nm_sock *o, int pid, int fd, struct socket_fdinfo *si) {
	int fam = si->psi.soi_family;
	if (fam != AF_INET && fam != AF_INET6) return 0;
	struct in_sockinfo *in = NULL;
	int proto = si->psi.soi_protocol;
	o->state = -1;
	if (si->psi.soi_kind == SOCKINFO_TCP) {
		in = &si->psi.soi_proto.pri_tcp.tcpsi_ini;
		o->state = si->psi.soi_proto.pri_tcp.tcpsi_state;
	} else if (si->psi.soi_kind == SOCKINFO_IN) {
		in = &si->psi.soi_proto.pri_in;
	} else {
		return 0;
	}
	o->pid = pid; o->fd = fd; o->family = fam; o->proto = proto;
	o->lport = ntohs((unsigned short)in->insi_lport);
	o->fport = ntohs((unsigned short)in->insi_fport);
	memset(o->laddr, 0, 16); memset(o->faddr, 0, 16);
	if (in->insi_vflag & INI_IPV4) {
		o->family = AF_INET;
		memcpy(o->laddr, &in->insi_laddr.ina_46.i46a_addr4, 4);
		memcpy(o->faddr, &in->insi_faddr.ina_46.i46a_addr4, 4);
	} else {
		o->family = AF_INET6;
		memcpy(o->laddr, &in->insi_laddr.ina_6, 16);
		memcpy(o->faddr, &in->insi_faddr.ina_6, 16);
	}
	return 1;
}

// nm_scan fills out with every inet socket visible to this process.
// Returns the number of sockets written, or -1 on error.
static int nm_scan(nm_sock *out, int max) {
	int npids = proc_listallpids(NULL, 0);
	if (npids <= 0) return -1;
	int *pids = (int*)malloc(sizeof(int) * (npids + 64));
	if (!pids) return -1;
	npids = proc_listallpids(pids, sizeof(int) * (npids + 64));
	if (npids <= 0) { free(pids); return -1; }
	int n = 0;
	for (int i = 0; i < npids && n < max; i++) {
		int pid = pids[i];
		if (pid <= 0) continue;
		int sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, NULL, 0);
		if (sz <= 0) continue;
		struct proc_fdinfo *fds = (struct proc_fdinfo*)malloc(sz + 16 * sizeof(struct proc_fdinfo));
		if (!fds) continue;
		sz = proc_pidinfo(pid, PROC_PIDLISTFDS, 0, fds, sz + 16 * sizeof(struct proc_fdinfo));
		if (sz > 0) {
			int nf = sz / sizeof(struct proc_fdinfo);
			for (int j = 0; j < nf && n < max; j++) {
				if (fds[j].proc_fdtype != PROX_FDTYPE_SOCKET) continue;
				struct socket_fdinfo si;
				int r = proc_pidfdinfo(pid, fds[j].proc_fd, PROC_PIDFDSOCKETINFO, &si, sizeof(si));
				if (r != sizeof(si)) continue;
				if (nm_fill(&out[n], pid, fds[j].proc_fd, &si)) n++;
			}
		}
		free(fds);
	}
	free(pids);
	return n;
}

typedef struct {
	int ppid;
	int uid;
	char name[64];
	char path[4096];
	long long start_sec;
} nm_proc;

static int nm_procinfo(int pid, nm_proc *p) {
	struct proc_bsdinfo bi;
	if (proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &bi, sizeof(bi)) != sizeof(bi)) return -1;
	p->ppid = bi.pbi_ppid;
	p->uid = bi.pbi_uid;
	p->start_sec = bi.pbi_start_tvsec;
	strncpy(p->name, bi.pbi_name[0] ? bi.pbi_name : bi.pbi_comm, sizeof(p->name) - 1);
	p->name[sizeof(p->name)-1] = 0;
	p->path[0] = 0;
	proc_pidpath(pid, p->path, sizeof(p->path));
	return 0;
}
*/
import "C"

import (
	"errors"
	"net/netip"
	"unsafe"
)

const maxSockets = 200000

// ScanSockets lists all inet sockets the kernel reports, with owning pids.
func ScanSockets() ([]Socket, error) {
	buf := make([]C.nm_sock, 16384)
	for {
		n := int(C.nm_scan((*C.nm_sock)(unsafe.Pointer(&buf[0])), C.int(len(buf))))
		if n < 0 {
			return nil, errors.New("libproc: proc_listallpids failed")
		}
		if n == len(buf) && len(buf) < maxSockets {
			buf = make([]C.nm_sock, len(buf)*4)
			continue
		}
		out := make([]Socket, 0, n)
		for i := 0; i < n; i++ {
			s := &buf[i]
			var l, r netip.Addr
			if s.family == C.AF_INET {
				l = netip.AddrFrom4([4]byte{byte(s.laddr[0]), byte(s.laddr[1]), byte(s.laddr[2]), byte(s.laddr[3])})
				r = netip.AddrFrom4([4]byte{byte(s.faddr[0]), byte(s.faddr[1]), byte(s.faddr[2]), byte(s.faddr[3])})
			} else {
				var a, b [16]byte
				for k := 0; k < 16; k++ {
					a[k], b[k] = byte(s.laddr[k]), byte(s.faddr[k])
				}
				l, r = netip.AddrFrom16(a), netip.AddrFrom16(b)
			}
			proto := "tcp"
			if s.proto == C.IPPROTO_UDP {
				proto = "udp"
			}
			out = append(out, Socket{PID: int(s.pid), Proto: proto, LocalIP: l, LocalPort: uint16(s.lport),
				RemoteIP: r, RemotePort: uint16(s.fport), TCPState: int(s.state)})
		}
		return out, nil
	}
}

// ProcInfo returns BSD details for pid.
func ProcInfo(pid int) (Proc, error) {
	var p C.nm_proc
	if C.nm_procinfo(C.int(pid), &p) != 0 {
		return Proc{}, errors.New("proc_pidinfo failed")
	}
	return Proc{PID: pid, PPID: int(p.ppid), UID: int(p.uid), Name: C.GoString(&p.name[0]), Path: C.GoString(&p.path[0]), StartSec: int64(p.start_sec)}, nil
}
