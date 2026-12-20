/*
 * if_util.c - network interface helpers (C port of app2/lib/methods.py)
 *
 * Covers the interface functions currently implemented in Python with ctypes:
 *
 *   Python (methods.py)        C (this file)
 *   -------------------------  -------------------------
 *   get_interface_names        if_get_names
 *   get_if_index               if_get_index
 *   get_interface_groups       if_get_groups
 *   set_interface_group        if_add_group
 *   create_interface           if_create
 *   destroy_interface          if_destroy
 *   rename_interface           if_rename
 *   move_to_jail               if_move_to_jail
 *   remove_from_jail           if_remove_from_jail
 *   bridge_if                  if_bridge_member
 *   set_ip_address             if_set_ipv4
 *   get_if_flags               if_get_flags
 *   set_if_flag                if_set_flag
 *   clear_if_flag              if_clear_flag
 *
 * Conventions (all functions):
 *   - `s` is an optional AF_INET datagram socket to issue the ioctls on, like
 *     the Python `sock` argument. Pass -1 to have the function open and close
 *     its own socket.
 *   - Return >= 0 on success and -1 on failure with errno set, so callers using
 *     ctypes with use_errno=True can raise OSError(ctypes.get_errno()).
 *   - Interface names longer than IFNAMSIZ-1 fail with ENAMETOOLONG instead of
 *     being silently truncated.
 *   - Functions returning several names write them NUL-separated into the
 *     caller's buffer and return the count; ERANGE means the buffer was too small.
 *
 * Build (FreeBSD):
 *   cc -shared -fPIC -Wall -O2 -o libif_util.so if_util.c
 */

#include <sys/types.h>
#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <sys/sockio.h>

#include <net/ethernet.h>
#include <net/if.h>
#include <net/if_bridgevar.h>
#include <netinet/in.h>
#include <arpa/inet.h>

#include <errno.h>
#include <ifaddrs.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

/* ------------------------------------------------------------------------- */
/* Internal helpers                                                          */
/* ------------------------------------------------------------------------- */

/* Use the caller's socket, or open one and remember to close it. */
static int
sock_get(int s, int *owned)
{
	*owned = 0;
	if (s >= 0)
		return (s);
	s = socket(AF_INET, SOCK_DGRAM, 0);
	if (s >= 0)
		*owned = 1;
	return (s);
}

/* Close a socket we opened without clobbering the errno being reported. */
static void
sock_put(int s, int owned)
{
	int saved;

	if (!owned)
		return;
	saved = errno;
	close(s);
	errno = saved;
}

/* Copy an interface/group name into a fixed IFNAMSIZ field. */
static int
copy_name(char *dst, const char *src)
{
	if (src == NULL || src[0] == '\0') {
		errno = EINVAL;
		return (-1);
	}
	if (strlcpy(dst, src, IFNAMSIZ) >= IFNAMSIZ) {
		errno = ENAMETOOLONG;
		return (-1);
	}
	return (0);
}

static int
ifreq_init(struct ifreq *ifr, const char *name)
{
	memset(ifr, 0, sizeof(*ifr));
	return (copy_name(ifr->ifr_name, name));
}

/* Issue a single ioctl on `s` (or a temporary socket). */
static int
do_ioctl(int s, unsigned long cmd, void *arg)
{
	int owned, ret;

	if ((s = sock_get(s, &owned)) < 0)
		return (-1);
	ret = ioctl(s, cmd, arg);
	sock_put(s, owned);
	return (ret < 0 ? -1 : 0);
}

/* Append `name` to a NUL-separated list in buf. */
static int
list_append(char *buf, size_t buflen, size_t *used, const char *name)
{
	size_t len = strlen(name) + 1;

	if (*used + len > buflen) {
		errno = ERANGE;
		return (-1);
	}
	memcpy(buf + *used, name, len);
	*used += len;
	return (0);
}

static int
list_contains(const char *buf, size_t used, const char *name)
{
	size_t off = 0;

	while (off < used) {
		if (strcmp(buf + off, name) == 0)
			return (1);
		off += strlen(buf + off) + 1;
	}
	return (0);
}

static int
set_sin(struct sockaddr *sa, const char *addr)
{
	struct sockaddr_in *sin = (struct sockaddr_in *)sa;

	memset(sin, 0, sizeof(*sin));
	sin->sin_len = sizeof(*sin);
	sin->sin_family = AF_INET;
	if (inet_pton(AF_INET, addr, &sin->sin_addr) != 1) {
		errno = EINVAL;
		return (-1);
	}
	return (0);
}

/* ------------------------------------------------------------------------- */
/* Listing / lookup                                                          */
/* ------------------------------------------------------------------------- */

/*
 * Names of all interfaces on the system (deduplicated, getifaddrs returns one
 * entry per address). Returns the number of names written to buf.
 */
int
if_get_names(char *buf, size_t buflen)
{
	struct ifaddrs *ifap, *p;
	size_t used = 0;
	int count = 0, ret = 0;

	if (buf == NULL) {
		errno = EINVAL;
		return (-1);
	}
	if (getifaddrs(&ifap) != 0)
		return (-1);

	for (p = ifap; p != NULL; p = p->ifa_next) {
		if (p->ifa_name == NULL || list_contains(buf, used, p->ifa_name))
			continue;
		if (list_append(buf, buflen, &used, p->ifa_name) < 0) {
			ret = -1;
			break;
		}
		count++;
	}

	freeifaddrs(ifap);
	return (ret < 0 ? -1 : count);
}

/* Interface index, or -1 (errno ENXIO) if the interface doesn't exist. */
int
if_get_index(int s, const char *name)
{
	struct ifreq ifr;

	if (ifreq_init(&ifr, name) < 0)
		return (-1);
	if (do_ioctl(s, SIOCGIFINDEX, &ifr) < 0)
		return (-1);
	return (ifr.ifr_index);
}

/*
 * Groups the interface belongs to. Asks the kernel for the required size
 * first, so there is no fixed group limit. Returns the number of groups.
 */
int
if_get_groups(int s, const char *name, char *buf, size_t buflen)
{
	struct ifgroupreq ifgr;
	struct ifg_req *groups = NULL;
	size_t used = 0, i, n;
	int owned, count = 0, ret = -1;

	if (buf == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&ifgr, 0, sizeof(ifgr));
	if (copy_name(ifgr.ifgr_name, name) < 0)
		return (-1);
	if ((s = sock_get(s, &owned)) < 0)
		return (-1);

	/* ifgr_len == 0: the kernel reports the space needed. */
	if (ioctl(s, SIOCGIFGROUP, &ifgr) < 0)
		goto out;
	if (ifgr.ifgr_len == 0) {
		ret = 0;
		goto out;
	}
	if ((groups = calloc(1, ifgr.ifgr_len)) == NULL)
		goto out;
	ifgr.ifgr_groups = groups;
	if (ioctl(s, SIOCGIFGROUP, &ifgr) < 0)
		goto out;

	n = ifgr.ifgr_len / sizeof(struct ifg_req);
	for (i = 0; i < n; i++) {
		if (groups[i].ifgrq_group[0] == '\0')
			continue;
		if (list_append(buf, buflen, &used, groups[i].ifgrq_group) < 0)
			goto out;
		count++;
	}
	ret = count;
out:
	free(groups);
	sock_put(s, owned);
	return (ret);
}

/* Add the interface to a group (e.g. "jailnet"). */
int
if_add_group(int s, const char *name, const char *group)
{
	struct ifgroupreq ifgr;

	memset(&ifgr, 0, sizeof(ifgr));
	if (copy_name(ifgr.ifgr_name, name) < 0 ||
	    copy_name(ifgr.ifgr_group, group) < 0)
		return (-1);
	return (do_ioctl(s, SIOCAIFGROUP, &ifgr));
}

/* ------------------------------------------------------------------------- */
/* Create / destroy / rename                                                 */
/* ------------------------------------------------------------------------- */

/*
 * Clone a new interface from `base` ("bridge", "epair", "bridge5", ...).
 * The kernel-assigned name (e.g. "epair3a") is written to out.
 */
int
if_create(int s, const char *base, char *out, size_t outlen)
{
	struct ifreq ifr;

	if (out == NULL || outlen == 0) {
		errno = EINVAL;
		return (-1);
	}
	if (ifreq_init(&ifr, base) < 0)
		return (-1);
	if (do_ioctl(s, SIOCIFCREATE2, &ifr) < 0)
		return (-1);
	if (strlcpy(out, ifr.ifr_name, outlen) >= outlen) {
		errno = ERANGE;
		return (-1);
	}
	return (0);
}

int
if_destroy(int s, const char *name)
{
	struct ifreq ifr;

	if (ifreq_init(&ifr, name) < 0)
		return (-1);
	return (do_ioctl(s, SIOCIFDESTROY, &ifr));
}

int
if_rename(int s, const char *name, const char *newname)
{
	struct ifreq ifr;
	char newbuf[IFNAMSIZ];

	if (ifreq_init(&ifr, name) < 0 || copy_name(newbuf, newname) < 0)
		return (-1);
	ifr.ifr_data = newbuf;
	return (do_ioctl(s, SIOCSIFNAME, &ifr));
}

/* ------------------------------------------------------------------------- */
/* VNET                                                                      */
/* ------------------------------------------------------------------------- */

/* Move an interface into the vnet of jail `jid`. */
int
if_move_to_jail(int s, const char *name, int jid)
{
	struct ifreq ifr;

	if (ifreq_init(&ifr, name) < 0)
		return (-1);
	ifr.ifr_jid = jid;
	return (do_ioctl(s, SIOCSIFVNET, &ifr));
}

/* Reclaim an interface from jail `jid` back to the host. */
int
if_remove_from_jail(int s, const char *name, int jid)
{
	struct ifreq ifr;

	if (ifreq_init(&ifr, name) < 0)
		return (-1);
	ifr.ifr_jid = jid;
	return (do_ioctl(s, SIOCSIFRVNET, &ifr));
}

/* ------------------------------------------------------------------------- */
/* Flags                                                                     */
/* ------------------------------------------------------------------------- */

/* Combined flags (ifr_flags | ifr_flagshigh << 16) are stored in *flags. */
int
if_get_flags(int s, const char *name, int *flags)
{
	struct ifreq ifr;

	if (flags == NULL) {
		errno = EINVAL;
		return (-1);
	}
	if (ifreq_init(&ifr, name) < 0)
		return (-1);
	if (do_ioctl(s, SIOCGIFFLAGS, &ifr) < 0)
		return (-1);
	*flags = (ifr.ifr_flags & 0xffff) | (ifr.ifr_flagshigh << 16);
	return (0);
}

static int
if_change_flags(int s, const char *name, int set, int clear)
{
	struct ifreq ifr;
	int owned, flags, ret = -1;

	if ((s = sock_get(s, &owned)) < 0)
		return (-1);
	if (if_get_flags(s, name, &flags) < 0)
		goto out;
	flags = (flags | set) & ~clear;

	if (ifreq_init(&ifr, name) < 0)
		goto out;
	ifr.ifr_flags = flags & 0xffff;
	ifr.ifr_flagshigh = flags >> 16;
	if (ioctl(s, SIOCSIFFLAGS, &ifr) < 0)
		goto out;
	ret = 0;
out:
	sock_put(s, owned);
	return (ret);
}

int
if_set_flag(int s, const char *name, int flag)
{
	return (if_change_flags(s, name, flag, 0));
}

int
if_clear_flag(int s, const char *name, int flag)
{
	return (if_change_flags(s, name, 0, flag));
}

/* ------------------------------------------------------------------------- */
/* Bridge / addresses                                                        */
/* ------------------------------------------------------------------------- */

/*
 * Add (add != 0) or remove `member` from `bridge`. As in the Python version,
 * the member is brought up after the change.
 */
int
if_bridge_member(int s, const char *bridge, const char *member, int add)
{
	struct ifdrv ifd;
	struct ifbreq req;
	int owned, ret = -1;

	memset(&ifd, 0, sizeof(ifd));
	memset(&req, 0, sizeof(req));
	if (copy_name(ifd.ifd_name, bridge) < 0 ||
	    copy_name(req.ifbr_ifsname, member) < 0)
		return (-1);

	ifd.ifd_cmd = add ? BRDGADD : BRDGDEL;
	ifd.ifd_len = sizeof(req);
	ifd.ifd_data = &req;

	if ((s = sock_get(s, &owned)) < 0)
		return (-1);
	if (ioctl(s, SIOCSDRVSPEC, &ifd) < 0)
		goto out;
	if (if_set_flag(s, member, IFF_UP) < 0)
		goto out;
	ret = 0;
out:
	sock_put(s, owned);
	return (ret);
}

/*
 * Add an IPv4 address (dotted strings) to an interface and bring it up.
 * broadcast may be NULL.
 */
int
if_set_ipv4(int s, const char *name, const char *addr, const char *netmask,
    const char *broadcast)
{
	struct ifaliasreq ifra;
	int owned, ret = -1;

	if (addr == NULL || netmask == NULL) {
		errno = EINVAL;
		return (-1);
	}
	memset(&ifra, 0, sizeof(ifra));
	if (copy_name(ifra.ifra_name, name) < 0 ||
	    set_sin(&ifra.ifra_addr, addr) < 0 ||
	    set_sin(&ifra.ifra_mask, netmask) < 0)
		return (-1);
	if (broadcast != NULL && broadcast[0] != '\0' &&
	    set_sin(&ifra.ifra_broadaddr, broadcast) < 0)
		return (-1);

	if ((s = sock_get(s, &owned)) < 0)
		return (-1);
	if (ioctl(s, SIOCAIFADDR, &ifra) < 0)
		goto out;
	if (if_set_flag(s, name, IFF_UP) < 0)
		goto out;
	ret = 0;
out:
	sock_put(s, owned);
	return (ret);
}
