// cidr_utils.c

#include <netinet/in.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/cdefs.h>
#include <sys/ioccom.h>
#include <sys/nv_namespace.h>
#include <sys/param.h>
#include <sys/socket.h>
#include <unistd.h>
#include <fcntl.h>
#include <arpa/inet.h>
#include <sys/ioctl.h>
#include <net/pfvar.h>
#include <netpfil/pf/pf.h>
#include <errno.h>
#include <assert.h>

#define NATPASS     1
#define ALLTABLE    -1

typedef struct filter_addr_t{
    uint8_t type;
    char addr[MAXPATHLEN];
} filter_addr;


#if __FreeBSD_version >= 1500000
void nvaddr_to_pfrule_addr(const nvlist_t* nvl, struct pf_rule_addr* addr)
{
	size_t len;
	const void *data;
	const uint64_t* ports;	
	size_t port_count = 0;
	const nvlist_t *addr_wrap, *addr_wrap_addr, *addr_wrap_mask;

	addr->neg = (u_int8_t)nvlist_get_number(nvl, "neg");
	addr->port_op = (u_int8_t)nvlist_get_number(nvl, "port_op");
	ports = nvlist_get_number_array(nvl, "port", &port_count);
	addr->port[0] = (u_int16_t)ports[0];
	addr->port[1] = (u_int16_t)ports[0];
	
	/* 
	Handle Address Part
	*/
	addr_wrap = nvlist_get_nvlist(nvl, "addr");
	addr_wrap_addr = nvlist_get_nvlist(addr_wrap, "addr");
	addr_wrap_mask = nvlist_get_nvlist(addr_wrap, "mask");
	addr->addr.type = (u_int8_t)nvlist_get_number(addr_wrap, "type");
	addr->addr.iflags = (u_int8_t)nvlist_get_number(addr_wrap, "iflags");

	if(addr->addr.type == PF_ADDR_ADDRMASK){
		data = nvlist_get_binary(addr_wrap_addr, "addr", &len);
		assert(len == sizeof(struct pf_addr));
		memcpy(&addr->addr.v.a.addr, data, len);
		len = 0;
		data = nvlist_get_binary(addr_wrap_mask, "addr", &len);
		assert(len == sizeof(struct pf_addr));
		memcpy(&addr->addr.v.a.mask, data, len);
		
	}else if (addr->addr.type == PF_ADDR_TABLE) {
		data = nvlist_get_binary(addr_wrap_addr, "addr", &len);
		assert(len == sizeof(struct pf_addr));
		memcpy(&addr->addr.v.tblname, data, len);
		
	}else if(addr->addr.type == PF_ADDR_DYNIFTL){
		data = nvlist_get_binary(addr_wrap_addr, "addr", &len);
		assert(len == sizeof(struct pf_addr));
		memcpy(&addr->addr.v.ifname, data, len);
	}

}

void nv_pool_to_pf_pool(const nvlist_t* nvl, struct pf_pool* pool)
{
	size_t port_count;
	const uint64_t* ports = nvlist_get_number_array(nvl, "proxy_port", &port_count);
	pool->proxy_port[0] = (u_int16_t)ports[0];
	pool->proxy_port[1] = (u_int16_t)ports[1];
	pool->opts = (u_int8_t)nvlist_get_number(nvl, "opts");
	pool->tblidx = (int)nvlist_get_number(nvl, "tblidx");
}

void nvrule_to_pfrule(nvlist_t* nvl, struct pf_rule* rule)
{
	rule->nr 		= nvlist_get_number(nvl, "nr");
	nvaddr_to_pfrule_addr(nvlist_get_nvlist(nvl, "src"), &rule->src);
	nvaddr_to_pfrule_addr(nvlist_get_nvlist(nvl, "dst"), &rule->dst);
	/* 	4. skip
	 	5. labels
	 	6. label
	 	7. ridentifier */
	memcpy(&rule->ifname, nvlist_get_string(nvl, "ifname"), sizeof(rule->ifname));
	memcpy(&rule->qname, nvlist_get_string(nvl, "qname"), sizeof(rule->qname));
	memcpy(&rule->pqname, nvlist_get_string(nvl, "pqname"), sizeof(rule->pqname));
	/* 	dnpipe
	 	dnrpipe
		dnflags */
	memcpy(&rule->tagname, nvlist_get_string(nvl, "tagname"), sizeof(rule->tagname));
	memcpy(&rule->match_tagname, nvlist_get_string(nvl, "match_tagname"), sizeof(rule->match_tagname));
	memcpy(&rule->overload_tblname, nvlist_get_string(nvl, "overload_tblname"), sizeof(rule->overload_tblname));
	nv_pool_to_pf_pool(nvlist_get_nvlist(nvl, "rpool"), &rule->rpool);
	rule->os_fingerprint = (uint32_t)nvlist_get_number(nvl, "os_fingerprint");
	rule->rtableid = (int)nvlist_get_number(nvl, "rtableid");
	rule->rule_flag = (uint32_t)nvlist_get_number(nvl, "rule_flag");
	rule->action 	= (uint8_t)nvlist_get_number(nvl, "action");
	rule->direction = (uint8_t)nvlist_get_number(nvl, "direction");
	rule->log 		= (uint8_t)nvlist_get_number(nvl, "log");
	rule->logif 	= (uint8_t)nvlist_get_number(nvl, "logif");
	rule->quick 	= (uint8_t)nvlist_get_number(nvl, "quick");
	rule->ifnot 	= (uint8_t)nvlist_get_number(nvl, "ifnot");
	rule->match_tag_not = (uint8_t)nvlist_get_number(nvl, "match_tag_not");
	rule->natpass 	= (uint8_t)nvlist_get_number(nvl, "natpass");
	rule->keep_state = (uint8_t)nvlist_get_number(nvl, "keep_state");
	rule->af 		= (uint32_t)nvlist_get_number(nvl, "af");
	rule->proto 	= (uint8_t)nvlist_get_number(nvl, "proto");
	rule->type 		= (uint8_t)nvlist_get_number(nvl, "type");
	rule->code 		= (uint8_t)nvlist_get_number(nvl, "code");
	rule->flags 	= (uint8_t)nvlist_get_number(nvl, "flags");
	rule->flagset 	= (uint8_t)nvlist_get_number(nvl, "flagset");
	rule->min_ttl 	= (uint8_t)nvlist_get_number(nvl, "min_ttl");
	rule->allow_opts = (uint8_t)nvlist_get_number(nvl, "allow_opts");
	rule->rt 		= (uint8_t)nvlist_get_number(nvl, "rt");
	rule->return_ttl = (uint8_t)nvlist_get_number(nvl, "return_ttl");
	rule->tos 		= (uint8_t)nvlist_get_number(nvl, "tos");
	rule->set_tos 	= (uint8_t)nvlist_get_number(nvl, "set_tos");
	rule->anchor_relative = (uint8_t)nvlist_get_number(nvl, "anchor_relative");
	rule->anchor_wildcard = (uint8_t)nvlist_get_number(nvl, "anchor_wildcard");
	rule->flush 	= (uint8_t)nvlist_get_number(nvl, "flush");
	rule->prio 		= (uint8_t)nvlist_get_number(nvl, "prio");
}


static int
pfctl_do_ioctl(int dev, uint cmd, size_t size, nvlist_t **nvl)
{
	struct pfioc_nv nv;
	void *data;
	size_t nvlen;
	int ret;

	data = nvlist_pack(*nvl, &nvlen);
	if (nvlen > size)
		size = nvlen;

retry:
	nv.data = malloc(size);
	if (nv.data == NULL) {
		ret = ENOMEM;
		goto out;
	}

	memcpy(nv.data, data, nvlen);

	nv.len = nvlen;
	nv.size = size;

	ret = ioctl(dev, cmd, &nv);
    if(ret< 0){
        perror("ioctl_get_rule");

    }
	if (ret == -1 && errno == ENOSPC) {
		size *= 2;
		free(nv.data);
		goto retry;
	}

	nvlist_destroy(*nvl);
	*nvl = NULL;


	if (ret == 0) {
		*nvl = nvlist_unpack(nv.data, nv.len, 0);
        
		if (*nvl == NULL) {
			ret = EIO;
			goto out;
		}
	} else {
		ret = errno;
	}

out:
	free(data);
	free(nv.data);

	return (ret);
}
    
#else
    /* Older FreeBSD */
#endif


int ruleset_exists(int dev, char* anchor, int action )
{
    struct pfioc_ruleset pr={0};
    strlcpy(pr.path, anchor, sizeof(pr.path));
    if(ioctl(dev, DIOCGETRULESETS, &pr)<0)
    {
        perror("DIOCGETRULESETS");
        return  0;
    }
    printf("Anchor %s Exists\n", anchor);
    return 1;
}


int clear_nat_ruleset(int dev, char* anchor)
{
    struct pfioc_trans pt = {0};
    struct pfioc_trans_e pte = {0};
    pt.size = 1;
    pt.esize = sizeof(pte);
    pt.array = &pte;

    pte.rs_num = PF_RULESET_NAT;
    strlcpy(pte.anchor, anchor, sizeof(pte.anchor));
    
    if (ioctl(dev, DIOCXBEGIN, &pt) < 0) {
        perror("DIOCXBEGIN");
        return 1;
    }


    if (ioctl(dev, DIOCXCOMMIT, &pt) < 0) 
    {
        perror("DIOCXCOMMIT");
        return 1;
    }
    return 0;
}

int clear_rdr_ruleset(int dev, char* anchor)
{
    struct pfioc_trans pt = {0};
    struct pfioc_trans_e pte = {0};
    pt.size = 1;
    pt.esize = sizeof(pte);
    pt.array = &pte;

    pte.rs_num = PF_RULESET_RDR;
    strlcpy(pte.anchor, anchor, sizeof(pte.anchor));
    
    if (ioctl(dev, DIOCXBEGIN, &pt) < 0) {
        perror("DIOCXBEGIN");
        return 1;
    }


    if (ioctl(dev, DIOCXCOMMIT, &pt) < 0) 
    {
        perror("DIOCXCOMMIT");
        return 1;
    }
    return 0;
}

int clear_pass_ruleset(int dev, char* anchor)
{
    struct pfioc_trans pt = {0};
    struct pfioc_trans_e pte = {0};
    pt.size = 1;
    pt.esize = sizeof(pte);
    pt.array = &pte;

    pte.rs_num = PF_RULESET_FILTER;
    strlcpy(pte.anchor, anchor, sizeof(pte.anchor));
    
    if (ioctl(dev, DIOCXBEGIN, &pt) < 0) {
        perror("DIOCXBEGIN");
        return 1;
    }


    if (ioctl(dev, DIOCXCOMMIT, &pt) < 0) 
    {
        perror("DIOCXCOMMIT");
        return 1;
    }
    return 0;
}

/*
* Clear rdr ruleset under `anchor`
*/
int clear_ruleset(int dev, char* anchor)
{
    printf("Clearing nat ruleset\n");
    clear_nat_ruleset(dev, anchor);
    printf("Clearing rdr ruleset\n");
    clear_rdr_ruleset(dev, anchor);
    printf("Clearing pass ruleset\n");
    clear_pass_ruleset(dev, anchor);
    printf("Ruleset %s cleared succesfully\n", anchor);
    return 0;
}


int fill_pf_addr_and_mask(const char* cidr_str, struct pf_addr_wrap* out) 
{
    char ip_str[INET6_ADDRSTRLEN];
    int prefix = -1, i =0, is_ipv6;
    uint32_t mask; const char* slash;

    if (!cidr_str || !out) return -1;
    slash = strchr(cidr_str, '/');

    if (slash) 
    {
        size_t len = slash - cidr_str;
        if (len >= sizeof(ip_str)) return -1;
        strncpy(ip_str, cidr_str, len);
        ip_str[len] = '\0';
        prefix = atoi(slash + 1);
    } else 
    {
        strncpy(ip_str, cidr_str, sizeof(ip_str) - 1);
        ip_str[sizeof(ip_str) - 1] = '\0';
        prefix = strchr(ip_str, ':') ? 128 : 32;
    }

    is_ipv6 = strchr(ip_str, ':') != NULL;

    if (is_ipv6) 
    {
        if (inet_pton(AF_INET6, ip_str, &out->v.a.addr.v6) != 1) 
        {
            fprintf(stderr, "Invalid IPv6 address: %s\n", ip_str);
            return -1;
        }

        memset(&out->v.a.mask.v6, 0, sizeof(struct in6_addr));
        for (i = 0; i < 16; ++i) 
        {
            if (prefix >= 8) {
                out->v.a.mask.addr8[i] = 0xFF;
                prefix -= 8;
            } else if (prefix > 0) {
                out->v.a.mask.addr8[i] = (0xFF << (8 - prefix)) & 0xFF;
                prefix = 0;
            } else {
                out->v.a.mask.addr8[i] = 0x00;
            }
        }

    } else 
    {
        if (inet_pton(AF_INET, ip_str, &out->v.a.addr.v4) != 1) {
            fprintf(stderr, "Invalid IPv4 address: %s\n", ip_str);
            return -1;
        }

        mask = (prefix == 0) ? 0 : (~0U << (32 - prefix));
        out->v.a.mask.v4.s_addr = htonl(mask);
        out->iflags = 1;
    }
    return 0;
}


int add_rdr_rule_generic(int dev, char* if_name, char* anchor, filter_addr* src, int src_port, filter_addr* dst, int dst_port,
                char** rdr, int rdr_count, int d_port, int proto)
{
    struct pfioc_pooladdr paddr = {0};
    struct pfioc_trans pt = {0};
    struct pfioc_rule pr = {0};
    struct pfioc_trans_e pte = {0};
    struct pf_rule *r;
    int i=0, neg=0, pool_ticket;
    pt.size = 1;
    pt.esize = sizeof(pte);
    pt.array = &pte;

    pte.rs_num = PF_RULESET_RDR;
    strlcpy(pte.anchor, anchor, sizeof(pte.anchor));
    
    if (ioctl(dev, DIOCXBEGIN, &pt) < 0) {
        perror("DIOCXBEGIN");
        return 1;
    }

    memset(&paddr, 0, sizeof(struct pfioc_pooladdr));
    strlcpy(paddr.anchor, anchor, sizeof(paddr.anchor));
    if (ioctl(dev, DIOCBEGINADDRS, &paddr) < 0) {
        perror("DIOCBEGINADDRS");
        return 1;
    }

    pool_ticket = paddr.ticket;

    for(i=0;  i<rdr_count; i++)
    {
        paddr.af = AF_INET;
        paddr.ticket = pool_ticket;
        paddr.addr.addr.type = PF_ADDR_ADDRMASK;
        if (fill_pf_addr_and_mask(rdr[i], &paddr.addr.addr) < 0) {
            fprintf(stderr, "Failed to parse rdr address\n");
            return 1;
        }
    

        if (ioctl(dev, DIOCADDADDR, &paddr) < 0) {
            perror("DIOCADDADDR");
            return 1;
        }    
    }
    
    pr.ticket = pte.ticket;
    pr.pool_ticket = paddr.ticket;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    
    r            = &pr.rule;
    r->action    = PF_RDR ;
    r->af        = AF_INET;
    r->proto     = proto;
    r->direction = PF_INOUT;
    r->natpass   = NATPASS;
    r->rtableid  = ALLTABLE;
    
    
    if(if_name && strnlen(if_name, sizeof(r->ifname))>0)
    {
        if(if_name[0] == '!'){
            strlcpy(r->ifname, if_name+1, sizeof(r->ifname)-1);
            r->ifnot = 1;
        }else{
            strlcpy(r->ifname, if_name, sizeof(r->ifname));
        }
    }

    if(dst_port >0)
    {
        
        r->dst.port_op = PF_OP_EQ;
        r->dst.port[0] = htons(dst_port);  
    }
    else{
        r->dst.port_op = PF_OP_NONE;        
    }
    
    if(src_port >0)
    {
        r->src.port_op = PF_OP_EQ;
        r->src.port[0] = htons(src_port);  
    }
    else{
        r->src.port_op = PF_OP_NONE;        
    }
    
    r->rpool.proxy_port[0] = d_port; 
    r->rpool.opts          = PF_POOL_ROUNDROBIN;              


    neg = 0;
    if(src != NULL)
    {
        if(src->addr[0] == '!')
            neg=1;
        printf("Src -addr: %s\nNeg = %d\nSrcAddr: %s\n", src->addr+neg, neg, src->addr);
        if(src->type == PF_ADDR_ADDRMASK)
        {
            
            if (fill_pf_addr_and_mask(src->addr+neg, &r->src.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->src.addr.type = PF_ADDR_ADDRMASK;
            r->src.neg = neg;
        }
        else if (src->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->src.addr.v.ifname, src->addr+neg, sizeof(r->src.addr.v.ifname));
            r->src.addr.type = PF_ADDR_DYNIFTL;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else if(src->type == PF_ADDR_TABLE){
            strlcpy(r->src.addr.v.tblname, src->addr+neg, sizeof(r->src.addr.v.tblname));
            r->src.addr.type = PF_ADDR_TABLE;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -11;
        }    
    }

    neg = 0;
    if(dst != NULL)
    {
        if(dst->addr[0] == '!')
            neg =1;

        if(dst->type == PF_ADDR_ADDRMASK)
        {
            if (fill_pf_addr_and_mask(dst->addr+neg, &r->dst.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->dst.addr.type = PF_ADDR_ADDRMASK;
            r->dst.neg = neg;
        }
        else if (dst->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->dst.addr.v.ifname, dst->addr+neg, sizeof(r->dst.addr.v.ifname));
            r->dst.addr.type = PF_ADDR_DYNIFTL;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else if(dst->type == PF_ADDR_TABLE){
            strlcpy(r->dst.addr.v.tblname, dst->addr+neg, sizeof(r->dst.addr.v.tblname));
            r->dst.addr.type = PF_ADDR_TABLE;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -1;
        }    
    }
    
    if (ioctl(dev, DIOCADDRULE, &pr) < 0) 
    {
        perror("DIOCADDRULE");
        return 1;
    }

    if (ioctl(dev, DIOCXCOMMIT, &pt) < 0) 
    {
        perror("DIOCXCOMMIT");
        return 1;
    }
    printf("Rule Added Succesfully\n");
    return 0;
}


int append_rdr_rule_generic(int dev, char* if_name, char* anchor, filter_addr* src, int src_port, filter_addr* dst, int dst_port,
                char** rdr, int rdr_count, int d_port, int proto, int quick)
{
    struct pfioc_rule pr;
    u_int32_t ticket, pool_ticket;
    struct pf_rule* r;
    struct pfioc_pooladdr paddr = {0};
    int i=0, neg=0;

    if(!ruleset_exists(dev, anchor, PF_RDR)){
        return add_rdr_rule_generic(dev, if_name, anchor, src, src_port, dst, dst_port, rdr, rdr_count, d_port, proto);
    }
    memset(&pr, 0, sizeof(pr));
    pr.action = PF_CHANGE_GET_TICKET;
    pr.rule.action = PF_RDR;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) 
    {
        perror("ioctl get ticket");
        printf("Ruleset Doesn't Exists\n");
        return -1;
    }

    ticket = pr.ticket;
    memset(&paddr, 0, sizeof(struct pfioc_pooladdr));
    strlcpy(paddr.anchor, anchor, sizeof(paddr.anchor));
    paddr.action = PF_RDR;
    if (ioctl(dev, DIOCBEGINADDRS, &paddr) < 0) 
    {
        perror("DIOCBEGINADDRS");
        return 1;
    }

    pool_ticket = paddr.ticket;
    for(i=0;  i<rdr_count; i++)
    {
        paddr.af = AF_INET;
        paddr.ticket = pool_ticket;
        paddr.addr.addr.type = PF_ADDR_ADDRMASK;
        if (fill_pf_addr_and_mask(rdr[i], &paddr.addr.addr) < 0) {
            fprintf(stderr, "Failed to parse rdr address\n");
            return 1;
        }
    

        if (ioctl(dev, DIOCADDADDR, &paddr) < 0) {
            perror("DIOCADDADDR");
            return 1;
        }    
    }

    
    pr.ticket = ticket;
    pr.pool_ticket = pool_ticket;
    pr.action = PF_CHANGE_ADD_TAIL;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));

    r = &pr.rule;
    r->action = PF_RDR ;
    r->af = AF_INET;
    r->proto = proto;
    r->direction = PF_INOUT;
    r->natpass = 1;
    r->rtableid = -1;
    r->quick = quick;


    if(if_name && strnlen(if_name, sizeof(r->ifname))>0)
    {
        if(if_name[0] == '!'){
            strlcpy(r->ifname, if_name+1, sizeof(r->ifname)-1);
            r->ifnot = 1;
        }else{
            strlcpy(r->ifname, if_name, sizeof(r->ifname));
        }
    }
    

    if(dst_port >0)
    {
        r->dst.port_op = PF_OP_EQ;
        r->dst.port[0] = htons(dst_port);  
    }
    else{
        r->dst.port_op = PF_OP_NONE;        
    }
    
    if(src_port >0)
    {
        r->src.port_op = PF_OP_EQ;
        r->src.port[0] = htons(src_port);  
    }
    else{
        r->src.port_op = PF_OP_NONE;        
    }
    
    r->rpool.proxy_port[0] = d_port; 
    r->rpool.opts          = PF_POOL_ROUNDROBIN;              

    neg = 0;
    if(src != NULL)
    {
        if(src->addr[0] == '!')
            neg=1;
        printf("Src -addr: %s\nNeg = %d\nSrcAddr: %s\n", src->addr+neg, neg, src->addr);
        if(src->type == PF_ADDR_ADDRMASK)
        {
            
            if (fill_pf_addr_and_mask(src->addr+neg, &r->src.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->src.addr.type = PF_ADDR_ADDRMASK;
            r->src.neg = neg;
        }
        else if (src->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->src.addr.v.ifname, src->addr+neg, sizeof(r->src.addr.v.ifname));
            r->src.addr.type = PF_ADDR_DYNIFTL;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else if(src->type == PF_ADDR_TABLE){
            strlcpy(r->src.addr.v.tblname, src->addr+neg, sizeof(r->src.addr.v.tblname));
            r->src.addr.type = PF_ADDR_TABLE;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -11;
        }    
    }

    neg = 0;
    if(dst != NULL)
    {
        if(dst->addr[0] == '!')
            neg =1;

        if(dst->type == PF_ADDR_ADDRMASK)
        {
            if (fill_pf_addr_and_mask(dst->addr+neg, &r->dst.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->dst.addr.type = PF_ADDR_ADDRMASK;
            r->dst.neg = neg;
        }
        else if (dst->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->dst.addr.v.ifname, dst->addr+neg, sizeof(r->dst.addr.v.ifname));
            r->dst.addr.type = PF_ADDR_DYNIFTL;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else if(dst->type == PF_ADDR_TABLE){
            strlcpy(r->dst.addr.v.tblname, dst->addr+neg, sizeof(r->dst.addr.v.tblname));
            r->dst.addr.type = PF_ADDR_TABLE;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -1;
        }    
    }
    
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) {
        perror("ioctl add_rule");
        return 1;
    }

    printf("Rule appended successfully.\n");
    return 0;
}

int remove_nth_rule(int dev, int r_num, char* anchor, int action)
{
    struct pfioc_rule pr;

    memset(&pr, 0, sizeof(pr));
    pr.action = PF_CHANGE_GET_TICKET;
    pr.rule.action = action;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) 
    {
        perror("ioctl get ticket");
        return -1;
    }

    
    pr.action = PF_CHANGE_REMOVE;
    pr.rule.action = action;
    pr.nr = r_num;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) 
    {
        perror("ioctl change remove");
        return -1;
    }
    return 0;
}


int remove_rdr_port_rule(int dev, char* anchor, int port, int proto)
{

#if __FreeBSD_version >= 1500000
    nvlist_t* nvl;
#endif
    struct pfioc_rule pr;
    u_int32_t ticket;
    int i=0, total=0, pos=0;
    int rule_positions[16];

    if(!ruleset_exists(dev, anchor, PF_RDR)){
        printf("Warning: Ruleset Doesn't Exist\n");
        
        return 0;
    }

    pr.rule.action = PF_RDR;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if(ioctl(dev, DIOCGETRULES, &pr) < 0){
        perror("DIOCGETRULES");
        return -1;
    }
    total = pr.nr;
    printf("Total Rules: %d\n", total);
    for(i=0; i< total; i++)
    {

        pr.rule.action = PF_RDR;
        strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
        pr.nr = i;
        ticket = pr.ticket;

#if __FreeBSD_version >= 1500000
        nvl = nvlist_create(0);
        nvlist_add_number(nvl, "ruleset", PF_RDR);   // main ruleset
        nvlist_add_number(nvl, "ticket", ticket);     // usually 0 for read
        nvlist_add_number(nvl, "nr", i);         // rule index
        nvlist_add_string(nvl, "anchor", anchor);    // no anchor

        if (pfctl_do_ioctl(dev, DIOCGETRULENV, 8192, &nvl) != 0) {
            perror("DIOCGETRULENV");
            nvlist_destroy(nvl);
            return 1;
        }

        
        memset(&pr.rule, 0, sizeof(pr.rule));
        nvrule_to_pfrule((nvlist_t*)nvlist_get_nvlist(nvl, "rule"), &pr.rule);
        nvlist_destroy(nvl);

#else
        if(ioctl(dev, DIOCGETRULE, &pr) < 0){
            perror("DIOCGETRULE");
            return -1;
        }
#endif
        printf("%d: %d: %d\n", i, ntohs(pr.rule.dst.port[0]), pr.rule.proto);
        if(pr.rule.dst.port[0] == htons(port) && pr.rule.proto == proto){
            printf("Found Rule at %d\n", i);
            rule_positions[pos++] = i;
        }
    }
    if(total == pos){
        printf("Total == nr\nClearing Ruleset\n");
        return clear_ruleset(dev, anchor);
    }
    
    for(i=0; i< pos; i++){
        printf("Matching Rule found at: %d ", rule_positions[i]);
        if(remove_nth_rule(dev, rule_positions[i]-i, anchor, PF_RDR)<0){
            printf("Failed to clear rule\n");
            return -1;
        }
    }
    return 0;
}

int add_nat_rule_generic(int dev, char* if_name, char* anchor, filter_addr* src, int src_port, filter_addr* dst, int dst_port,
                char** rdr, int rdr_count, int d_port, int proto)
{
    struct pfioc_pooladdr paddr = {0};
    struct pfioc_trans pt = {0}; 
    struct pfioc_rule pr = {0};
    struct pfioc_trans_e pte = {0};
    struct pf_rule *r;
    int i=0, neg=0;
    pt.size = 1;
    pt.esize = sizeof(pte);
    pt.array = &pte;

    pte.rs_num = PF_RULESET_NAT;
    strlcpy(pte.anchor, anchor, sizeof(pte.anchor));
    
    if (ioctl(dev, DIOCXBEGIN, &pt) < 0) {
        perror("DIOCXBEGIN");
        return 1;
    }

    
    if (ioctl(dev, DIOCBEGINADDRS, &paddr) < 0) {
        perror("DIOCBEGINADDRS");
        return 1;
    }

    for(i=0;  i<rdr_count; i++)
    {
        paddr.af = AF_INET;
        paddr.addr.addr.type = PF_ADDR_DYNIFTL;
        strlcpy(paddr.addr.addr.v.ifname, rdr[i], sizeof(paddr.addr.addr.v.ifname));
        paddr.addr.addr.v.a.mask.v4.s_addr = 0xffffffff;


        if (ioctl(dev, DIOCADDADDR, &paddr) < 0) {
            perror("DIOCADDADDR");
            return 1;
        }    
    }
    
    pr.ticket = pte.ticket;
    pr.pool_ticket = paddr.ticket;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    
    r            = &pr.rule;
    r->action    = PF_NAT ;
    r->af        = AF_INET;
    r->proto     = proto;
    r->direction = PF_INOUT;
    r->rtableid  = ALLTABLE;
    
    
    if(if_name && strnlen(if_name, sizeof(r->ifname))>0)
    {
        if(if_name[0] == '!'){
            strlcpy(r->ifname, if_name+1, sizeof(r->ifname)-1);
            r->ifnot = 1;
        }else{
            strlcpy(r->ifname, if_name, sizeof(r->ifname));
        }
    }

    if(dst_port >0)
    {
        
        r->dst.port_op = PF_OP_EQ;
        r->dst.port[0] = htons(dst_port);  
    }
    else{
        r->dst.port_op = PF_OP_NONE;        
    }
    
    if(src_port >0)
    {
        r->src.port_op = PF_OP_EQ;
        r->src.port[0] = htons(src_port);  
    }
    else{
        r->src.port_op = PF_OP_NONE;        
    }
    
    r->rpool.proxy_port[0] = 50001;
    r->rpool.proxy_port[1] = 65535;
    r->rpool.opts          = PF_POOL_ROUNDROBIN;              


    neg = 0;
    if(src != NULL)
    {
        if(src->addr[0] == '!')
            neg=1;
        printf("Src -addr: %s\nNeg = %d\nSrcAddr: %s\n", src->addr+neg, neg, src->addr);
        if(src->type == PF_ADDR_ADDRMASK)
        {
            
            if (fill_pf_addr_and_mask(src->addr+neg, &r->src.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->src.addr.type = PF_ADDR_ADDRMASK;
            r->src.neg = neg;
        }
        else if (src->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->src.addr.v.ifname, src->addr+neg, sizeof(r->src.addr.v.ifname));
            r->src.addr.type = PF_ADDR_DYNIFTL;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else if(src->type == PF_ADDR_TABLE){
            strlcpy(r->src.addr.v.tblname, src->addr+neg, sizeof(r->src.addr.v.tblname));
            r->src.addr.type = PF_ADDR_TABLE;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -11;
        }    
    }

    neg = 0;
    if(dst != NULL)
    {
        if(dst->addr[0] == '!')
            neg =1;

        if(dst->type == PF_ADDR_ADDRMASK)
        {
            if (fill_pf_addr_and_mask(dst->addr+neg, &r->dst.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->dst.addr.type = PF_ADDR_ADDRMASK;
            r->dst.neg = neg;
        }
        else if (dst->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->dst.addr.v.ifname, dst->addr+neg, sizeof(r->dst.addr.v.ifname));
            r->dst.addr.type = PF_ADDR_DYNIFTL;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else if(dst->type == PF_ADDR_TABLE){
            strlcpy(r->dst.addr.v.tblname, dst->addr+neg, sizeof(r->dst.addr.v.tblname));
            r->dst.addr.type = PF_ADDR_TABLE;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -1;
        }    
    }
    
    if (ioctl(dev, DIOCADDRULE, &pr) < 0) 
    {
        perror("DIOCADDRULE");
        return 1;
    }

    if (ioctl(dev, DIOCXCOMMIT, &pt) < 0) 
    {
        perror("DIOCXCOMMIT");
        return 1;
    }
    printf("Rule Added Succesfully\n");
    return 0;
}


int remove_nat_port_rule(int dev, char* anchor, int port, int proto)
{
#if __FreeBSD_version >= 1500000
    nvlist_t* nvl;
#endif
    struct pfioc_rule pr;
    u_int32_t ticket;
    int i=0, total=0, pos=0;
    int rule_positions[16];

    if(!ruleset_exists(dev, anchor, PF_NAT)){
        printf("Warning: Ruleset Doesn't Exist\n");
        return 0;
    }

    pr.rule.action = PF_NAT;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if(ioctl(dev, DIOCGETRULES, &pr) < 0){
        perror("DIOCGETRULES");
        return -1;
    }
    total = pr.nr;
    printf("Total Rules: %d\n", total);
    for(i=0; i< total; i++)
    {
        pr.rule.action = PF_NAT;
        strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
        pr.nr = i;
        ticket = pr.ticket;

#if __FreeBSD_version >= 1500000
        nvl = nvlist_create(0);
        nvlist_add_number(nvl, "ruleset", PF_NAT);   // main ruleset
        nvlist_add_number(nvl, "ticket", ticket);     // usually 0 for read
        nvlist_add_number(nvl, "nr", i);         // rule index
        nvlist_add_string(nvl, "anchor", anchor);    // no anchor

        if (pfctl_do_ioctl(dev, DIOCGETRULENV, 8192, &nvl) != 0) {
            perror("ioctl");
            nvlist_destroy(nvl);
            return 1;
        }

        
        memset(&pr.rule, 0, sizeof(pr.rule));
        nvrule_to_pfrule((nvlist_t*)nvlist_get_nvlist(nvl, "rule"), &pr.rule);
        nvlist_destroy(nvl);

#else
        if(ioctl(dev, DIOCGETRULE, &pr) < 0){
            perror("DIOCGETRULE");
            return -1;
        }
#endif

        printf("%d: %d: %d\n", i, ntohs(pr.rule.dst.port[0]), pr.rule.proto);
        if(pr.rule.dst.port[0] == htons(port) && pr.rule.proto == proto){
            printf("Found Rule at %d\n", i);
            rule_positions[pos++] = i;
        }
    }
    if(total == pos){
        printf("Total == nr\nClearing Ruleset\n");
        return clear_nat_ruleset(dev, anchor);
    }
    
    for(i=0; i< pos; i++){
        printf("Matching Rule found at: %d ", rule_positions[i]);
        if(remove_nth_rule(dev, rule_positions[i]-i, anchor, PF_NAT)<0){
            printf("Failed to clear rule\n");
            return -1;
        }
    }
    return 0;
}


int append_nat_rule_generic(int dev, char* if_name, char* anchor, filter_addr* src, int src_port, filter_addr* dst, int dst_port,
                char** rdr, int rdr_count, int d_port, int proto, int quick)
{
    struct pfioc_rule pr;
    u_int32_t ticket, pool_ticket;
    struct pf_rule* r;
    struct pfioc_pooladdr paddr = {0};
    int i=0, neg=0;

    if(!ruleset_exists(dev, anchor, PF_NAT)){
        return add_nat_rule_generic(dev, if_name, anchor, src, src_port, dst, dst_port, rdr, rdr_count, d_port, proto);
    }
    memset(&pr, 0, sizeof(pr));
    pr.action = PF_CHANGE_GET_TICKET;
    pr.rule.action = PF_NAT;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) 
    {
        perror("ioctl get ticket");
        printf("Ruleset Doesn't Exists\n");
        return -1;
    }

    ticket = pr.ticket;
    memset(&paddr, 0, sizeof(struct pfioc_pooladdr));
    strlcpy(paddr.anchor, anchor, sizeof(paddr.anchor));
    if (ioctl(dev, DIOCBEGINADDRS, &paddr) < 0) 
    {
        perror("DIOCBEGINADDRS");
        return 1;
    }

    pool_ticket = paddr.ticket;
    for(i=0;  i<rdr_count; i++)
    {
        paddr.af = AF_INET;
        paddr.addr.addr.type = PF_ADDR_DYNIFTL;
        strlcpy(paddr.addr.addr.v.ifname, rdr[i], sizeof(paddr.addr.addr.v.ifname));
        paddr.addr.addr.v.a.mask.v4.s_addr = 0xffffffff;
        

        if (ioctl(dev, DIOCADDADDR, &paddr) < 0) {
            perror("DIOCADDADDR");
            return 1;
        }    
    }

    
    pr.ticket = ticket;
    pr.pool_ticket = pool_ticket;
    pr.action = PF_CHANGE_ADD_TAIL;
    strlcpy(pr.anchor, anchor, sizeof(pr.anchor));

    r = &pr.rule;
    r->action = PF_NAT;
    r->af = AF_INET;
    r->proto = proto;
    r->direction = PF_INOUT;
    r->rtableid = -1;
    r->quick = quick;


    if(if_name && strnlen(if_name, sizeof(r->ifname))>0)
    {
        if(if_name[0] == '!'){
            strlcpy(r->ifname, if_name+1, sizeof(r->ifname)-1);
            r->ifnot = 1;
        }else{
            strlcpy(r->ifname, if_name, sizeof(r->ifname));
        }
    }
    

    if(dst_port >0)
    {
        r->dst.port_op = PF_OP_EQ;
        r->dst.port[0] = htons(dst_port);  
    }
    else{
        r->dst.port_op = PF_OP_NONE;        
    }
    
    if(src_port >0)
    {
        r->src.port_op = PF_OP_EQ;
        r->src.port[0] = htons(src_port);  
    }
    else{
        r->src.port_op = PF_OP_NONE;        
    }
    
    r->rpool.proxy_port[0] = 50001; 
    r->rpool.proxy_port[1] = 65535; 
    r->rpool.opts          = PF_POOL_ROUNDROBIN;              

    neg = 0;
    if(src != NULL)
    {
        if(src->addr[0] == '!')
            neg=1;
        printf("Src -addr: %s\nNeg = %d\nSrcAddr: %s\n", src->addr+neg, neg, src->addr);
        if(src->type == PF_ADDR_ADDRMASK)
        {
            
            if (fill_pf_addr_and_mask(src->addr+neg, &r->src.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->src.addr.type = PF_ADDR_ADDRMASK;
            r->src.neg = neg;
        }
        else if (src->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->src.addr.v.ifname, src->addr+neg, sizeof(r->src.addr.v.ifname));
            r->src.addr.type = PF_ADDR_DYNIFTL;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else if(src->type == PF_ADDR_TABLE){
            strlcpy(r->src.addr.v.tblname, src->addr+neg, sizeof(r->src.addr.v.tblname));
            r->src.addr.type = PF_ADDR_TABLE;
            r->src.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->src.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -11;
        }    
    }

    neg = 0;
    if(dst != NULL)
    {
        if(dst->addr[0] == '!')
            neg =1;

        if(dst->type == PF_ADDR_ADDRMASK)
        {
            if (fill_pf_addr_and_mask(dst->addr+neg, &r->dst.addr) < 0) {
                fprintf(stderr, "Failed to parse rdr address\n");
                return -1;
            }        
            r->dst.addr.type = PF_ADDR_ADDRMASK;
            r->dst.neg = neg;
        }
        else if (dst->type == PF_ADDR_DYNIFTL) {
            strlcpy(r->dst.addr.v.ifname, dst->addr+neg, sizeof(r->dst.addr.v.ifname));
            r->dst.addr.type = PF_ADDR_DYNIFTL;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else if(dst->type == PF_ADDR_TABLE){
            strlcpy(r->dst.addr.v.tblname, dst->addr+neg, sizeof(r->dst.addr.v.tblname));
            r->dst.addr.type = PF_ADDR_TABLE;
            r->dst.addr.v.a.mask.v4.s_addr = 0xffffffff;
            r->dst.neg = neg;
        }
        else{
            printf("Invalid Address type\n");
            return -1;
        }    
    }
    
    if (ioctl(dev, DIOCCHANGERULE, &pr) < 0) {
        perror("ioctl add_rule");
        return 1;
    }

    printf("Rule appended successfully.\n");
    return 0;
}

int enable(int dev)
{
    if(ioctl(dev, DIOCSTART, (void*)0) < 0){
        perror("DIOCSTART");
        return -1;
    }
    return 0;
}

int disable(int dev)
{
    if(ioctl(dev, DIOCSTOP, (void*)0) < 0){
        perror("DIOCSTOP");
        return -1;
    }
    return 0;
}