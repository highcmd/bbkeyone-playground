#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <signal.h>
#include <dirent.h>
#include <errno.h>
#include <time.h>
#include <sys/reboot.h>
#include <sys/syscall.h>
#include <sys/stat.h>

static int kfd=-1;
static void klog(const char *fmt, ...){
    char b[512], t[600]; va_list ap; va_start(ap,fmt);
    int n=vsnprintf(b,sizeof b,fmt,ap); va_end(ap);
    if(kfd<0) kfd=open("/dev/kmsg",O_WRONLY|O_NONBLOCK);
    if(kfd>=0 && n>0){ int m=snprintf(t,sizeof t,"<6>haret-ctl: %s\n",b); if(m>0){ssize_t w=write(kfd,t,m);(void)w;} }
}
static void flog(const char *fmt, ...){
    char b[512]; va_list ap; va_start(ap,fmt); vsnprintf(b,sizeof b,fmt,ap); va_end(ap);
    int f=open("/haret_sd/haret-lineage/hb.log",O_WRONLY|O_CREAT|O_APPEND,0644);
    if(f>=0){ char t[600]; int m=snprintf(t,sizeof t,"%s\n",b); if(m>0){ssize_t w=write(f,t,m);(void)w;} fsync(f); close(f); }
}
static void both(const char *fmt, ...){
    char b[512]; va_list ap; va_start(ap,fmt); vsnprintf(b,sizeof b,fmt,ap); va_end(ap);
    flog("%s",b); klog("%s",b);
}
static char pats[64][64]; static int npats;
static char ctl[32][64]; static int nctl;
static void load_ctl(void){
    FILE *f=fopen("/haret_sd/haret-lineage/ctlstop.txt","r");
    if(!f){ klog("no ctlstop errno=%d",errno); return; }
    char line[128]; nctl=0;
    while(fgets(line,sizeof line,f) && nctl<32){
        char *p=line; while(*p==' '||*p=='\t')p++;
        size_t l=strlen(p); while(l && (p[l-1]=='\n'||p[l-1]=='\r'||p[l-1]==' '||p[l-1]=='\t')) p[--l]=0;
        if(!l||p[0]=='#') continue;
        strncpy(ctl[nctl],p,63); ctl[nctl][63]=0; nctl++;
    }
    fclose(f);
    klog("loaded %d ctlstop names", nctl);
}
static void ctl_tick(void){
    if(nctl<=0) return;
    if(access("/system/bin/setprop", X_OK)!=0) return;
    for(int i=0;i<nctl;i++){
        pid_t p=fork();
        if(p==0){ execl("/system/bin/setprop","setprop","ctl.stop",ctl[i],(char*)0); _exit(127); }
    }
}
static void load_pats(void){
    FILE *f=fopen("/haret_sd/haret-lineage/stoplist.txt","r");
    if(!f){ klog("no stoplist errno=%d",errno); return; }
    char line[128]; npats=0;
    while(fgets(line,sizeof line,f) && npats<64){
        char *p=line; while(*p==' '||*p=='\t')p++;
        size_t l=strlen(p); while(l && (p[l-1]=='\n'||p[l-1]=='\r'||p[l-1]==' '||p[l-1]=='\t')) p[--l]=0;
        if(!l||p[0]=='#') continue;
        strncpy(pats[npats],p,63); pats[npats][63]=0; npats++;
    }
    fclose(f);
    klog("loaded %d stop patterns", npats);
}
static int match(const char *s){
    for(int i=0;i<npats;i++) if(strstr(s,pats[i])) return i+1;
    return 0;
}
static void scan_child(void){
    for(;;){
        DIR *d=opendir("/proc");
        if(d){
            struct dirent *de;
            while((de=readdir(d))){
                if(de->d_name[0]<'0'||de->d_name[0]>'9') continue;
                int pid=atoi(de->d_name); if(pid<=1 || pid==getpid()) continue;
                char path[64], cmd[512];
                snprintf(path,sizeof path,"/proc/%s/cmdline",de->d_name);
                int f=open(path,O_RDONLY); if(f<0) continue;
                int n=read(f,cmd,sizeof cmd-1); close(f);
                if(n<=0) continue;
                cmd[n]=0;
                for(int i=0;i<n;i++) if(cmd[i]==0) cmd[i]=' ';
                if(match(cmd)){
                    char sp[64], sb[128]; int sf; char st = 0;
                    snprintf(sp, sizeof sp, "/proc/%s/stat", de->d_name);
                    sf = open(sp, O_RDONLY);
                    if (sf >= 0) {
                        int sn = read(sf, sb, sizeof sb - 1);
                        close(sf);
                        if (sn > 0) {
                            sb[sn] = 0;
                            char *rp = strrchr(sb, ')');
                            if (rp && rp[1] == ' ') st = rp[2];
                        }
                    }
                    if (st == 'T' || st == 't' || st == 'Z' || st == 'X') continue;
                    if(kill(pid,SIGSTOP)==0) flog("SIGSTOP pid=%d cmd=%s", pid, cmd);
                }
            }
            closedir(d);
        }
        usleep(1000000);
    }
}
static long long mono_ms(void){ struct timespec ts; clock_gettime(CLOCK_MONOTONIC,&ts); return (long long)ts.tv_sec*1000+ts.tv_nsec/1000000; }
int main(int argc,char**argv){
    int limit = argc>1?atoi(argv[1]):75;
    klog("started limit=%ds", limit);
    load_pats();
    load_ctl();
    signal(SIGCHLD, SIG_IGN);
    if(npats>0){ pid_t sc=fork(); if(sc==0){ scan_child(); _exit(0); } }
    long long t0=mono_ms(), last_hb=-100000, last_ctl=-100000;
    for(;;){
        long long now=mono_ms();
        if(now-last_hb>=5000){ last_hb=now; klog("alive t=%llds",(now-t0)/1000); }
        if(now-t0>=2500 && now-t0<=14000 && now-last_ctl>=400){ last_ctl=now; ctl_tick(); }
        if(limit>0 && now-t0>=limit*1000LL){
            klog("auto-reboot at %llds",(now-t0)/1000);
            sync(); sleep(1);
            int r=syscall(SYS_reboot, 0xfee1dead, 672274793, 0x01234567, NULL);
            klog("reboot rc=%d errno=%d", r, errno);
            limit=0;
        }
        usleep(100000);
    }
    return 0;
}
