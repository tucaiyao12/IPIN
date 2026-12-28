import os,sys
_here=os.path.dirname(os.path.abspath(__file__))
src=open(os.path.join(_here,'../linux/ipin.c')).read()
def repl(src,old,new,label):
    # A replace with zero hits means linux/ipin.c drifted and
    # the Windows port would silently keep the POSIX code path
    # (e.g. /dev/urandom) while printing "gen ok". Refuse to
    # generate instead of shipping a fake-success port.
    if old not in src:
        sys.exit('gen_win: pattern not found (%s); linux/ipin.c '
                 'changed, update gen_win.py. Not writing '
                 'ipin_win.c.'%label)
    return src.replace(old,new)
def require(src,marker,label):
    if marker not in src:
        sys.exit('gen_win: required marker missing (%s); '
                 'linux/ipin.c changed, update gen_win.py. '
                 'Not writing ipin_win.c.'%label)
head='''/* IPIN Windows shell: thin platform layer over native C core (Winsock). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <direct.h>
#include <wincrypt.h>
#include <dpapi.h>
#include <pthread.h>
#define close closesocket
#define sleep(s) Sleep((s)*1000)
#define strtok_r strtok_s
#define mkdir(p,m) _mkdir(p)
#define chmod(p,m) 0
struct utsname{char nodename[64];char sysname[64];char machine[64];};
static int uname(struct utsname*u){DWORD n=sizeof u->nodename;GetComputerNameA(u->nodename,&n);strcpy(u->sysname,"Windows");strcpy(u->machine,"x86_64");return 0;}
'''
i=src.index('#include "../../core/ipin_core.h"')
src=head+src[i:]
src=repl(src,'f=fopen("/dev/urandom","rb");\n  if(!f||fread(seed,1,32,f)!=32){ fprintf(stderr,"no randomness\\n"); return 1; }\n  fclose(f);',
 '{ HCRYPTPROV hp; if(!CryptAcquireContextA(&hp,0,0,PROV_RSA_FULL,CRYPT_VERIFYCONTEXT)||!CryptGenRandom(hp,32,seed)){fprintf(stderr,"no randomness\\n");return 1;} CryptReleaseContext(hp,0); }',
 'init seed randomness')
# The other randomness sites (seed+nonce, rnd[8]) no longer
# open /dev/urandom inline: they call shell_random(), whose
# _WIN32 branch uses CryptGenRandom. Their old replace
# patterns had zero hits and silently did nothing; require
# the replacement mechanism to still exist instead.
require(src,'static int shell_random(','shell_random helper')
require(src,'#ifdef _WIN32','shell_random _WIN32 branch')
# default home: relative .ipin (Chinese USERPROFILE breaks ANSI fopen)
src=repl(src,'snprintf(HOME_DIR,sizeof HOME_DIR,"%s/.ipin",getenv("HOME")?getenv("HOME"):".");',
 'snprintf(HOME_DIR,sizeof HOME_DIR,".ipin");','HOME_DIR default')
src=repl(src,'int main(int argc,char **argv){',
 'int main(int argc,char **argv){ WSADATA wsa; WSAStartup(MAKEWORD(2,2),&wsa);',
 'main WSAStartup')
# Exactly two /dev/urandom may remain: shell_random/open_tmp #else
# (POSIX) branch, dead code under _WIN32. Any other survivor
# is an unconverted randomness site that would fail at
# runtime on Windows while generation claimed success.
if src.count('/dev/urandom')!=2:
    sys.exit('gen_win: %d /dev/urandom sites remain after '
             'replaces (expected 2, shell_random+open_tmp_excl POSIX branches); '
             'unconverted randomness site. Not writing '
             'ipin_win.c.'%src.count('/dev/urandom'))
open(os.path.join(_here,'ipin_win.c'),'w').write(src)
print('gen ok')
