
#include "ipin_core.h"
#include "ipin_proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static int send_all(int fd,const unsigned char*b,size_t n){
  while(n){ ssize_t w=send(fd,b,n,0); if(w<=0) return 0; b+=w; n-=w; }
  return 1; }
static int recv_all(int fd,unsigned char*b,size_t n){
  while(n){ ssize_t r=recv(fd,b,n,0); if(r<=0) return 0; b+=r; n-=r; }
  return 1; }
int main(int argc,char**argv){
  /* raw <seedfile> <port> <type> <payloadfile>; type 0 = send
     payload file bytes as a whole raw frame (announce replay) */
  FILE*f=fopen(argv[1],"rb"); unsigned char seed[32];
  ipin_identity me; int fd,type=atoi(argv[3]);
  struct sockaddr_in a; unsigned char payload[65536],frame[70000];
  size_t pn,fn; struct timeval tv;
  if(!f||fread(seed,1,32,f)!=32) return 9; fclose(f);
  if(!ipin_identity_from_seed(seed,&me)) return 9;
  f=fopen(argv[4],"rb"); if(!f) return 9;
  pn=fread(payload,1,sizeof payload,f); fclose(f);
  fd=socket(AF_INET,SOCK_STREAM,0);
  memset(&a,0,sizeof a); a.sin_family=AF_INET;
  a.sin_port=htons((unsigned short)atoi(argv[2]));
  inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);
  if(connect(fd,(struct sockaddr*)&a,sizeof a)<0) return 9;
  tv.tv_sec=5; tv.tv_usec=0;
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
  if(type==0){ if(!send_all(fd,payload,pn)) return 9; }
  else { fn=ipin_pack(&me,type,payload,pn,frame,sizeof frame);
         if(!fn||!send_all(fd,frame,fn)) return 9; }
  if(!recv_all(fd,frame,IPIN_FRAME_HEAD)) { printf("NOREPLY\n"); return 0; }
  { size_t pl=((size_t)frame[63]<<24)|((size_t)frame[64]<<16)
             |((size_t)frame[65]<<8)|frame[66];
    if(pl>60000||!recv_all(fd,frame+IPIN_FRAME_HEAD,pl+64)){
      printf("BADREPLY\n"); return 0; }
    { ipin_frame fr;
      if(ipin_unpack(frame,IPIN_FRAME_HEAD+pl+64,&fr))
        printf("%.*s\n",(int)fr.plen,fr.payload);
      else printf("UNVERIFIED\n"); } }
  close(fd); return 0;
}
