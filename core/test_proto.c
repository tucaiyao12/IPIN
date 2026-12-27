#include "ipin_proto.h"
#include <stdio.h>
#include <string.h>
int main(void){
  unsigned char seed[32]; ipin_identity me; ipin_frame f;
  unsigned char buf[1024]; size_t n; const char *msg="tutu-pc\n192.168.1.5\nstore,compute";
  memset(seed,7,32);
  ipin_identity_from_seed(seed,&me);
  n=ipin_pack(&me,IPIN_MSG_REGISTER,(const unsigned char*)msg,strlen(msg),buf,sizeof buf);
  printf("frame len: %zu\n",n);
  {int ok=ipin_unpack(buf,n,&f);
  printf("unpack ok: %d type=%d sender_match=%d payload_match=%d\n",
    ok,f.type,!strcmp(f.sender,me.id),
    f.plen==strlen(msg)&&!memcmp(f.payload,msg,f.plen));}
  buf[IPIN_FRAME_HEAD]^=1; /* tamper payload */
  printf("tampered rejected: %d\n",!ipin_unpack(buf,n,&f));
  buf[IPIN_FRAME_HEAD]^=1; buf[5]=IPIN_MSG_QUERY; /* tamper type */
  printf("type-tamper rejected: %d\n",!ipin_unpack(buf,n,&f));
  return 0;
}
