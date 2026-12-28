/* Harness AEAD: enc/dec por stdin. Formato:
   key32 nonce12 aadlen(4 LE) aad[aadlen] resto
   enc: resto=pt  -> ct || tag16 ; dec: resto=tag16||ct -> estado(1B)||pt */
#include "aead.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static unsigned char buf[1<<20];
int main(int argc,char**argv){
    size_t n=fread(buf,1,sizeof(buf),stdin);
    if(argc<2) return 2;
    unsigned char*k=buf,*no=buf+32;
    unsigned int aadlen=buf[44]|(buf[45]<<8)|(buf[46]<<16)|((unsigned)buf[47]<<24);
    unsigned char*aad=buf+48,*rest=aad+aadlen; size_t restlen=n-48-aadlen;
    if(!strcmp(argv[1],"enc")){
        unsigned char*out=malloc(restlen?restlen:1),tag[16];
        drmf_aead_encrypt(k,no,rest,restlen,aad,aadlen,out,tag);
        fwrite(out,1,restlen,stdout); fwrite(tag,1,16,stdout);
    } else {
        unsigned char*tag=rest,*ct=rest+16; size_t ctlen=restlen-16;
        unsigned char*out=malloc(ctlen?ctlen:1);
        int r=drmf_aead_decrypt(k,no,ct,ctlen,aad,aadlen,tag,out);
        unsigned char st=(r==0)?0:1; fwrite(&st,1,1,stdout);
        if(r==0) fwrite(out,1,ctlen,stdout);
    }
    return 0;
}
