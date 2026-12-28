#include "drmf_reveal.h"
#include <stdio.h>
#include <stdlib.h>
int main(int c,char**v){
    if(c<4){fprintf(stderr,"uso: %s cont.drmc key.hex out.bin\n",v[0]);return 2;}
    FILE*f=fopen(v[1],"rb");fseek(f,0,SEEK_END);long n=ftell(f);fseek(f,0,SEEK_SET);
    unsigned char*b=malloc(n); if(fread(b,1,n,f)!=(size_t)n)return 2; fclose(f);
    unsigned char key[32]; FILE*k=fopen(v[2],"r"); char hex[80];
    if(fscanf(k,"%79s",hex)!=1)return 2; fclose(k);
    for(int i=0;i<32;i++){unsigned u;sscanf(hex+2*i,"%2x",&u);key[i]=(unsigned char)u;}
    unsigned char*out=0; size_t ol=0;
    int rc=drmf_reveal(b,n,key,&out,&ol);
    if(rc!=0){fprintf(stderr,"reveal rc=%d\n",rc);return 1;}
    FILE*o=fopen(v[3],"wb");fwrite(out,1,ol,o);fclose(o);return 0;
}
