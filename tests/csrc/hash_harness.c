#include "win_obf.h"
#include <stdio.h>
int main(int argc,char**argv){
    for(int i=1;i<argc;i++)
        printf("%s %08x %08x\n",argv[i],drmf_hash_ascii(argv[i]),drmf_hash_ascii_upper(argv[i]));
    return 0;
}
