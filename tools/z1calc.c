#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
int main(int argc,char**argv){
    if(argc<2) return 1;
    uint64_t a=argc>2?strtoull(argv[2],0,16):0, b=argc>3?strtoull(argv[3],0,16):0;
    uint64_t r=0;
    if(!strcmp(argv[1],"add")) r=a+b;
    else if(!strcmp(argv[1],"sub")) r=a-b;
    else if(!strcmp(argv[1],"and")) r=a&b;
    else return 1;
    printf("%llx\n",(unsigned long long)r);
    return 0;
}
