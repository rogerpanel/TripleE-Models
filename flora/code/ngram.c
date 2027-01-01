/* stdin: sysdig text (time_ns container tid direction category call ...). args: t0 out. Six-call sequences per thread, presence per 5 s window. */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#define NW 512
static char *cn[4096],*sn[1024]; static int nc,ns;
static uint64_t h64(const char*s,int n){uint64_t h=1469598103934665603ULL;for(int i=0;i<n;i++)h=(h^(uint8_t)s[i])*1099511628211ULL;return h;}
static int id(char**T,int*n,int max,int16_t*H,int hs,const char*s,int l){uint64_t p=h64(s,l)&(hs-1);while(H[p]){char*q=T[H[p]-1];if(!strncmp(q,s,l)&&!q[l])return H[p]-1;p=(p+1)&(hs-1);}if(*n>=max)exit(3);T[*n]=strndup(s,l);H[p]=++*n;return *n-1;}
typedef struct{uint64_t k,g;int n;}Th; typedef struct{uint64_t g;int32_t c;uint8_t b[NW/8];}Ng;
static uint64_t mix(uint64_t x){x^=x>>31;x*=0x9E3779B97F4A7C15ULL;x^=x>>29;x*=0xBF58476D1CE4E5B9ULL;return x^x>>32;}
int main(int a,char**v){double t0=atof(v[1]);static int16_t HC[16384],HS[4096];size_t ts=1<<20,gs=1<<20,gn=0,tn=0;Th*T=calloc(ts,sizeof*T);Ng*G=calloc(gs,sizeof*G);
 char*l=0;size_t cap=0;ssize_t r;long lines=0;long long T0=(long long)t0;setvbuf(stdin,0,_IOFBF,1<<20);
 while((r=getline(&l,&cap,stdin))>0){char*f[7];int L[7],n=0;char*p=l;while(n<6){while(*p==' ')p++;if(!*p||*p=='\n')break;f[n]=p;while(*p&&*p!=' '&&*p!='\n')p++;L[n]=p-f[n];n++;}
  if(n<6||L[3]!=1||f[3][0]!='>'||strncmp(f[1],"k8s_",4))continue;lines++;char s[11];memcpy(s,f[0],10);s[10]=0;long w=(atoll(s)-T0);if(w<0)continue;w/=5;if(w>=NW)continue;
  int c=id(cn,&nc,4095,HC,16384,f[1],L[1]),k=id(sn,&ns,1000,HS,4096,f[5],L[5]);uint64_t key=((uint64_t)(c+1)<<32)|strtoul(f[2],0,10);
  size_t q=mix(key)&(ts-1);while(T[q].k&&T[q].k!=key)q=(q+1)&(ts-1);if(!T[q].k){T[q].k=key;if(++tn>ts*3/4)exit(4);}
  T[q].g=((T[q].g<<10)|(k+1))&((1ULL<<60)-1);if(++T[q].n<6)continue;uint64_t g=T[q].g;
  if(gn>gs*6/10){Ng*O=G;size_t os=gs;gs*=2;G=calloc(gs,sizeof*G);for(size_t i=0;i<os;i++)if(O[i].g){size_t z=mix(O[i].g*31+O[i].c)&(gs-1);while(G[z].g)z=(z+1)&(gs-1);G[z]=O[i];}free(O);}
  size_t z=mix(g*31+c)&(gs-1);while(G[z].g&&!(G[z].g==g&&G[z].c==c))z=(z+1)&(gs-1);if(!G[z].g){G[z].g=g;G[z].c=c;gn++;}G[z].b[w>>3]|=1<<(w&7);}
 FILE*o=fopen(v[2],"wb");fprintf(o,"%d %d %zu\n",nc,ns,gn);for(int i=0;i<nc;i++)fprintf(o,"%s\n",cn[i]);for(int i=0;i<ns;i++)fprintf(o,"%s\n",sn[i]);
 for(size_t i=0;i<gs;i++)if(G[i].g){fwrite(&G[i].g,8,1,o);fwrite(&G[i].c,4,1,o);fwrite(G[i].b,NW/8,1,o);}fclose(o);printf("%ld lines %d containers %d calls %zu sequences %zu threads\n",lines,nc,ns,gn,tn);}
